# Vendored unchanged from ../ui-navigation-path/navpath/reach.py
"""Which routes can a screen navigate to?

Per destination, a breadth-first walk over (method, class-id case) units starting at its Content
region. Followed: static / direct calls, virtual / interface calls dispatched to their
implementations in the DEX (e.g. a Navigator interface -> NavigatorImpl), lambdas and coroutines
CREATED in scope (R8-merged classes entered only in their class-id case) and singleton lambdas.
Not followed: FunctionN.invoke-style dispatch (would reach every lambda of the app), interfaces /
classes with many implementations, other destinations' Content, graph classes, the Composer, the
navigation library. A SINK is a read of a destination singleton (or a graph singleton, i.e. that
graph's start route, or a route literal handed to a call); a reachable sink of route B makes the
edge A -> B, with the shortest call chain as evidence."""
from __future__ import annotations

import collections

from .dex import Dex, Method, class_id_dispatch, param_regs, params_of, track

MAX_UNITS = 6000
MAX_IMPLS = 8
MAX_DEPTH = 14
MAX_PREDS = 60           # a unit with more callers / creators is a library hub (mutableStateOf,
                         # remember, ...): walking back through it would reach every screen
MAX_FAN_IN = 25          # library methods are called from everywhere; app logic is not (per METHOD:
                         # R8 merges many app methods into one class, so class fan-in is useless)


class Hierarchy:
    def __init__(self, dex: Dex):
        self.dex = dex
        self.sup: dict[str, list[str]] = {}
        self.subs: dict[str, set[str]] = collections.defaultdict(set)
        for cls in dex.by_class:
            ci = dex.class_info(cls)
            if ci is None:
                continue
            parents = [ci.get_superclassname()] + list(ci.get_interfaces() or [])
            self.sup[cls] = [p for p in parents if p]
            for p in self.sup[cls]:
                self.subs[p].add(cls)
        self._fi: dict[str, bool] = {}
        self._desc = {}

    def descendants(self, cls: str) -> set[str]:
        out, todo = set(), [cls]
        while todo:
            c = todo.pop()
            for s in self.subs.get(c, ()):
                if s not in out:
                    out.add(s)
                    todo.append(s)
        return out

    def resolve(self, cls: str, name_desc: str) -> str | None:
        """Method declared in cls or inherited from a superclass (in the DEX)."""
        seen, todo = set(), [cls]
        while todo:
            c = todo.pop(0)
            if c in seen:
                continue
            seen.add(c)
            sig = f"{c}->{name_desc}"
            if self.dex.get(sig) is not None:
                return sig
            todo += self.sup.get(c, [])[:1]                   # superclass chain only
        return None

    def functional(self, cls: str) -> bool:
        """Interface with a single abstract method (kotlin FunctionN, fun interfaces)."""
        if cls not in self._fi:
            ci = self.dex.class_info(cls)
            ok = False
            if cls.startswith("Lkotlin/jvm/functions/Function"):
                ok = True
            elif ci is not None and "interface" in ci.get_access_flags_string():
                ab = [em for em in ci.get_methods() if "abstract" in em.get_access_flags_string()]
                ok = len(ab) == 1
            self._fi[cls] = ok
        return self._fi[cls]


def ctor_class_id(dex: Dex, m: Method, ins, val) -> int | None:
    """Class id handed to an R8-merged class's constructor = the argument stored into the field
    its methods switch on (a function reference's first int is its arity, not its id)."""
    cls = ins.arg.split("->")[0]
    fld = next((d[0] for x in dex.methods(cls) if (d := class_id_dispatch(x))), None)
    ctor = dex.get(ins.arg)
    if fld is None or ctor is None:
        return None
    first = ctor.nregs - ctor.nins
    pidx = None
    cval = track(ctor)
    for i in ctor.ins:
        if i.op.startswith("iput") and i.arg.split(" ")[0] == fld and i.regs:
            v = cval(i.k, i.regs[0])
            if v and v[0] == "const":
                return v[1]                                     # this constructor fixes its own id
            r = i.regs[0]
            n = int(r[1:]) - first if r.startswith("v") else int(r[1:])
            ps = params_of(ins.arg[ins.arg.index("("):])
            acc, pos = 1, None                                 # p0 = this
            for k, t in enumerate(ps):
                if acc == n:
                    pos = k
                    break
                acc += 2 if t in ("J", "D") else 1
            pidx = pos
            break
    if pidx is None:
        return None
    regs = list(ins.regs)
    ps = params_of(ins.arg[ins.arg.index("("):])
    j, slot = 1, None
    for k, t in enumerate(ps):
        if k == pidx:
            slot = j
            break
        j += 2 if t in ("J", "D") else 1
    if slot is None or slot >= len(regs):
        return None
    v = val(ins.k, regs[slot])
    return v[1] if v and v[0] == "const" else None


class Reach:
    def __init__(self, dex: Dex, tree: dict, dests, graphs, sinks: dict[str, list], skip_classes: set[str]):
        self.dex, self.tree, self.dests, self.graphs = dex, tree, dests, graphs
        self.H = Hierarchy(dex)
        self.sinks = sinks
        self.composer = tree.get("composer")
        self.skip = set(skip_classes) | {g.cls for g in graphs}
        self.content_methods = {d.content.get("method") for d in dests if d.content.get("method")}
        self._singleton_ids: dict[str, tuple] = {}
        # method fan-in: call sites (direct / static / virtual targets)
        self.fan_in = collections.Counter()
        for cls in dex.by_class:
            for m in dex.methods(cls):
                for i in m.ins:
                    if i.op.startswith(("invoke-static", "invoke-direct", "invoke-virtual", "invoke-super")):
                        self.fan_in[i.arg] += 1
        # never prune classes that hold navigation sinks
        self.sink_classes = {m.split("->")[0] for m in sinks}

    # -- units reachable from one instruction
    def _class_units(self, cls: str, cid) -> list[tuple]:
        """Bodies entered when an object is CREATED: only lambda-like code. An R8-merged class
        (switch on its class id) -> its dispatch methods, in that case only; a small class
        (<= 6 methods) -> all its methods; anything else (data / state classes, horizontally
        merged hubs) is entered only through actual calls."""
        ms = [m for m in self.dex.methods(cls) if m.name not in ("<init>", "<clinit>")]
        disp_ms = [(m, d) for m in ms if (d := class_id_dispatch(m))]
        if disp_ms:
            out = []
            for m, disp in disp_ms:
                reg = disp[1].get(cid, disp[1].get(-1)) if cid is not None else None
                if cid is not None and reg is None:
                    continue
                out.append((m.sig, tuple(reg) if reg else None))
            return out
        if len(ms) <= 6:
            return [(m.sig, None) for m in ms]
        return []

    def _singleton(self, fld: str):
        if fld not in self._singleton_ids:
            res = None
            owner = fld.split("->")[0]
            for m in self.dex.methods(owner):
                if m.name != "<clinit>":
                    continue
                val = track(m)
                for i in m.ins:
                    if i.op.startswith("sput-object") and i.arg.split(" ")[0] == fld and i.regs:
                        v = val(i.k, i.regs[0])
                        if v and v[0] == "new":
                            ctor = next((x for x in m.ins[i.k::-1] if x.op.startswith("invoke-direct")
                                         and x.arg.startswith(v[1] + "-><init>")), None)
                            cid = ctor_class_id(self.dex, m, ctor, val) if ctor else None
                            res = (v[1], cid)
                        break
            self._singleton_ids[fld] = res
        return self._singleton_ids[fld]

    def successors(self, sig: str, region) -> list[tuple]:
        m = self.dex.get(sig)
        if m is None:
            return []
        val = None
        out = []
        for i in m.ins:
            if region and not (region[0] <= i.pc < region[1]):
                continue
            op = i.op
            if op.startswith("invoke"):
                callee = i.arg
                cls = callee.split("->")[0]
                if cls in self.skip or cls == self.composer or callee in self.content_methods:
                    continue
                nd = callee.split("->")[1]
                if (self.fan_in[callee] > MAX_FAN_IN and callee not in self.sinks
                        and not op.startswith("invoke-interface") and "-><init>" not in callee):
                    continue                                    # library hub (Compose, coroutines, ...)
                if op.startswith(("invoke-static", "invoke-direct")):
                    if "-><init>" in callee:
                        val = val or track(m)
                        cid = ctor_class_id(self.dex, m, i, val)
                        out += [(u, f"new {cls}" + (f" #{cid}" if cid is not None else "")) for u in self._class_units(cls, cid)]
                    elif self.dex.get(callee) is not None:
                        out.append(((callee, None), "call"))
                    continue
                if op.startswith("invoke-interface") and self.H.functional(cls):
                    continue                                    # lambdas are entered where they are created
                targets = []
                base = self.H.resolve(cls, nd)
                if base:
                    targets.append(base)
                impls = [c for c in self.H.descendants(cls) if self.dex.get(f"{c}->{nd}") is not None]
                if len(impls) <= MAX_IMPLS:
                    targets += [f"{c}->{nd}" for c in impls]
                for t in dict.fromkeys(targets):
                    if t.split("->")[0] not in self.skip and t not in self.content_methods:
                        out.append(((t, None), "dispatch" if t != base else "call"))
            elif op.startswith("sget-object"):
                fld = i.arg.split(" ")[0]
                if fld.split("->")[0] in self.skip:
                    continue
                s = self._singleton(fld)
                if s and s[0] not in self.skip:
                    out += [(u, f"singleton {fld}") for u in self._class_units(s[0], s[1])]
        return out

    def walk(self, root: str, region) -> tuple[dict, dict]:
        """BFS from a destination's content -> {unit: (parent unit, reason)}, reached sinks."""
        start = (root, tuple(region) if region else None)
        parent = {start: (None, "content")}
        depth = {start: 0}
        q = collections.deque([start])
        reached = {}
        while q and len(parent) < MAX_UNITS:
            u = q.popleft()
            sig, reg = u
            if depth[u] >= MAX_DEPTH:
                continue
            for s in self.sinks.get(sig, []):
                if reg is None or reg[0] <= s["pc"] < reg[1]:
                    key = (s["target"], s["kind"])
                    reached.setdefault(key, (u, s))
            for v, why in self.successors(sig, reg):
                if v not in parent:
                    parent[v] = (u, why)
                    depth[v] = depth[u] + 1
                    q.append(v)
        return parent, reached

    @staticmethod
    def chain(parent: dict, u) -> list[dict]:
        out = []
        while u is not None:
            p, why = parent[u]
            out.append({"unit": f"{u[0]}" + (f"@{u[1][0]}-{u[1][1]}" if u[1] else ""), "via": why})
            u = p
        return out[::-1]


class Backward:
    """Reverse call / creation graph over the whole DEX, then a backward search from every
    navigation sink up to the destinations whose Content reaches it.

    Reverse edges:
      call      caller (method, pc) -> callee; interface / virtual calls also to the
                implementations in the DEX (<= MAX_IMPLS; FunctionN-style interfaces skipped:
                lambdas are linked where they are created)
      creation  creating method (pc, class id) -> the body of the created lambda class: for an
                R8-merged class only the case of that class id, for a small class (<= 6 methods)
                every method; singleton lambdas via their <clinit>
    A unit is (method, class-id case | None). The search stops at a destination's Content unit
    (that route navigates to the sink's target) and does not pass graph / navigation-library
    classes."""

    def __init__(self, dex: Dex, tree: dict, dests, graphs, sinks: dict[str, list], skip_classes: set[str]):
        self.dex, self.sinks = dex, sinks
        self.H = Hierarchy(dex)
        self.skip = set(skip_classes) | {g.cls for g in graphs}
        self.composer = tree.get("composer")
        self._disp: dict[str, dict | None] = {}
        self._desc: dict[str, list[str]] = {}
        self._single: dict[str, tuple | None] = {}
        self.callers: dict[str, list] = collections.defaultdict(list)
        self.creators: dict[str, list] = collections.defaultdict(list)
        self.content = collections.defaultdict(list)          # sig -> [(region, route)]
        self.content_lambda = collections.defaultdict(set)    # content lambda class -> {content unit}
        for d in dests:
            if d.content.get("method"):
                r = d.content.get("region")
                self.content[d.content["method"]].append((tuple(r) if r else None, d.route))
                if d.content.get("lambda_class"):
                    self.content_lambda[d.content["lambda_class"]].add((d.content["method"], tuple(r) if r else None))
        self._captured: dict[str, list] = {}
        self.news: dict[str, set] = collections.defaultdict(set)        # class -> methods that `new` it
        self.class_refs: dict[str, list] = collections.defaultdict(list)  # class -> (method, pc) of const-class
        self._factory: dict[str, bool] = {}
        self.ui_nodes = set(tree.get("nodes") or {})                     # composables + their lambda bodies
        self._build()

    def dispatch(self, sig: str):
        if sig not in self._disp:
            m = self.dex.get(sig)
            d = class_id_dispatch(m) if m else None
            self._disp[sig] = {k: tuple(v) for k, v in d[1].items()} if d else None
        return self._disp[sig]

    def unit_of(self, sig: str, pc: int):
        regs = self.dispatch(sig)
        if regs:
            for reg in regs.values():
                if reg[0] <= pc < reg[1]:
                    return (sig, reg)
        return (sig, None)

    def _impls(self, cls: str, nd: str) -> list[str]:
        if cls not in self._desc:
            self._desc[cls] = sorted(self.H.descendants(cls))
        return [f"{c}->{nd}" for c in self._desc[cls] if self.dex.get(f"{c}->{nd}") is not None]

    def _singleton(self, fld: str):
        if fld not in self._single:
            res = None
            owner = fld.split("->")[0]
            for m in self.dex.methods(owner):
                if m.name != "<clinit>":
                    continue
                val = None
                for i in m.ins:
                    if i.op.startswith("sput-object") and i.arg.split(" ")[0] == fld and i.regs:
                        val = val or track(m)
                        v = val(i.k, i.regs[0])
                        if v and v[0] == "new":
                            ctor = next((x for x in m.ins[i.k::-1] if x.op.startswith("invoke-direct")
                                         and x.arg.startswith(v[1] + "-><init>")), None)
                            res = (v[1], ctor_class_id(self.dex, m, ctor, val) if ctor else None)
                        break
            self._single[fld] = res
        return self._single[fld]

    def _lambda_like(self, cls: str) -> bool:
        ms = [m for m in self.dex.methods(cls) if m.name not in ("<init>", "<clinit>")]
        return bool(ms) and (len(ms) <= 6 or any(self.dispatch(m.sig) for m in ms))

    def _build(self) -> None:
        for cls in list(self.dex.by_class):
            if cls in self.skip:
                continue
            for m in self.dex.methods(cls):
                val = None
                for i in m.ins:
                    op = i.op
                    if op.startswith("invoke"):
                        callee = i.arg
                        ccls = callee.split("->")[0]
                        if ccls == self.composer or ccls.startswith(("Ljava/", "Lkotlin/", "Landroid/")):
                            continue
                        nd = callee.split("->")[1]
                        if op.startswith("invoke-direct") and "-><init>" in callee:
                            if self._lambda_like(ccls):
                                val = val or track(m)
                                self.creators[ccls].append((m.sig, i.pc, ctor_class_id(self.dex, m, i, val)))
                            elif m.cls != ccls:
                                # 1-compass-static: `new X(…)` calls X's constructor (a target inside a
                                # constructor, e.g. a ViewModel's init, had no predecessor). this()/super()
                                # inside X itself are not creations.
                                self.callers[callee].append((m.sig, i.pc))
                                self.news[ccls].add(m.sig)
                        elif op.startswith(("invoke-static", "invoke-direct")):
                            self.callers[callee].append((m.sig, i.pc))
                        elif op.startswith("invoke-interface"):
                            if self.H.functional(ccls):
                                continue
                            impls = self._impls(ccls, nd)
                            if len(impls) <= MAX_IMPLS:
                                for t in impls:
                                    self.callers[t].append((m.sig, i.pc))
                        else:                                       # virtual / super
                            base = self.H.resolve(ccls, nd)
                            if base:
                                self.callers[base].append((m.sig, i.pc))
                            impls = self._impls(ccls, nd)
                            if len(impls) <= MAX_IMPLS:
                                for t in impls:
                                    if t != base:
                                        self.callers[t].append((m.sig, i.pc))
                    elif op == "const-class":
                        self.class_refs[i.arg].append((m.sig, i.pc))
                    elif op.startswith("sget-object"):
                        fld = i.arg.split(" ")[0]
                        owner = fld.split("->")[0]
                        if owner in self.skip or not i.arg.endswith(" " + owner):
                            continue                                # only `static Owner INSTANCE`-style fields
                        s = self._singleton(fld)
                        if s and self._lambda_like(s[0]):
                            self.creators[s[0]].append((m.sig, i.pc, s[1]))

    def captured_by_content(self, cls: str, cid=None) -> list[tuple]:
        """Content units of destinations whose content lambda captures an instance of lambda class
        `cls`: the instance is passed to the content lambda's constructor where it is created, or to
        an app helper that does so with that parameter (depth <= 2). This is how a callback reaches
        its screen in `fun EntryProviderScope.homeEntry(onOpen: (Id) -> Unit) { entry<Home> {
        HomeScreen(onOpen) } }` (Navigation 3 entry helpers) and in the Navigation-Compose
        `composable(route) { Screen(onX) }` helpers: the screen invokes the callback, but the
        lambda is created in the (non-screen) builder scope."""
        key = (cls, cid)
        if key not in self._captured:
            out = []
            if self.content_lambda:
                for csig, pc, c in self.creators.get(cls, []):
                    if cid is not None and c is not None and c != cid:
                        continue
                    m = self.dex.get(csig)
                    i = next((x for x in m.ins if x.pc == pc), None) if m else None
                    if i is None or not i.regs:
                        continue
                    out += self._flow(m, i.k, i.regs[0], 0)  # the new / singleton-read register
            self._captured[key] = list(dict.fromkeys(out))
        return self._captured[key]

    def _flow(self, m, k: int, reg: str, depth: int) -> list[tuple]:
        """Where the object in `reg` (after instruction k of m) is captured by a content lambda."""
        out, regs = [], {reg}
        for i in m.ins[k + 1:]:
            op = i.op
            if op.startswith("move-object") and len(i.regs) == 2:
                if i.regs[1] in regs:
                    regs.add(i.regs[0])
                else:
                    regs.discard(i.regs[0])
                continue
            if op.startswith("invoke") and "->" in i.arg:
                used = [n for n, r in enumerate(i.regs) if r in regs]
                if used:
                    ccls = i.arg.split("->")[0]
                    if "-><init>(" in i.arg and used != [0]:
                        out += sorted(self.content_lambda.get(ccls, ()), key=str)
                    elif depth < 2 and not ccls.startswith(("Ljava/", "Lkotlin/", "Landroid/")) \
                            and ccls not in self.skip and ccls != self.composer:
                        callee = self.dex.get(i.arg)
                        if callee is not None and callee.ins:
                            pr = {k2: r for r, k2 in param_regs(callee).items()}
                            static = op.startswith("invoke-static")
                            for n in used:
                                p = n if static else n - 1
                                if p >= 0 and p in pr:
                                    out += self._flow(callee, -1, pr[p], depth + 1)
                continue
            if i.regs and i.regs[0] in regs and not op.startswith(("if-", "iput", "sput", "aput", "return",
                                                                     "throw", "check-cast", "monitor")):
                regs.discard(i.regs[0])
                if not regs:
                    break
        return out

    def _factory_like(self, msig: str) -> bool:
        """A method that creates >= 3 classes which are also requested by class literal elsewhere: a
        dependency-injection / ViewModel factory (`create(Class)` switching over the requested class)."""
        if msig not in self._factory:
            m = self.dex.get(msig)
            made = {i.arg for i in (m.ins if m else []) if i.op == "new-instance"}
            requested = sum(1 for c in made if any(s != msig for s, _ in self.class_refs.get(c, ())))
            # a factory switching over requested classes, or an injection provider: `get()` with no
            # parameters returning Object (javax.inject.Provider / Dagger's per-class provider)
            self._factory[msig] = requested >= 3 or (requested >= 1 and msig.endswith("->get()Ljava/lang/Object;"))
        return self._factory[msig]

    def preds(self, unit) -> list[tuple]:
        sig, reg = unit
        out = []
        cls = sig.split("->")[0]
        made_in = self.news.get(cls, set()) | {c[0] for c in self.creators.get(cls, ())}
        refs = [(c, pc) for c, pc in self.class_refs.get(cls, ()) if c not in made_in]
        if reg is None and "-><init>(" in sig and made_in and refs and all(self._factory_like(s) for s in made_in) \
                and all(c in self.ui_nodes for c, _ in refs):
            # created only by a factory (Hilt / ViewModelProvider) and requested by class literal from composable
            # code (`hiltViewModel<X>()` -> `const-class X`): that request is what runs the constructor, not the
            # shared factory (which every screen reaches). An activity-scoped ViewModel (requested in
            # Activity.onCreate, not in a composable) keeps the general edges.
            return [(self.unit_of(c, pc), f"class-literal {cls}") for c, pc in refs]
        if reg is not None:                                         # a class-id case: its creators
            regs = self.dispatch(sig) or {}
            for csig, pc, cid in self.creators.get(cls, []):
                creg = regs.get(cid, regs.get(-1)) if cid is not None else None
                if creg == reg:
                    out.append((self.unit_of(csig, pc), f"creates {cls} #{cid}"))
                    for cu in self.captured_by_content(cls, cid):
                        out.append((cu, f"captured {cls} #{cid}"))
            return out
        for csig, pc in self.callers.get(sig, []):
            out.append((self.unit_of(csig, pc), "call"))
        # a creation reaches whole methods only for a real anonymous lambda: a small class with no
        # class-id dispatch. R8 horizontally merges unrelated classes (an identity client and a
        # screen composable can share one class), so creating such a class means nothing here.
        # (instance methods only: R8 merges static functions, e.g. a screen composable, into the same
        # small class as a lambda; creating the lambda object does not run them)
        # (and only for a class created at <= 3 sites: an anonymous lambda is created where it is
        # written; a small class built at many sites is a reusable helper / library adapter)
        if self.creators.get(cls) and len(self.creators[cls]) <= 3 and self._plain_lambda(cls) \
                and not self._static(sig):
            for csig, pc, cid in self.creators[cls]:
                out.append((self.unit_of(csig, pc), f"creates {cls}"))
            for cu in self.captured_by_content(cls):
                out.append((cu, f"captured {cls}"))
        return out

    def _static(self, sig: str) -> bool:
        m = self.dex.get(sig)
        if m is None:
            return True
        width = sum(2 if t in ("J", "D") else 1 for t in params_of(m.desc))
        return m.nins == width

    def _plain_lambda(self, cls: str) -> bool:
        ms = [m for m in self.dex.methods(cls) if m.name not in ("<init>", "<clinit>")]
        return bool(ms) and len(ms) <= 6 and not any(self.dispatch(m.sig) for m in ms)

    def nearest_owner(self, sig: str, pc: int, owners: set[str], max_depth=40, max_units=8000) -> str | None:
        """The first class of `owners` (or a class nested in it) met by a backward BFS from (sig, pc):
        e.g. the Activity whose setContent composes a NavDisplay. None when none is met."""
        start = self.unit_of(sig, pc)
        pre = {o[:-1] + "$": o for o in owners}
        seen, q = {start: 0}, collections.deque([start])
        while q and len(seen) < max_units:
            u = q.popleft()
            c = u[0].split("->")[0]
            if c in owners:
                return c
            if "$" in c and c[:c.index("$") + 1] in pre:
                return pre[c[:c.index("$") + 1]]
            if seen[u] >= max_depth:
                continue
            ps = self.preds(u)
            if len(ps) > MAX_PREDS and u != start:
                continue
            for v, _ in ps:
                if v not in seen and v[0].split("->")[0] not in self.skip:
                    seen[v] = seen[u] + 1
                    q.append(v)
        return None

    def screens_reaching(self, sink_sig: str, pc: int, max_depth=18, max_units=4000, transparent=frozenset()):
        """Backward BFS from a sink: {route: path (screen content ... sink)}. `transparent` content
        units ((method, region) of destinations) are passed through (not recorded, not a stop): used
        for a nested NavDisplay, whose own entries R8 may merge into the host's lambda."""
        start = self.unit_of(sink_sig, pc)
        nxt = {start: (None, "sink")}
        depth = {start: 0}
        q = collections.deque([start])
        found = {}
        while q and len(nxt) < max_units:
            u = q.popleft()
            for reg, route in self.content.get(u[0], []):
                # a unit outside every case of a content method whose routes HAVE cases (the shared
                # prefix before the class-id switch) belongs to no single route: matching it would
                # credit every route of that method with the edge
                if reg is None or reg == u[1]:
                    if route not in found and (u[0], reg) not in transparent:
                        path, x = [], u
                        while x is not None:
                            path.append({"unit": x[0] + (f"@{x[1][0]}-{x[1][1]}" if x[1] else ""),
                                         "via": nxt[x][1]})
                            x = nxt[x][0]
                        found[route] = path
            if (u[0] in self.content and not (transparent and all((u[0], rg) in transparent for rg, _ in self.content[u[0]]))) \
                    or depth[u] >= max_depth:
                continue                                            # stop at a screen's content
            ps = self.preds(u)
            if len(ps) > MAX_PREDS and u != start:
                continue                                            # library hub: not attributable
            for v, why in ps:
                if v not in nxt and v[0].split("->")[0] not in self.skip:
                    nxt[v] = (u, why)
                    depth[v] = depth[u] + 1
                    q.append(v)
        return found


def index_sinks(dex: Dex, tree: dict, dests, graphs, transitions: list[dict]) -> dict[str, list]:
    """method sig -> [{pc, target, kind, via}] (destination singleton / route literal / graph)."""
    graph_classes = {g.cls for g in graphs}
    sinks = collections.defaultdict(list)
    for t in transitions:
        if t["source"].split("->")[0] in graph_classes:
            continue                                          # graph definition, not a navigation
        kind = ("route-literal" if t["via"].startswith("route literal") else
                "destination-builder" if t["via"].startswith("destination builder") else
                "route-object" if t["via"].startswith("route object") else "destination")
        sinks[t["source"]].append({"pc": t["pc"], "target": t["target"], "kind": kind, "via": t["via"]})
    gfield = {f: g for g in graphs for f in g.singleton_fields}
    dest_classes = {d.registration.get("class") for d in dests}
    for cls in dex.by_class:
        if cls in graph_classes or cls in dest_classes:
            continue
        for m in dex.methods(cls):
            for i in m.ins:
                if i.op.startswith("sget-object"):
                    g = gfield.get(i.arg.split(" ")[0])
                    if g is not None:
                        sinks[m.sig].append({"pc": i.pc, "target": g.cls, "kind": "graph",
                                             "via": f"graph singleton {i.arg.split(' ')[0]}"})
    return sinks


def drop_definition_sinks(dex: Dex, tree: dict, dests, graphs, sinks: dict) -> dict:
    """1-compass-static: remove sink sites that DEFINE navigation instead of navigating. On R8 builds
    they are merged / inlined away; on non-minified builds (Compose Destinations codegen) they become
    bogus entry points that shadow the real app-start route:
      1. any <clinit> (NavGraphs holders build their graph singletons there);
      2. synthetic / nested classes of a destination or graph class (`XDestination$$ExternalSyntheticLambda0`:
         D8-desugared lambdas of the generated destination itself);
      3. lookups: a non-composable method returning a supertype of the destination classes that reads
         >= 3 distinct destinations or takes a Class;
      4. methods returning a boolean (route comparisons) (`NavArgsGettersKt.destinationWithArgsType(Class)TypedDestinationSpec`)."""
    owners = {d.registration.get("class") for d in dests} | {g.cls for g in graphs}
    owners.discard(None)
    prefixes = tuple(c[:-1] + "$" for c in owners)
    dest_classes = {d.registration.get("class") for d in dests} - {None}
    supers: set[str] = set()

    def up(c: str, depth: int = 0):
        if depth > 8 or c in supers and depth:
            return
        ca = dex.dx.get_class_analysis(c)
        vm = ca.get_vm_class() if ca is not None else None
        if vm is None or ca.is_external():
            return
        for s in [vm.get_superclassname(), *(vm.get_interfaces() or [])]:
            if s and s != "Ljava/lang/Object;":
                supers.add(s)
                up(s, depth + 1)
    for c in dest_classes:
        up(c)
    nodes = tree.get("nodes", {})
    out = {}
    for msig, ss in sinks.items():
        cls, rest = msig.split("->", 1)
        if rest.startswith("<clinit>") or cls.startswith(prefixes) or rest.endswith(")Z"):
            continue                    # 4. a boolean predicate compares routes (`isTab(route)`), never navigates
        ret = rest.rsplit(")", 1)[1]
        targets = {x["target"] for x in ss if x["kind"] in ("destination", "destination-builder")}
        if msig not in nodes and ret in supers and (len(targets) >= 3 or "Ljava/lang/Class;" in rest.split(")")[0]):
            continue
        out[msig] = ss
    return out


# ---------------------------------------------------------------- cycles
def sccs(nodes: list[str], edges: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan's strongly connected components (size > 1, or a self-loop)."""
    index, low, on, stack, out = {}, {}, set(), [], []
    counter = [0]

    def strong(v):
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        on.add(v)
        for w in edges.get(v, ()):
            if w not in index:
                strong(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or v in edges.get(v, ()):
                out.append(sorted(comp))

    import sys
    sys.setrecursionlimit(10000)
    for v in nodes:
        if v not in index:
            strong(v)
    return out


def simple_cycles(edges: dict[str, set[str]], comps: list[list[str]], max_len=8, limit=500) -> list[list[str]]:
    """Elementary cycles inside each SCC (bounded DFS, canonical rotation, deduplicated)."""
    found, seen = [], set()
    for comp in comps:
        cs = set(comp)
        for s in sorted(comp):
            stack = [(s, [s])]
            while stack and len(found) < limit:
                v, path = stack.pop()
                for w in sorted(edges.get(v, ())):
                    if w not in cs:
                        continue
                    if w == s:
                        k = path.index(min(path))
                        canon = tuple(path[k:] + path[:k])
                        if canon not in seen:
                            seen.add(canon)
                            found.append(list(canon) + [canon[0]])
                    elif w not in path and len(path) < max_len and w > s:
                        stack.append((w, path + [w]))
    return found
