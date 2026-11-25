"""v5: paths from every Android entry point to a target (not only from Compose UI).

What can run app code (Android has no `main`; the framework calls into the app):
  1. lifecycle of manifest components: Activity, Service (incl. JobService, IntentService,
     TileService, AccessibilityService, ...), BroadcastReceiver, ContentProvider, Application
     (and BackupAgent / Instrumentation) - the framework instantiates them by class name and calls
     their overrides of the platform base class (onCreate, onStartCommand, onReceive, query, ...);
  2. framework callbacks: any app method that overrides / implements a method of a PLATFORM type
     (View.OnClickListener.onClick, Runnable.run, Handler.handleMessage, TextWatcher,
     ServiceConnection, WebViewClient, Thread.UncaughtExceptionHandler, View.onDraw, ...). They run
     once their object is registered with the framework, so their predecessor is the code that
     creates / registers the object;
  3. library-mediated callbacks (androidx Fragment / Worker / ViewModel / Lifecycle observers,
     Room, coroutines): the library is IN the DEX, so these are ordinary (virtual) calls that end at
     1. or 2. once dispatch through the library's base method is followed;
  4. static initialisers (<clinit>): run when the class is first used.

Detection is name-free on the app side (the same for noR8 and R8full):
  * platform types come from data/framework_api.json.gz (built from the SDK android.jar by
    tools/build_framework_model.py); a method is an entry when its name+descriptor is an
    overridable method of a platform ancestor of its class. R8 must keep those names and
    descriptors (they override platform methods), and the class hierarchy up to the platform type
    is walked through the DEX whatever the (obfuscated) names of the androidx classes in between;
  * manifest components come from the manifest (kept class names);
  * edges the UI search does not need, added here: callback -> creation / registration of its
    object; override -> call sites of the base method it overrides (class-hierarchy dispatch, also
    when the base has many implementations); <clinit> -> first use of its class.
"""
from __future__ import annotations

import collections
import gzip
import json
from pathlib import Path

from .dex import params_of

MODEL = Path(__file__).resolve().parents[1] / "data" / "framework_api.json.gz"
OBJECT = "Ljava/lang/Object;"
COMPONENT_BASES = {"Landroid/app/Activity;": "activity", "Landroid/app/Service;": "service",
                   "Landroid/content/BroadcastReceiver;": "receiver",
                   "Landroid/content/ContentProvider;": "provider", "Landroid/app/Application;": "application",
                   "Landroid/app/backup/BackupAgent;": "application", "Landroid/app/Instrumentation;": "application"}
# ContextWrapper / Context methods an Activity inherits are not lifecycle callbacks of the activity
CONTEXT_TYPES = {"Landroid/content/Context;", "Landroid/content/ContextWrapper;", "Landroid/view/ContextThemeWrapper;"}
CONTEXT_HOOKS = {"attachBaseContext(Landroid/content/Context;)V"}
HUB_CALLS = 40            # a base method called from more sites is a library hub (not attributable)
HUB_IMPLS = 60            # an interface with more implementing classes is a lambda / library interface
MAX_REG = 40              # registration / creation sites followed per callback class
_FW = None


class Framework:
    def __init__(self, path: Path = MODEL):
        d = json.load(gzip.open(path, "rt"))
        self.meta, self.types = d["meta"], d["types"]
        self._clo: dict[str, list[str]] = {}

    def closure(self, t: str) -> list[str]:
        """t and its platform ancestors (superclasses first, then interfaces), BFS order."""
        if t not in self._clo:
            out, q, seen = [], collections.deque([t]), {t}
            while q:
                x = q.popleft()
                out.append(x)
                info = self.types.get(x)
                if not info:
                    continue
                for p in ([info["s"]] if info["s"] else []) + info["i"]:
                    if p not in seen:
                        seen.add(p)
                        q.append(p)
            self._clo[t] = out
        return self._clo[t]


def framework() -> Framework:
    global _FW
    if _FW is None:
        _FW = Framework()
    return _FW


class EntryIndex:
    """Entry classification of DEX methods plus the extra reverse edges of the entry search."""

    def __init__(self, dex, B, comps: dict, pkg: str):
        self.dex, self.B, self.H, self.fw = dex, B, B.H, framework()
        self.comps, self.pkg = comps, pkg
        self._ext: dict[str, list[str]] = {}
        self._dexanc: dict[str, list[str]] = {}
        self._cls: dict[str, dict | None] = {}
        self._comp_of: dict[str, list] = {}
        # own hierarchy over EVERY internal class: R8 leaves method-less classes in the chain (vertically
        # merged bases such as RecyclerView.Adapter's obfuscated parent), which the method index lacks
        self.sup: dict[str, list[str]] = {}
        self.subs: dict[str, set[str]] = collections.defaultdict(set)
        for ca in dex.dx.get_classes():
            if ca.is_external():
                continue
            vm = ca.get_vm_class()
            c = vm.get_name()
            self.sup[c] = [x for x in [vm.get_superclassname()] + list(vm.get_interfaces() or []) if x]
            for x in self.sup[c]:
                self.subs[x].add(c)
        self._desc: dict[str, set[str]] = {}
        self.vcalls: dict[tuple, list] = collections.defaultdict(list)   # (static type, name+desc) -> sites
        self.class_uses: dict[str, list] = collections.defaultdict(list)  # class -> first-use sites
        for cls in dex.by_class:
            for m in dex.methods(cls):
                for i in m.ins:
                    op = i.op
                    if op.startswith(("invoke-virtual", "invoke-interface", "invoke-super")):
                        c, nd = i.arg.split("->", 1)
                        self.vcalls[(c, nd)].append((m.sig, i.pc))
                    elif op.startswith("invoke-static"):
                        c = i.arg.split("->", 1)[0]
                        if c != cls:
                            self.class_uses[c].append((m.sig, i.pc))
                    elif op.startswith(("sget", "sput")):
                        c = i.arg.split("->", 1)[0]
                        if c != cls:
                            self.class_uses[c].append((m.sig, i.pc))
                    elif op == "new-instance" and i.arg != cls:
                        self.class_uses[i.arg].append((m.sig, i.pc))

    # ------------------------------------------------------------ hierarchy
    def in_dex(self, c: str) -> bool:
        return c in self.sup

    def descendants(self, cls: str) -> set[str]:
        if cls not in self._desc:
            out, todo = set(), [cls]
            while todo:
                for s in self.subs.get(todo.pop(), ()):
                    if s not in out:
                        out.add(s)
                        todo.append(s)
            self._desc[cls] = out
        return self._desc[cls]

    def dex_ancestors(self, cls: str) -> list[str]:
        """DEX classes / interfaces above cls (cls excluded)."""
        if cls not in self._dexanc:
            out, q, seen = [], collections.deque(self.sup.get(cls, [])), set()
            while q:
                c = q.popleft()
                if c in seen or not self.in_dex(c):
                    continue
                seen.add(c)
                out.append(c)
                q.extend(self.sup.get(c, []))
            self._dexanc[cls] = out
        return self._dexanc[cls]

    def ext_ancestors(self, cls: str) -> list[str]:
        """Platform (non-DEX) ancestor types of a DEX class, nearest first, through any DEX classes."""
        if cls not in self._ext:
            out, seen = [], set()
            for c in [cls] + self.dex_ancestors(cls):
                for p in self.sup.get(c, []):
                    if not self.in_dex(p):
                        for t in self.fw.closure(p):
                            if t not in seen:
                                seen.add(t)
                                out.append(t)
            self._ext[cls] = out
        return self._ext[cls]

    def component_base(self, cls: str) -> tuple[str, str] | None:
        for t in self.ext_ancestors(cls):
            if t in COMPONENT_BASES:
                return t, COMPONENT_BASES[t]
        return None

    def components_of(self, cls: str) -> list[dict]:
        """Manifest components whose class is cls or a DEX subclass of cls."""
        if cls not in self._comp_of:
            out = list(self.comps.get(cls, []))
            for sub in sorted(self.descendants(cls)):
                out += self.comps.get(sub, [])
            self._comp_of[cls] = out
        return self._comp_of[cls]

    # ------------------------------------------------------------ classification
    def classify(self, sig: str) -> dict | None:
        """{kind: lifecycle | callback | object-method | static-init, framework_type, framework_method,
        component_type, components} or None (not something the framework calls)."""
        if sig in self._cls:
            return self._cls[sig]
        res = None
        cls, nd = sig.split("->", 1)
        name = nd.split("(", 1)[0]
        if name == "<clinit>":
            res = {"kind": "static-init"}
        elif name != "<init>" and self.in_dex(cls) and not self._static(sig):
            for t in self.ext_ancestors(cls):
                info = self.fw.types.get(t)
                if info and nd in info["m"]:
                    if t == OBJECT:
                        res = {"kind": "object-method", "framework_type": t, "framework_method": nd}
                        break
                    base = self.component_base(cls)
                    # declared by the component base, a platform subclass of it (JobService,
                    # WallpaperService, AccessibilityService, ...) or a base ancestor (not Context's API)
                    lifecycle = base is not None and (base[0] in self.fw.closure(t) or (
                        t in self.fw.closure(base[0]) and (t not in CONTEXT_TYPES or nd in CONTEXT_HOOKS)))
                    res = {"kind": "lifecycle" if lifecycle else "callback", "framework_type": t,
                           "framework_method": nd, "abstract": info["m"][nd] == "a"}
                    if lifecycle:
                        res["component_type"] = base[1]
                        res["components"] = self.components_of(cls)
                    break
        self._cls[sig] = res
        return res

    def _static(self, sig: str) -> bool:
        m = self.dex.get(sig)
        if m is None:
            return False                                   # abstract: an instance method
        width = sum(2 if t in ("J", "D") else 1 for t in params_of(m.desc))
        return m.nins == width

    # ------------------------------------------------------------ extra reverse edges
    def extra_preds(self, unit, info: dict | None) -> list[tuple]:
        sig, reg = unit
        cls, nd = sig.split("->", 1)
        out = []
        if info and info["kind"] == "static-init":
            for csig, pc in self.class_uses.get(cls, [])[:MAX_REG]:
                out.append((self.B.unit_of(csig, pc), f"class-init {cls}"))
            return out
        if info and info["kind"] == "callback":
            out += self.registrations(cls, reg, info)
        if reg is None and not nd.startswith(("<init>", "<clinit>")) and not self._static(sig):
            out += self.base_dispatch(cls, nd, sig)
        return out

    def registrations(self, cls: str, reg, info: dict) -> list[tuple]:
        """Where an object whose callback the framework runs is created (and so registered): `new C`
        (or of a DEX subclass of C), an R8-merged class's creation with the class id of the case,
        a singleton read; failing that, a `const-class C` (reflection, WorkManager, DI)."""
        B, out = self.B, []
        via = f"registers {cls} ({info['framework_type']}->{info['framework_method'].split('(')[0]})"
        for c in [cls] + sorted(self.descendants(cls)):
            for csig, pc, cid in B.creators.get(c, []):
                if reg is not None and cid is not None:
                    d = B.dispatch(self._case_method(c, reg)) or {}
                    if d.get(cid, d.get(-1)) != reg:
                        continue
                out.append((B.unit_of(csig, pc), via + (f" #{cid}" if cid is not None else "")))
            for csig in sorted(B.news.get(c, ())):
                m = self.dex.get(csig)
                pcs = [i.pc for i in (m.ins if m else []) if i.op.startswith("invoke-direct")
                       and i.arg.startswith(c + "-><init>")]
                for pc in pcs[:2]:
                    out.append((B.unit_of(csig, pc), via))
            if len(out) >= MAX_REG:
                break
        if not out:
            for csig, pc in B.class_refs.get(cls, [])[:MAX_REG]:
                out.append((B.unit_of(csig, pc), f"class-literal {cls} ({info['framework_type']})"))
        return out[:MAX_REG]

    def _case_method(self, cls: str, reg) -> str:
        for m in self.dex.methods(cls):
            d = self.B.dispatch(m.sig)
            if d and reg in d.values():
                return m.sig
        return ""

    def base_dispatch(self, cls: str, nd: str, sig: str) -> list[tuple]:
        """Calls through a base declaration that dispatch to this override: `invoke-virtual A.m` /
        `invoke-interface I.m` where A / I is a DEX ancestor (or cls itself), when the backward graph
        dropped them (> MAX_IMPLS implementations, abstract base). Hubs are not followed: a base with
        > HUB_CALLS call sites or > HUB_IMPLS implementing classes (lambda interfaces such as
        Function1, whose name R8 may change)."""
        B, out = self.B, []
        have = {s for s, _ in B.callers.get(sig, [])}
        for a in [cls] + self.dex_ancestors(cls):
            if a != cls and len(self.descendants(a)) > HUB_IMPLS and self._interface(a):
                continue                                    # lambda / library interface (Function1, ...)
            sites = self.vcalls.get((a, nd), [])
            if not sites or len(sites) > HUB_CALLS:
                continue
            for csig, pc in sites:
                if csig not in have and csig != sig:
                    out.append((B.unit_of(csig, pc), f"dispatch {a}->{nd.split('(')[0]}"))
        return out

    def _interface(self, c: str) -> bool:
        ci = self.dex.class_info(c)
        return ci is not None and "interface" in ci.get_access_flags_string()

    # ------------------------------------------------------------ registration API (for the report)
    def registration_api(self, csig: str, pc: int) -> str | None:
        """The platform call the created object is handed to after its creation at (csig, pc):
        `Landroid/view/View;->setOnClickListener(...)`, `Landroid/os/Handler;->post(...)`, or a field
        store (`field Lx;->f`)."""
        m = self.dex.get(csig)
        if m is None:
            return None
        k = next((i.k for i in m.ins if i.pc == pc), None)
        if k is None:
            return None
        i0 = m.ins[k]
        regs = {i0.regs[0]} if i0.regs else set()
        for i in m.ins[k + 1:k + 60]:
            op = i.op
            if op.startswith("move-object") and len(i.regs) == 2 and i.regs[1] in regs:
                regs.add(i.regs[0])
                continue
            if op.startswith("move-result"):
                continue
            if op.startswith("invoke") and "->" in i.arg:
                used = [n for n, r in enumerate(i.regs) if r in regs]
                if not used or "-><init>(" in i.arg:
                    continue
                c = i.arg.split("->")[0]
                static = op.startswith("invoke-static")
                as_arg = any((n if static else n - 1) >= 0 for n in used)
                if not self.in_dex(c) and (as_arg or c in self.fw.types):
                    return i.arg
                if as_arg:
                    return i.arg                            # handed to app / library code
            if op.startswith(("iput-object", "sput-object")) and i.regs and i.regs[0] in regs:
                return "field " + i.arg.split(" ")[0]
        return None


# ---------------------------------------------------------------- search
ROOT_RANK = {"activity": 0, "application": 1, "service": 2, "receiver": 3, "provider": 4}
# lifecycle phase of the root method (names of platform overrides survive R8): set-up first, teardown last
PHASE = {n: k for k, n in enumerate((
    "attachBaseContext", "onCreate", "onStartCommand", "onStart", "onBind", "onReceive", "onHandleIntent",
    "onStartJob", "onStartListening", "onServiceConnected", "onAccessibilityEvent", "onUpdate", "onEnabled",
    "query", "insert", "update", "delete", "call", "getType", "openFile", "onPostCreate", "onResume",
    "onPostResume", "onNewIntent", "onActivityResult", "onRequestPermissionsResult", "onConfigurationChanged",
    "onRebind", "onClick", "onTileAdded"))}
TEARDOWN = {"onPause", "onStop", "onDestroy", "onLowMemory", "onTrimMemory", "onTerminate", "onUnbind",
            "onSaveInstanceState", "onStopJob", "onTaskRemoved", "onDisabled", "onDeleted", "finalize"}
# edge costs: what the code does (call, lambda / listener creation) is cheap; what class-hierarchy
# analysis infers (dispatch to an override, class initialisation at a first use, reflection) costs more
COST = (("call", 1), ("creates", 1), ("new ", 1), ("captured", 1), ("registers", 1), ("singleton", 1),
        ("dispatch", 3), ("class-init", 3), ("class-literal", 3))


def edge_cost(why: str) -> int:
    return next((c for p, c in COST if why.startswith(p)), 2)


def phase(sig: str) -> int:
    name = sig.split("->", 1)[1].split("(", 1)[0]
    return 99 if name in TEARDOWN else PHASE.get(name, 60)


class EntrySearch:
    """Backward shortest-path search (Dijkstra over edge costs) from a target unit over the UI
    search's reverse graph plus EntryIndex's edges. Stops at lifecycle methods of manifest components
    (roots). A framework callback is a fallback root (the framework calls it) and is also expanded
    through its registrations, so the chain can continue to the component that registers it."""

    def __init__(self, nav, idx: EntryIndex, start, max_cost=60, max_units=30000, max_preds=120):
        import heapq
        B = nav.B
        self.idx, self.start = idx, start
        self.parent = {start: None}
        self.roots: list[tuple] = []          # (unit, info, components)
        self.callbacks: list[tuple] = []      # (unit, info)
        self.terminals = collections.Counter()
        dist = {start: 0}
        done = set()
        heap, n = [(0, 0, start)], 0
        while heap and len(done) < max_units:
            d, _, u = heapq.heappop(heap)
            if u in done:
                continue
            done.add(u)
            info = idx.classify(u[0])
            if info and info["kind"] == "lifecycle":
                comps = [c for c in info.get("components") or [] if c.get("enabled", True)]
                if comps:
                    self.roots.append((u, info, comps))
                    continue
            if info and info["kind"] == "callback" and u != start:
                self.callbacks.append((u, info))
            if d >= max_cost:
                self.terminals["depth"] += 1
                continue
            ps = [(v, why) for v, why in B.preds(u) if v[0].split("->")[0] not in B.skip and v != u]
            ps += [(v, why) for v, why in idx.extra_preds(u, info) if v != u]
            if not ps:
                self.terminals["no-caller" if not info else info["kind"]] += 1
                continue
            if len(ps) > max_preds and u != start:
                self.terminals["hub"] += 1
                continue
            for v, why in dict.fromkeys(ps):
                nd = d + edge_cost(why)
                if v not in done and nd < dist.get(v, 1 << 30):
                    dist[v] = nd
                    self.parent[v] = (u, why)
                    n += 1
                    heapq.heappush(heap, (nd, n, v))
        self.depth = dist
        self.truncated = bool(heap)

    def chain(self, u) -> list:
        """[(unit, via_to_next), ..., (target, 'target')] outermost (entry) first."""
        out, x = [], u
        while x is not None:
            p = self.parent[x]
            out.append((x, p[1] if p else "target"))
            x = p[0] if p else None
        return out

    def best(self, limit: int) -> list[dict]:
        """Up to `limit` entry paths, one per (component, entry method): component roots first
        (launcher activity, exported, by component type, set-up before teardown), then cheapest;
        framework-callback roots only when no component root is reached."""
        cands = []
        for u, info, comps in self.roots:
            for c in comps:
                rank = (0 if c.get("launcher") else 1, 0 if c.get("exported") else 1,
                        ROOT_RANK.get(c["type"], 9), 1 if c.get("library") else 0, phase(u[0]))
                cands.append((rank, self.depth[u], u, info, c))
        out, seen = [], set()
        for rank, d, u, info, c in sorted(cands, key=lambda x: (x[0], x[1], str(x[2]))):
            key = (c["name"], u[0])
            if key in seen:
                continue
            seen.add(key)
            out.append({"root": "component", "unit": u, "info": info, "component": c, "chain": self.chain(u),
                        "cost": d})
            if len(out) >= limit:
                break
        if not out:
            for u, info in sorted(self.callbacks, key=lambda x: (self.depth[x[0]], str(x[0])))[:limit]:
                out.append({"root": "callback", "unit": u, "info": info, "component": None, "chain": self.chain(u),
                            "cost": self.depth[u]})
        return out
