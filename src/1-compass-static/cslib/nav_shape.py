# 1-compass-static: name-free Navigation detection (replaces the name-keyed nav_named.detect)
"""Navigation destinations from the DEX shape, anchored on compose-widget-db.

No class or method name of the app, of AndroidX Navigation or of Compose is used, so the same code
finds the same destinations in release-noR8 and in R8-full (obfuscated) builds:

1. **Hosts.** ui-tree emits that compose-widget-db names `NavHost` / `NavDisplay`. The name comes from
   the DB (the composable's compiler group key survives R8), never from the APK. Only calls from app code
   count (not the library's own NavHost overloads).
2. **Builder scope.** Every lambda handed to the host (directly, or wrapped in a call such as
   `entryProvider { }`) is followed into its body. Inside, the builder object is the lambda's parameter;
   it is tracked through moves and casts. Each call that receives the builder is
     - a **registration** when it also receives a route value and a composable-content value
       (`composable(route) { }`, `composable<T> { }`, `entry<K> { }`, `dialog(...)`, app wrappers that
       forward the route);
     - a **nested graph** when it receives a route value and another builder lambda
       (`navigation(start, route) { }`): followed recursively;
     - otherwise a **helper** taking the builder (`appNavigation(builder)`): followed with the builder at
       the same position (depth <= 4).
3. **Route values.** A string (literal, constant, getter, constructor field: `StringValues`), a KClass
   (`const-class T` through any single-`Class` factory call, static or virtual, or `const-class` itself),
   or, for start destinations, a singleton object / route instance.
4. **Composable content.** A value of a ComposableLambda class (identified by shape in
   `composable_lambda_types`), a call returning that type (`rememberComposableLambda`,
   `composableLambdaInstance`), or a getter / static field that holds one (`ComposableSingletons`).
5. **Start destination.** The host's start argument resolved as a route value.
"""
from __future__ import annotations

import collections

from .detect import Destination, Lambda, _content_lambda, _ctor_args_class_id, _serial_name, \
    _static_string, _string_returns_dex, lambda_body
from .dex import Dex, class_id_dispatch, param_regs, params_of, track

STRING = "Ljava/lang/String;"
CLASS = "Ljava/lang/Class;"
HOSTS = {"NavHost": "nav2", "NavDisplay": "nav3"}       # compose-widget-db base names (navigation type)
MAX_DEPTH = 4


# ---------------------------------------------------------------- string values (shape only)
class StringValues:
    """Resolve a tracked register value to a String constant (bounded, cached). Moved from nav_named:
    it follows literals, static constants, getters, property reads and constructor fields."""

    def __init__(self, dex: Dex):
        self.dex = dex
        self._field_cache: dict = {}

    def of(self, v, depth: int = 0) -> str | None:
        if not v or depth > 6:
            return None
        if v[0] == "str":
            return v[1]
        if v[0] == "sget" and v[1].endswith(" " + STRING):
            return _static_string(self.dex, v[1].split(" ")[0], 0)
        if v[0] == "result" and v[1] and v[1].endswith(")" + STRING):
            return self.call(v[1], v[2] if len(v) > 2 else [], depth + 1)
        return None

    def call(self, callee: str, args: list, depth: int) -> str | None:
        dex = self.dex
        if "->" not in callee:
            return None
        cls, rest = callee.split("->")
        recv = args[0] if args else None
        rcls = self.instance_class(recv)
        m = self.virtual(rcls, rest) if rcls else None
        m = m or dex.get(callee)
        if m is None:
            return None
        r = _string_returns_dex(dex, m)
        if len(r) == 1:
            return next(iter(r.values()))[0]
        if recv is not None and len(m.ins) <= 4:                  # property getter: iget-object; return
            for i in m.ins:
                if i.op.startswith("iget-object") and i.arg.endswith(" " + STRING):
                    return self.field_of(recv, i.arg.split(" ")[0], depth + 1)
        if len(m.ins) <= 4:                                       # forwarding getter
            val = track(m)
            for i in m.ins:
                if i.op == "return-object":
                    v = val(i.k, i.regs[0])
                    if v and v[0] == "result" and v[1] != callee:
                        return self.of(v, depth + 1)
        return None

    def virtual(self, cls: str, rest: str):
        seen = 0
        while cls and seen < 8:
            m = self.dex.get(f"{cls}->{rest}")
            if m is not None:
                return m
            ci = self.dex.class_info(cls)
            cls = ci.get_superclassname() if ci else None
            seen += 1
        return None

    def instance(self, v, depth=0):
        """('sget', Owner->F T) -> the value <clinit> stores into F (usually ('new', C, args))."""
        if not v or depth > 3:
            return v
        if v[0] == "sget":
            name = v[1].split(" ")[0]
            owner = name.split("->")[0]
            ci = self.dex.get(f"{owner}-><clinit>()V")
            if ci is None:
                return None
            val = track(ci)
            for i in ci.ins:
                if i.op.startswith("sput-object") and i.arg.split(" ")[0] == name:
                    return self.instance(val(i.k, i.regs[0]), depth + 1)
            return None
        if v[0] == "result" and len(v) > 2 and v[2]:              # Companion getter
            m = self.dex.get(v[1])
            if m is not None and len(m.ins) <= 4:
                val = track(m)
                for i in m.ins:
                    if i.op == "return-object":
                        return self.instance(val(i.k, i.regs[0]), depth + 1)
        return v

    def instance_class(self, v) -> str | None:
        v = self.instance(v)
        if v and v[0] == "new":
            return v[1]
        if v and v[0] == "sget":
            return v[1].split(" ")[-1]
        return None

    def field_of(self, recv, fld: str, depth: int) -> str | None:
        inst = self.instance(recv)
        if not inst or inst[0] != "new" or inst[2] is None:
            return None
        key = (inst[1], tuple(map(str, inst[2])), fld)
        if key not in self._field_cache:
            self._field_cache[key] = self.ctor_field(inst[1], inst[2], fld, depth)
        return self._field_cache[key]

    def ctor_field(self, cls: str, args: list, fld: str, depth: int) -> str | None:
        """Value the constructor of `cls` stores into instance field `fld` (follows this()/super())."""
        if depth > 6:
            return None
        ctors = [m for m in self.dex.methods(cls) if m.name == "<init>" and len(params_of(m.desc)) == len(args)]
        up, n = cls, 0
        while not ctors and n < 4:                     # R8 drops a subclass constructor that only calls
            ci = self.dex.class_info(up)                # super(...): `new Sub` + `Super.<init>(…)`
            up = ci.get_superclassname() if ci else None
            if not up:
                break
            ctors = [m for m in self.dex.methods(up) if m.name == "<init>" and len(params_of(m.desc)) == len(args)]
            n += 1
        for m in ctors:
            base = m.nregs - m.nins
            vals = {f"v{base}": ("this",)}
            slot = base + 1
            for a, p in zip(args, params_of(m.desc)):
                vals[f"v{slot}"] = a
                slot += 2 if p in ("J", "D") else 1
            lin = track(m)
            for i in m.ins:
                if i.op.startswith("iput-object") and i.arg.split(" ")[0].endswith("->" + fld.split("->")[1]) and i.regs:
                    r = i.regs[0]
                    v = vals.get(r) or lin(i.k, r)
                    s = self.of(v, depth + 1)
                    if s is not None:
                        return s
                if i.op.startswith("invoke-direct") and "-><init>(" in i.arg and i.regs and \
                        vals.get(i.regs[0]) == ("this",):
                    sub = [vals.get(r) or lin(i.k, r) for r in i.regs[1:]]
                    s = self.ctor_field(i.arg.split("->")[0], sub, fld, depth + 1)
                    if s is not None:
                        return s
        return None


# ---------------------------------------------------------------- ComposableLambda by shape
def composable_lambda_types(dex: Dex, tree: dict) -> set[str]:
    """ComposableLambda implementation classes (+ the interfaces they implement), by shape:
    a constructor over exactly (int key, boolean tracked, Object block) in any order, and a method that
    takes the Composer (ui-tree's resolved Composer type). Plus the return types of ui-tree 'wrapper'
    emits (rememberComposableLambda). No names."""
    composer = tree.get("composer")
    out: set[str] = set()
    for n in tree["nodes"].values():
        for e in n["emits"]:
            if e["kind"] == "wrapper" and e.get("callee"):
                out.add(e["callee"].split(")")[-1])
    if not composer:
        return out
    # constructor (key, tracked, block) in any order; older Compose constructs (key, tracked) and sets
    # the block later. Several `invoke` arities that take the Composer make the shape specific.
    want = ({"I": 1, "Z": 1, "Ljava/lang/Object;": 1}, {"I": 1, "Z": 1})
    for cls, ems in dex.by_class.items():                    # descriptors only (no instruction parsing)
        ctor_ok = False
        composer_methods = 0
        for em in ems:
            desc = em.get_descriptor().replace(" ", "")
            if em.get_name() == "<init>":
                ps = params_of(desc)
                # newer Compose runtimes type the block as kotlin.Function: (int, boolean, <any reference>)
                refs = [p for p in ps if p.startswith("L")]
                ctor_ok = ctor_ok or any(collections.Counter(ps) == w for w in want) or \
                    (len(ps) == 3 and ps.count("I") == 1 and ps.count("Z") == 1 and len(refs) == 1)
            elif composer in desc:
                composer_methods += 1
        if ctor_ok and composer_methods >= 2:
            out.add(cls)
            ci = dex.class_info(cls)
            for itf in (ci.get_interfaces() or []) if ci else []:
                itf = itf if itf.startswith("L") else f"L{itf.replace('.', '/')};"
                ii = dex.class_info(itf)
                # the ComposableLambda interface extends several Function interfaces; a plain FunctionN
                # (single abstract method, no super-interfaces) would make every lambda look composable
                if ii is not None and len(ii.get_interfaces() or []) >= 2:
                    out.add(itf)
    return out


def _getter_field(dex: Dex, sig: str) -> str | None:
    """A short no-arg getter that returns a field: the field."""
    g = dex.get(sig)
    if g is None or len(g.ins) > 8:
        return None
    return next((i.arg.split(" ")[0] for i in g.ins if i.op.startswith(("sget-object", "iget-object"))), None)


def _stored(dex: Dex, fld: str):
    """Value stored into a field by its owner's <clinit> / <init>."""
    owner = fld.split("->")[0]
    for m in dex.methods(owner):
        if m.name not in ("<clinit>", "<init>"):
            continue
        val = None
        for i in m.ins:
            if i.op.startswith(("sput-object", "iput-object")) and i.arg.split(" ")[0] == fld:
                val = val or track(m)
                return val(i.k, i.regs[0])
    return None


def is_content(dex: Dex, v, cl: set[str], depth: int = 0) -> bool:
    """Composable content value (see module doc, 4.)."""
    if not v or depth > 3:
        return False
    if v[0] == "new":
        return v[1] in cl
    if v[0] == "result" and v[1]:
        if v[1].split(")")[-1] in cl:
            return True
        if v[1].split("(", 1)[1].startswith(")"):                 # getter (ComposableSingletons)
            f = _getter_field(dex, v[1])
            return bool(f) and is_content(dex, _stored(dex, f), cl, depth + 1)
        return False
    if v[0] == "sget":
        return v[1].split(" ")[-1] in cl or is_content(dex, _stored(dex, v[1].split(" ")[0]), cl, depth + 1)
    return False


def content_lambda(dex: Dex, v, cl: set[str], depth: int = 0) -> Lambda | None:
    """The lambda holding the content body (shape-only counterpart of detect._content_lambda)."""
    if not v or depth > 3:
        return None
    lam = _content_lambda(dex, v, cl)
    if lam is not None and not (v[0] == "new" and v[1] not in cl):
        return lam
    if v[0] == "result" and v[1] and v[1].split("(", 1)[1].startswith(")"):
        f = _getter_field(dex, v[1])
        st = _stored(dex, f) if f else None
        lam = content_lambda(dex, st, cl, depth + 1)
        if lam:
            lam.via = f"field {f}"
        return lam
    if v[0] == "sget":
        st = _stored(dex, v[1].split(" ")[0])
        lam = content_lambda(dex, st, cl, depth + 1)
        if lam:
            lam.via = f"field {v[1].split(' ')[0]}"
        return lam
    return None


# ---------------------------------------------------------------- the detector
class _Scan:
    def __init__(self, dex: Dex, tree: dict, cl: set[str], lib: set[str]):
        self.dex, self.tree, self.cl, self.lib = dex, tree, cl, lib
        self.strings = StringValues(dex)
        self.found: list[tuple] = []            # (route, lam, where, pc, callee, kind, cls)
        self.obj_fields: dict[str, set] = {}    # route string -> singleton fields of its route object
        self.graph_routes: dict[str, str] = {}
        self.unresolved: collections.Counter = collections.Counter()
        self.seen: set = set()
        self._lam: dict[str, bool] = {}
        self._new_idx = None
        self._call_idx = None

    # -- values
    def route_of(self, v) -> tuple[str, str] | None:
        """('str', route) | ('type', class) | ('obj', class) | None."""
        if not v:
            return None
        s = self.strings.of(v)
        if s is not None:
            return ("str", s)
        if v[0] == "class":
            return ("type", v[1])
        if v[0] == "result" and v[1] and len(v) > 2:
            ps = params_of(v[1][v[1].index("("):])
            if CLASS in ps and len(ps) <= 2:
                c = next((a[1] for a in v[2] if a and a[0] == "class"), None)
                if c:
                    return ("type", c)
        inst = self.strings.instance(v) if v[0] in ("sget", "result") else v
        if inst and inst[0] == "new" and inst[1] not in self.cl and not self.lambda_like(inst[1]):
            return ("obj", inst[1])
        if v[0] == "sget":
            t = v[1].split(" ")[-1]
            if t.startswith("L") and t not in self.cl and not self.lambda_like(t):
                return ("obj", t)
        return None

    def lambda_like(self, cls: str) -> bool:
        """Function-object shape: an erased `invoke` bridge, i.e. a method taking 1-4 Object parameters
        and returning Object (a data object's equals(Object) returns Z and does not count)."""
        if cls not in self._lam:
            self._lam[cls] = any(
                m.name not in ("<init>", "<clinit>") and m.desc.endswith(")Ljava/lang/Object;")
                and 1 <= len(params_of(m.desc)) <= 4 and all(p == "Ljava/lang/Object;" for p in params_of(m.desc))
                for m in self.dex.methods(cls))
        return self._lam[cls]

    def builder_lambdas(self, v, depth=0) -> list[Lambda]:
        """Non-composable lambda objects in a value (directly, or as an argument of a wrapping call)."""
        if not v or depth > 1:
            return []
        if v[0] == "sget":                                      # non-capturing lambda singleton
            v = self.strings.instance(v)
            if not v:
                return []
        if v[0] == "new" and v[1] not in self.cl and self.lambda_like(v[1]):
            return [Lambda(v[1], _ctor_args_class_id(self.dex, v[1], v[2]), None, "inline")]
        if v[0] == "result" and len(v) > 2:
            return [lam for a in v[2] for lam in self.builder_lambdas(a, depth + 1)]
        return []

    # -- scope walking
    def walk_lambda(self, lam: Lambda, kind: str, graph: str | None, depth: int) -> None:
        sig, region = lambda_body(self.tree, self.dex, lam)
        if sig is None:
            return
        m = self.dex.get(sig)
        if m is None:
            return
        if not params_of(m.desc):
            return
        self.walk(sig, region, 0, kind, graph, depth)

    def param_reg(self, m, idx: int) -> str | None:
        """Register holding parameter idx (0-based, receiver excluded) at method entry."""
        ps = params_of(m.desc)
        size = sum(2 if p in ("J", "D") else 1 for p in ps)
        static = m.nins == size
        slot = m.nregs - m.nins + (0 if static else 1)
        for k, p in enumerate(ps):
            if k == idx:
                return f"v{slot}"
            slot += 2 if p in ("J", "D") else 1
        return None

    def walk(self, sig: str, region, pidx: int, kind: str, graph: str | None, depth: int) -> None:
        key = (sig, region, pidx)
        if key in self.seen or depth > MAX_DEPTH:
            return
        self.seen.add(key)
        m = self.dex.get(sig)
        if m is None:
            return
        reg = self.param_reg(m, pidx)
        if reg is None:
            return
        disp = class_id_dispatch(m)
        first = min(r[0] for r in disp[1].values()) if disp else None
        breg = {reg}
        # the builder's type: declared parameter type, or (R8 erases it to Object) the type it is cast to.
        # A `new` of that type in the same scope is a nested graph builder (inline `navigation(start, route) { }`)
        ptype = params_of(m.desc)[pidx] if pidx < len(params_of(m.desc)) else None
        btypes = {ptype} if ptype and ptype != "Ljava/lang/Object;" else set()
        val = None
        for i in m.ins:
            if region and not (i.pc < (first if first is not None else region[0]) or region[0] <= i.pc < region[1]):
                continue
            op = i.op
            if op.startswith("move-object") and len(i.regs) == 2:
                if i.regs[1] in breg:
                    breg.add(i.regs[0])
                else:
                    breg.discard(i.regs[0])
                continue
            if op == "check-cast" and i.regs and i.regs[0] in breg:
                btypes.add(i.arg)
                continue
            if op == "new-instance" and i.regs and i.arg in btypes:
                breg.add(i.regs[0])                            # nested builder
                continue
            if op.startswith("invoke-direct") and "-><init>(" in i.arg and i.regs and i.regs[0] in breg:
                val = val or track(m)                          # nested builder (provider, start, route)
                rs = [self.route_id(r) for x in i.regs[1:] if (r := self.route_of(val(i.k, x))) and r[0] in ("str", "type")]
                if len(rs) >= 2 and rs[-1] != rs[0]:
                    self.graph_routes[rs[-1]] = rs[0]
                continue
            if op.startswith("invoke") and any(r in breg for r in i.regs) and "->" in i.arg and "(" in i.arg:
                val = val or track(m)
                self.call(m, i, val, breg, kind, graph, depth)
                continue
            if i.regs and not op.startswith(("invoke", "check-cast", "if-", "iput", "sput", "aput",
                                             "return", "throw", "monitor", "fill", "filled", "packed", "sparse")):
                breg.discard(i.regs[0])

    def object_route(self, i, vals, bpos):
        """A registration that receives a route OBJECT (a singleton of a sealed `Screen` class) and reads a
        String field from it inside the callee (`screen.route`): (that string, the singleton field).
        The string is the one the object's constructor chain stores into the field."""
        callee = self.dex.get(i.arg)
        if callee is None or not callee.ins:
            return None
        static = i.op.startswith("invoke-static")
        preg = {k: r for r, k in param_regs(callee).items()}
        for n, v in enumerate(vals):
            if n in bpos or not v or v[0] != "sget":
                continue
            fld_s = v[1].split(" ")[0]
            typ = v[1].split(" ")[-1]
            if fld_s.split("->")[0] != typ:                    # `static T T.INSTANCE`-style singleton only
                continue
            p = n if static else n - 1
            r = preg.get(p)
            if r is None:
                continue
            for x in callee.ins:
                if x.op.startswith("iget-object") and len(x.regs) == 2 and x.regs[1] == r \
                        and x.arg.endswith(" " + STRING):
                    st = self.strings.field_of(v, x.arg.split(" ")[0], 0)
                    if st:
                        return st, fld_s
        return None

    def call(self, m, i, val, breg, kind, graph, depth) -> None:
        vals = [val(i.k, r) for r in i.regs]
        bpos = [k for k, r in enumerate(i.regs) if r in breg]
        others = [v for k, v in enumerate(vals) if k not in bpos]
        lam = next((content_lambda(self.dex, v, self.cl) for v in others if is_content(self.dex, v, self.cl)), None)
        routes = [r for v in others if (r := self.route_of(v)) and r[0] in ("str", "type")]
        if lam is not None:
            if not routes:                                     # composable(screen = Screen.Home) { }: the route
                obj = self.object_route(i, vals, bpos)         # string is a field of a singleton route object
                if obj:
                    s_, fld = obj
                    routes = [("str", s_)]
                    self.obj_fields.setdefault(s_, set()).add(fld)
            if routes:
                self.found.append((routes[0], lam, m.sig, i.pc, i.arg, kind, graph))
            else:                                              # a registration whose route is not a constant
                self.unresolved[m.sig] += 1
                short = m.sig.split("->")[0].rsplit("/", 1)[-1].rstrip(";") + "." + m.sig.split("->")[1].split("(")[0]
                self.found.append((("?", f"?{short}@{i.pc}"), lam, m.sig, i.pc, i.arg, kind, graph))
            return
        inner = [b for v in others for b in self.builder_lambdas(v)]
        if inner and routes:                                   # nested graph: navigation(start, route) { }
            g = self.route_id(routes[-1])
            st = self.route_id(routes[0]) if len(routes) > 1 else None
            starts = [self.route_id(r) for v in others if (r := self.route_of(v)) and r[0] == "obj"]
            st = st or (starts[0] if starts else None)
            if g and st and g != st:
                self.graph_routes[g] = st
            for b in inner:
                self.walk_lambda(b, kind, g, depth + 1)
            return
        if inner:                                              # e.g. entryProvider-style nesting
            for b in inner:
                self.walk_lambda(b, kind, graph, depth + 1)
        callee = self.dex.get(i.arg)
        if callee is None or i.arg in self.lib or not callee.ins:
            return
        static = i.op.startswith("invoke-static")
        for k in bpos:
            p = k if static else k - 1
            if p >= 0:
                self.walk(i.arg, None, p, kind, graph, depth + 1)

    # -- start destination: values that are not plain tracked constants
    def _creations(self, cls: str) -> list[list]:
        """Tracked constructor-argument lists of every `new cls(...)` in the DEX (lazy index)."""
        if self._new_idx is None:
            self._new_idx = collections.defaultdict(list)
            for mm in self.dex.methods():
                val = None
                for i in mm.ins:
                    if i.op.startswith("invoke-direct") and "-><init>(" in i.arg and i.regs:
                        val = val or track(mm)
                        self._new_idx[i.arg.split("->")[0]].append(
                            (i.arg, [val(i.k, r) for r in i.regs[1:]]))
        return self._new_idx.get(cls, [])

    def _call_sites(self, sig: str) -> list[list]:
        """Tracked argument lists (receiver dropped) of every call to `sig` (lazy index)."""
        if self._call_idx is None:
            self._call_idx = collections.defaultdict(list)
            for mm in self.dex.methods():
                val = None
                for i in mm.ins:
                    if i.op.startswith("invoke") and "->" in i.arg:
                        self._call_idx[i.arg].append((mm, i))
        out = []
        for mm, i in self._call_idx.get(sig, [])[:20]:
            val = track(mm)
            regs = i.regs if i.op.startswith("invoke-static") else i.regs[1:]
            out.append([val(i.k, r) for r in regs])
        return out

    def field_values(self, fld: str) -> list:
        """Values stored into an instance field through a constructor parameter, over all creation sites."""
        owner, name = fld.split("->")[0], fld.split("->")[1].split(" ")[0]
        out = []
        for ctor_sig, args in self._creations(owner)[:20]:
            ctor = self.dex.get(ctor_sig)
            if ctor is None:
                continue
            for i in ctor.ins:
                if i.op.startswith("iput-object") and i.arg.split(" ")[0].endswith("->" + name) and i.regs:
                    p = self.param_index(ctor, i.regs[0])
                    if p is not None and p < len(args):
                        out.append(args[p])
        return out

    def param_index(self, m, reg: str) -> int | None:
        """Parameter index (receiver excluded) of a register at method entry, or None."""
        ps = params_of(m.desc)
        size = sum(2 if p in ("J", "D") else 1 for p in ps)
        static = m.nins == size
        slot = m.nregs - m.nins + (0 if static else 1)
        for k, p in enumerate(ps):
            if reg == f"v{slot}":
                return k
            slot += 2 if p in ("J", "D") else 1
        return None

    def arg_values(self, m, k: int, reg: str, val, depth: int = 0) -> list:
        """Possible values of `reg` before instruction k: the tracked value, else the definition found
        backwards (move / captured field / method parameter at its call sites), one level deep."""
        v = val(k, reg)
        if v is not None:
            return [v]
        if depth > 2:
            return []
        for j in range(k - 1, -1, -1):
            i = m.ins[j]
            if not i.regs or i.regs[0] != reg or i.op.startswith(("invoke", "if-", "iput", "sput", "aput")):
                continue
            if i.op.startswith("move-object") and len(i.regs) == 2:
                return self.arg_values(m, j, i.regs[1], val, depth)
            if i.op.startswith("iget-object"):
                return self.field_values(i.arg)
            return []
        p = self.param_index(m, reg)
        if p is None:
            return []
        out = []
        for args in self._call_sites(m.sig):
            if p < len(args) and args[p] is not None:
                out.append(args[p])
        return out

    def start_candidates(self, vals: list) -> list:
        """Route values among host arguments, also one level inside call results (a back stack
        built as rememberNavBackStack(Home) / mutableStateListOf(Home))."""
        out = []
        for v in vals:
            r = self.route_of(v)
            if r:
                out.append(r)
            if v and v[0] in ("result", "new") and len(v) > 2:
                out += [r2 for a in (v[2] or []) if (r2 := self.route_of(a))]
        return out

    def route_id(self, r) -> str | None:
        if not r:
            return None
        if r[0] in ("str", "?"):
            return r[1]
        label = _serial_name(self.dex, r[1])
        return label or f"type:{r[1]}"

    # -- Navigation 3 start key: the first key of the back stack the host displays
    def back_stack_keys(self, m, i, key_classes: set[str]) -> list[str]:
        """Navigation 3 has no start destination parameter: NavDisplay shows a back stack (its first
        argument: the back stack, the decorated entries, or a scene state built from them), and the
        stack starts with the key(s) it is created with: `rememberNavBackStack(Home)`,
        `mutableStateListOf(Home)`, `NavBackStack(Home)`, or an app wrapper that forwards a start key
        (`rememberNavigationState(Home, topLevelKeys)`). The first argument is followed backwards
        through call results (their return value, then their arguments in order), vararg arrays,
        moves, getters and fields (every store into the field) and parameters (the caller's argument
        at this call, else every call site). The first key class reached is the start.
        `key_classes`: classes of the detected Navigation 3 entries (or of their singletons)."""
        self._visit: set = set()
        regs = i.regs if i.op.startswith("invoke-static") else i.regs[1:]
        # the back stack is the first parameter of every NavDisplay overload, but R8 reorders parameters:
        # every argument is tried in order, the first one that leads to a key wins
        for r in regs:
            self._budget = 6000
            out = self._keys_at(m, i.k, r, key_classes, None, 0)
            if out:
                return out
        return []

    def _ptrack(self, m):
        cache = self.__dict__.setdefault("_pt", {})
        if m.sig not in cache:
            cache[m.sig] = track(m, params=True)
        return cache[m.sig]

    def _keys_at(self, m, k: int, reg: str, kc: set, bind, depth: int) -> list[str]:
        """Keys of the value in `reg` before instruction k of m. `bind`: parameter index ->
        (caller method, caller instruction index, caller register) for the call being followed."""
        key = (m.sig, k, reg, bind is not None)
        if key in self._visit or depth > 40 or self._budget <= 0:
            return []
        self._visit.add(key)                                  # cycle guard on the current path only
        self._budget -= 1
        try:
            v = self._ptrack(m)(k, reg) if k >= 0 else None
            if v is None:                                     # the defining instruction, backwards
                for j in range(k - 1, -1, -1):
                    x = m.ins[j]
                    if not x.regs or x.regs[0] != reg or x.op.startswith(("invoke", "if-", "iput", "sput", "aput", "check-cast")):
                        continue
                    if x.op.startswith("move-object") and len(x.regs) == 2:
                        return self._keys_at(m, j, x.regs[1], kc, bind, depth + 1)
                    if x.op.startswith("iget-object"):
                        fld = x.arg.split(" ")[0]
                        if len(x.regs) >= 2:            # obj.F: the constructor of obj's creation, bound to it
                            out = self._ctor_keys(m, j, x.regs[1], fld, kc, bind, depth + 1)
                            if out:
                                return out
                        return self._field_keys(fld, kc, depth + 1)
                    return []
                return []
            out = self._keys(m, k, v, kc, bind, depth)
            if out:
                return out
            # tracking is linear: a value set on another branch (`x = map.get(k); if (x == null) x =
            # emptyList()`) is overwritten. Other definitions of the register before k, nearest first.
            n = 0
            for j in range(k - 1, -1, -1):
                x = m.ins[j]
                if not x.regs or x.regs[0] != reg or x.op.startswith(("invoke", "if-", "iput", "sput", "aput",
                                                                       "check-cast")):
                    continue
                n += 1
                if n == 1:
                    continue                                  # the definition the tracked value came from
                if n > 4 or j + 1 >= len(m.ins):
                    break
                alt = self._ptrack(m)(j + 1, reg)
                if alt is not None and alt != v:
                    out = self._keys(m, j + 1, alt, kc, bind, depth + 1)
                    if out:
                        return out
            return []
        finally:
            self._visit.discard(key)

    def _keys(self, m, k: int, v, kc: set, bind, depth: int) -> list[str]:
        if not v or depth > 40 or self._budget <= 0:
            return []
        kind = v[0]
        if kind == "param":
            p = v[1]
            if bind is not None:
                if p in bind:
                    cm, ck, cr = bind[p]
                    return self._keys_at(cm, ck, cr, kc, None, depth + 1)
                return []
            for cm, ci in self._sites(m.sig):
                regs = ci.regs if ci.op.startswith("invoke-static") else ci.regs[1:]
                if p < len(regs):
                    out = self._keys_at(cm, ci.k, regs[p], kc, None, depth + 1)
                    if out:
                        return out
            return []
        if kind == "array":
            for e in v[2]:
                out = self._keys(m, k, e, kc, bind, depth + 1)
                if out:
                    return out
            return []
        if kind == "class":                                     # `entry<K>` registers a KClass; a back
            return []                                           # stack holds instances, never a class
        if kind == "sget":
            t = v[1].split(" ")[-1]
            if t in kc:
                return [t]
            st = self.strings.instance(v)
            if st and st is not v and st[0] == "new" and st[1] in kc:
                return [st[1]]
            return []
        if kind == "new":
            if v[1] in kc:
                return [v[1]]
            for a in v[2] or []:                               # NavBackStack(Home), State(start, …)
                out = self._keys(m, k, a, kc, bind, depth + 1)
                if out:
                    return out
            return self._filled(m, k, v[1], kc, bind, depth + 1)
        return self._keys_more(m, k, v, kc, bind, depth)

    def _filled(self, m, k: int, cls: str, kc: set, bind, depth: int) -> list[str]:
        """An object filled after its creation: R8 inlines `mutableStateListOf(Home)` into
        `l = new SnapshotStateList(); l.addAll(asList([Home]))`. Arguments of calls made on the object
        (as receiver) between its `new-instance` and instruction k."""
        for j in range(min(k, len(m.ins)) - 1, -1, -1):        # the nearest creation first
            x = m.ins[j]
            if x.op != "new-instance" or x.arg != cls or not x.regs:
                continue
            regs = {x.regs[0]}
            for y in m.ins[j + 1:k]:
                if y.op.startswith("move-object") and len(y.regs) == 2:
                    (regs.add if y.regs[1] in regs else regs.discard)(y.regs[0])
                    continue
                if y.op.startswith("invoke") and y.regs and any(r in regs for r in y.regs) and "-><init>(" not in y.arg:
                    # l.add(K) / l.addAll(src) / addAll(l, src): the other arguments of a call taking the object
                    for a in y.regs:
                        if a in regs:
                            continue
                        out = self._keys_at(m, y.k, a, kc, bind, depth + 1)
                        if out:
                            return out
                elif y.regs and y.regs[0] in regs and not y.op.startswith(("invoke", "if-", "iput", "sput", "aput",
                                                                            "check-cast", "return", "throw")):
                    regs.discard(y.regs[0])
        return []

    def _keys_more(self, m, k: int, v, kc: set, bind, depth: int) -> list[str]:
        kind = v[0]
        if kind == "result" and v[1] and "->" in v[1]:
            callee, args = v[1], (v[2] if len(v) > 2 else []) or []
            if callee.split(")")[-1] in kc and not any(a and a[0] == "class" for a in args):
                return [callee.split(")")[-1]]                  # a factory / Companion getter of a key class
            for a in args:                                       # a key given directly: rememberNavBackStack(Home)
                out = self._direct(a, kc)
                if out:
                    return out
            ci = self._call_ins(m, k, callee)
            cm = None if callee in self.lib or callee.startswith(("Ljava/", "Lkotlin/")) else self.dex.get(callee)
            getter = cm is not None and cm.ins and len(cm.ins) <= 6
            if getter:                                           # x.getBackStack(): its field first
                out = self._ret_keys(m, cm, ci, kc, depth)
                if out:
                    return out
            order = list(range(len(args)))
            if ci is not None and not ci.op.startswith("invoke-static") and len(order) > 1:
                order = order[1:] + order[:1]                    # map.get(key): the key before the receiver
            for n in order:                                      # the arguments, in order
                a = args[n]
                if a is None and ci is not None and n < len(ci.regs):
                    # untracked argument (a field read, …): resolved through its register at the call
                    out = self._keys_at(m, ci.k, ci.regs[n], kc, bind, depth + 1)
                else:
                    out = self._keys(m, k, a, kc, bind, depth + 1)
                if out:
                    return out
            # then the call's own return value, its parameters bound to this call's arguments
            # (not into library composables compose-widget-db names, e.g. rememberSceneState, nor the
            # Java / Kotlin runtime: their arguments are followed instead)
            if not getter:
                return self._ret_keys(m, cm, ci, kc, depth)
        return []

    def _ret_keys(self, m, cm, ci, kc: set, depth: int) -> list[str]:
        """Keys of what callee `cm` returns, its parameters bound to call `ci` in m."""
        if cm is None or not cm.ins or ci is None or len(cm.ins) > 400:
            return []
        regs = ci.regs if ci.op.startswith("invoke-static") else ci.regs[1:]
        b = {p: (m, ci.k, r) for p, r in enumerate(regs)}
        val = self._ptrack(cm)
        for x in cm.ins:
            if x.op == "return-object" and x.regs:
                rv = val(x.k, x.regs[0])
                out = self._keys(cm, x.k, rv, kc, b, depth + 1) if rv is not None else \
                    self._keys_at(cm, x.k, x.regs[0], kc, b, depth + 1)
                if out:
                    return out
        return []

    def _direct(self, v, kc: set, depth: int = 0) -> list[str]:
        """Keys held by a value itself (key object / singleton / class, or an array of them), no calls."""
        if not v or depth > 2:
            return []
        if v[0] == "array":
            return next((o for e in v[2] if (o := self._direct(e, kc, depth + 1))), [])
        if v[0] == "new" and v[1] in kc:
            return [v[1]]
        if v[0] == "sget" and v[1].split(" ")[-1] in kc:
            return [v[1].split(" ")[-1]]
        return []

    def _call_ins(self, m, k: int, callee: str):
        """The invoke of `callee` whose result is the value seen at instruction k (nearest before k)."""
        for j in range(min(k, len(m.ins)) - 1, -1, -1):
            x = m.ins[j]
            if x.op.startswith("invoke") and x.arg == callee:
                return x
        return None

    def _sites(self, sig: str) -> list:
        """(method, call) of every call to sig (lazy index over the DEX), at most 20."""
        if self._call_idx is None:
            self._call_sites(sig)
        return self._call_idx.get(sig, [])[:20]

    def _creations_of(self, m, k: int, reg: str, bind, depth: int) -> list:
        """(method, <init> call) creating the object held in `reg` before instruction k of m: a `new` in
        m, or (through moves, fields, parameters) one elsewhere. Bounded."""
        if depth > 8 or self._cbudget <= 0:
            return []
        self._cbudget -= 1                                    # own budget: must not starve the key search
        v = self._ptrack(m)(k, reg) if k >= 0 else None
        if v is not None:
            if v[0] == "new":
                for j in range(k - 1, -1, -1):
                    x = m.ins[j]
                    if x.op.startswith("invoke-direct") and x.arg.startswith(v[1] + "-><init>(") and x.regs \
                            and self._ptrack(m)(j, x.regs[0]) is not None:
                        return [(m, x)]
                return []
            if v[0] == "param":
                if bind is not None:
                    if v[1] in bind:
                        cm, ck, cr = bind[v[1]]
                        return self._creations_of(cm, ck, cr, None, depth + 1)
                    return []
                out = []
                for cm, ci in self._sites(m.sig)[:5]:
                    regs = ci.regs if ci.op.startswith("invoke-static") else ci.regs[1:]
                    if v[1] < len(regs):
                        out += self._creations_of(cm, ci.k, regs[v[1]], None, depth + 1)
                return out
            if v[0] == "result" and v[1] and "->" in v[1] and not v[1].startswith(("Ljava/", "Lkotlin/")):
                # created inside the callee (an inlined rememberNavBackStack(...) factory): its return value,
                # its parameters bound to this call
                cm, ci = self.dex.get(v[1]), self._call_ins(m, k, v[1])
                if cm is None or not cm.ins or ci is None or len(cm.ins) > 400:
                    return []
                regs = ci.regs if ci.op.startswith("invoke-static") else ci.regs[1:]
                b = {p: (m, ci.k, r) for p, r in enumerate(regs)}
                out = []
                for x in cm.ins:
                    if x.op == "return-object" and x.regs:
                        out += self._creations_of(cm, x.k, x.regs[0], b, depth + 1)
                return out
            return []
        for j in range(k - 1, -1, -1):
            x = m.ins[j]
            if not x.regs or x.regs[0] != reg or x.op.startswith(("invoke", "if-", "iput", "sput", "aput", "check-cast")):
                continue
            if x.op.startswith("move-object") and len(x.regs) == 2:
                return self._creations_of(m, j, x.regs[1], bind, depth + 1)
            if x.op.startswith(("iget-object", "sget-object")):
                idx = self._put_index()
                out = []
                for mm, y in idx.get(x.arg.split(" ")[0], [])[:5]:
                    out += self._creations_of(mm, y.k, y.regs[0], None, depth + 1)
                return out
            return []
        return []

    def _ctor_keys(self, m, k: int, reg: str, fld: str, kc: set, bind, depth: int) -> list[str]:
        """Keys of field `fld` of the object in `reg`: the value its constructor stores, with the
        constructor's parameters bound to the creation call's arguments (follows this()/super())."""
        name = "->" + fld.split("->")[1]
        self._cbudget = 150
        for cm, ci in self._creations_of(m, k, reg, bind, 0):
            out = self._ctor_store(cm, ci, name, kc, depth, 0)
            if out:
                return out
        return []

    def _ctor_store(self, cm, ci, name: str, kc: set, depth: int, hops: int) -> list[str]:
        ctor = self.dex.get(ci.arg)
        if ctor is None or hops > 3:
            return []
        b = {p: (cm, ci.k, r) for p, r in enumerate(ci.regs[1:])}
        this = f"v{ctor.nregs - ctor.nins}"                      # receiver register at entry
        for x in ctor.ins:
            if x.op.startswith("iput-object") and x.arg.split(" ")[0].endswith(name) and len(x.regs) >= 2 \
                    and x.regs[1] == this:
                out = self._keys_at(ctor, x.k, x.regs[0], kc, b, depth + 1)
                if out:
                    return out
            if x.op.startswith("invoke-direct") and "-><init>(" in x.arg and x.regs and x.regs[0] == this:
                # this(...) / super(...): its arguments are values of this constructor
                sub = self._ctor_store_delegate(ctor, x, b, name, kc, depth, hops)
                if sub:
                    return sub
        return []

    def _ctor_store_delegate(self, ctor, x, b, name, kc, depth, hops):
        nxt = self.dex.get(x.arg)
        if nxt is None:
            return []
        b2 = {p: (ctor, x.k, r) for p, r in enumerate(x.regs[1:])}
        this = f"v{nxt.nregs - nxt.nins}"
        for y in nxt.ins:
            if y.op.startswith("iput-object") and y.arg.split(" ")[0].endswith(name) and len(y.regs) >= 2 \
                    and y.regs[1] == this:
                v = self._ptrack(nxt)(y.k, y.regs[0])
                if v and v[0] == "param" and v[1] in b2:            # param of the delegate -> value in ctor
                    cm2, ck2, cr2 = b2[v[1]]
                    return self._keys_at(cm2, ck2, cr2, kc, b, depth + 1)
                return self._keys_at(nxt, y.k, y.regs[0], kc, b2, depth + 1)
        return []

    def _put_index(self):
        idx = self.__dict__.get("_puts")
        if idx is None:
            idx = collections.defaultdict(list)
            for mm in self.dex.methods():
                for x in mm.ins:
                    if x.op.startswith(("iput-object", "sput-object")) and x.regs:
                        idx[x.arg.split(" ")[0]].append((mm, x))
            self._puts = idx
        return idx

    def _field_keys(self, fld: str, kc: set, depth: int) -> list[str]:
        """Keys of every value stored into an instance / static field (constructor parameter -> the
        creation sites' arguments)."""
        idx = self._put_index()
        owner = fld.split("->")[0]
        # the owner's constructors first (R8 merges classes, so a shared field is also stored elsewhere)
        puts = sorted(idx.get(fld, []), key=lambda t: (t[0].cls != owner, t[0].name != "<init>"))
        for mm, x in puts[:20]:
            out = self._keys_at(mm, x.k, x.regs[0], kc, None, depth + 1)
            if out:
                return out
        return []


def detect(dex: Dex, tree: dict, cl: set[str], key_classes: set[str] | None = None):
    """-> (destinations, registration callees, graph_routes {graph: start}, host_starts, unresolved,
    hosts) (same contract as nav_named.detect, plus the host list for the summary).
    `key_classes`: route classes found elsewhere (detect.typed_destinations), used to resolve the
    start key of Navigation 3 hosts (`hosts[].start_key`)."""
    nodes = tree["nodes"]
    cw = tree.get("cwdb_methods") or {}
    lib = {e["callee"] for n in nodes.values() for e in n["emits"] if e.get("named_by") and e.get("callee")}
    lib |= set(cw)
    scan = _Scan(dex, tree, cl, lib)
    hosts, host_starts = [], set()
    host_methods = {mm: HOSTS[v[0]] for mm, v in cw.items() if v and v[0] in HOSTS}
    host_names = {mm: cw[mm][0] for mm in host_methods}
    # Kotlin multi-file facades: compose-widget-db names the part class (`NavDisplayKt__NavDisplayKt`),
    # the app calls the facade (`NavDisplayKt`), a short method with the same name and descriptor that
    # only forwards to the part. Matched by shape (same name + descriptor + forwarding call).
    if host_methods:
        by_tail = {mm.split("->")[1]: mm for mm in host_methods}
        for m in dex.methods():
            if m.sig in host_methods or len(m.ins) > 6:
                continue
            h = by_tail.get(m.sig.split("->")[1])
            if h and any(i.op.startswith("invoke") and i.arg == h for i in m.ins):
                host_methods[m.sig] = host_methods[h]
                host_names[m.sig] = host_names[h]
                lib.add(m.sig)
    # library code calling a host (its own overloads, or NavDisplay internals R8 inlined into a library
    # lambda such as AnimatedContent's): a caller in a class (or nested in a class) that holds a
    # composable compose-widget-db names. App classes hold none.
    host_classes = {mm.split("->")[0] for mm in host_methods}
    lib_classes = host_classes | {mm.split("->")[0] for mm in cw}

    # lambdas the library host creates for itself (R8 moves NavDisplay internals into such classes,
    # obfuscated, so they cannot be told apart by name): classes instantiated inside a host method
    for hm in [h for h, k in host_methods.items() if k == "nav3"]:
        m0 = dex.get(hm)
        for x in (m0.ins if m0 else []):
            if x.op == "new-instance":
                lib_classes.add(x.arg)
            elif x.op.startswith("sget-object") and x.arg.split(" ")[-1] == x.arg.split("->")[0]:
                lib_classes.add(x.arg.split("->")[0])

    def library_caller(cls: str, kind: str) -> bool:
        if kind != "nav3":                 # Navigation-Compose: unchanged (no class filter); R8 merges app
            return False                   # lambdas into classes the library also creates
        return cls in lib_classes or ("$" in cls and cls.split("$")[0] + ";" in lib_classes)
    calls = []
    if host_methods:                       # every DEX call into a method compose-widget-db names NavHost / NavDisplay
        for m in dex.methods():
            if m.sig in lib:
                continue
            for i in m.ins:
                if i.op.startswith("invoke") and i.arg in host_methods and not library_caller(m.cls, host_methods[i.arg]):
                    calls.append((m, i, host_methods[i.arg], host_names[i.arg]))
    else:                                  # tree without cwdb_methods: emits named by compose-widget-db
        for sig, n in nodes.items():
            if sig in lib:
                continue
            for e in n["emits"]:
                kind = HOSTS.get(e.get("name") or "")
                if not kind or not (e.get("named_by") or "").startswith("cwdb") or not e.get("callee"):
                    continue
                m = dex.get(sig)
                i = next((x for x in (m.ins if m else []) if x.op.startswith("invoke") and x.arg == e["callee"]), None)
                if i is not None:
                    calls.append((m, i, kind, e["name"]))
    for m, i, kind, hname in calls:
        sig = m.sig
        val = track(m)
        # every argument, resolved also through moves, captured fields and caller arguments: a wrapper
        # host (e.g. a library composable that forwards its builder parameter to NavHost) leads back to
        # the app's builder lambda and start value. Starts are kept below only if they name a route.
        wide = [x for r in i.regs for x in scan.arg_values(m, i.k, r, val)]
        lams = list({(b.cls, b.class_id): b for v in wide for b in scan.builder_lambdas(v)}.values())
        starts = scan.start_candidates(wide)
        hosts.append({"method": sig, "pc": i.pc, "host": hname, "kind": kind, "builders": [b.cls for b in lams],
                      "start": [list(s) for s in starts]})
        if kind != "nav3":                 # Navigation 3: the start is the back stack's first key (below)
            for s in starts:
                host_starts.add(scan.route_id(s))
        for b in lams:
            scan.walk_lambda(b, kind, None, 0)
    # Navigation-Compose start given as `startDestination = Screen.Home.route` (a String field read from a
    # route-object singleton): the route registered for that object
    obj_route = {f: r for r, fs in scan.obj_fields.items() for f in fs}
    if obj_route:
        for (m, i, kind, hname), h in zip(calls, hosts):
            if kind == "nav3":
                continue
            val = track(m)
            for r in i.regs:
                for j in range(i.k - 1, -1, -1):
                    x = m.ins[j]
                    if not x.regs or x.regs[0] != r or x.op.startswith(("invoke", "if-", "iput", "sput",
                                                                         "aput", "check-cast")):
                        continue
                    if x.op.startswith("iget-object") and len(x.regs) == 2 and x.arg.endswith(" " + STRING):
                        o = val(j, x.regs[1])
                        if o and o[0] == "sget" and o[1].split(" ")[0] in obj_route:
                            host_starts.add(obj_route[o[1].split(" ")[0]])
                            h["start"].append(["obj-route", obj_route[o[1].split(" ")[0]]])
                    break
    # Navigation 3 start keys, per host (nested NavDisplays have their own back stack)
    kc = set(key_classes or ()) | {rt[1] for (rt, *_r) in scan.found if rt[0] == "type"}
    if kc:
        for (m, i, kind, hname), h in zip(calls, hosts):
            if kind != "nav3":
                continue
            ks = scan.back_stack_keys(m, i, kc)
            if ks:
                h["start_key"] = scan.route_id(("type", ks[0]))
                h["start_via"] = "back-stack"
            elif h["start"]:                 # fallback: a route value among the host's own arguments
                h["start_key"] = scan.route_id(tuple(h["start"][0]))
                h["start_via"] = "host-argument"
    for h in hosts:
        if h["kind"] == "nav3" and not h.get("start_key"):
            for s in h["start"]:
                host_starts.add(scan.route_id(tuple(s)))
    dests, regs = [], set()
    seen = set()
    for (rt, lam, where, pc, callee, kind, graph) in scan.found:
        route = scan.route_id(rt)
        key = (route, lam.cls, lam.class_id)
        if key in seen:
            continue
        seen.add(key)
        body, region = lambda_body(tree, dex, lam)
        regs.add(callee)
        typed = rt[0] == "type"
        dkind = ("nav3-entry" if kind == "nav3" else "type-safe") if typed else \
            ("unresolved-route" if rt[0] == "?" else "nav2-composable")
        reg = {"method": where, "pc": pc, "callee": callee, "anchor": "cwdb-host"}
        inst = sorted(scan.obj_fields.get(route, ())) if rt[0] == "str" else []
        if typed:
            reg["class"] = rt[1]
            inst = [i.arg.split(" ")[0] for mm in dex.methods(rt[1]) if mm.name == "<clinit>"
                    for i in mm.ins if i.op.startswith("sput-object") and i.arg.startswith(rt[1] + "->")
                    and i.arg.endswith(" " + rt[1])]
        dests.append(Destination(
            kind=dkind, route=route, label=rt[1] if typed else None,
            graph=graph or (route.split("/")[0] if rt[0] == "str" and "/" in route else None),
            registration=reg,
            content={"method": body, "region": region, "lambda_class": lam.cls,
                     "class_id": lam.class_id, "lambda_key": lam.key, "via": lam.via},
            instance_fields=inst))
    # starts given as an object / KClass: the route of that class
    by_label = {d.label: d.route for d in dests if d.label}
    # a start given as a route object (startDestination = Screen.Home.route): the route of that object
    by_label.update({f.split("->")[0]: r for r, fs in scan.obj_fields.items() for f in fs})
    known = {d.route for d in dests} | set(scan.graph_routes)
    fixed = set()
    for s in host_starts:
        s = by_label.get(s[5:], s) if s and s.startswith("type:") else s
        if s in known:                                          # e.g. not the Modifier argument
            fixed.add(s)
    if not fixed:
        # R8 propagates a constant start route into the (single-use) NavHost method: the caller passes null
        # and the library body holds the literal. Exactly one known route literal in the callee is the start.
        for (m, i, kind, hname) in calls:
            if kind == "nav3":
                continue
            cm = dex.get(i.arg)
            lits = {x.arg for x in (cm.ins if cm else []) if x.op.startswith("const-string") and x.arg in known}
            if len(lits) == 1:
                fixed |= lits
    return dests, regs, scan.graph_routes, fixed, dict(scan.unresolved), hosts

