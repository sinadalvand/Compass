# Vendored unchanged from ../ui-navigation-path/navpath/detect.py
"""Find navigation destinations and transitions in the DEX (docs/navigation): only anchors that
survive R8 are used - route string literals, ComposableLambda construction, class-id switches,
destination singletons - never class or method names of the app or of AndroidX."""
from __future__ import annotations

import collections
import re
from dataclasses import dataclass, field

from .dex import Dex, Method, class_id_dispatch, in_region, params_of, track

ROUTE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:[/.][a-z0-9_{}?=&-]+)*$")
LABEL_RE = re.compile(r"^[A-Z][A-Za-z0-9]+$")
NAV_STRINGS = ("Destination already has a parent set", "Cannot have an empty start destination route",
               "Destinations must have an id or route")
FINGERPRINTS = {
    "nav2": "android-app://androidx.navigation/",
    "nav3": "Unknown screen ",
    "nav-start": "Cannot have an empty start destination route",
}


@dataclass
class Lambda:
    """A composable content lambda: the method holding its body and, for R8-merged lambda
    classes, the class id that selects its case."""
    cls: str
    class_id: int | None
    key: int | None
    via: str                     # 'inline' | 'static-field <field>'


@dataclass
class Destination:
    kind: str                    # 'nav2-composable' | 'destination-object'
    route: str
    label: str | None = None     # e.g. data-object toString literal
    graph: str | None = None
    registration: dict = field(default_factory=dict)   # where it was found (method sig, pc)
    content: dict = field(default_factory=dict)        # method sig + region of the screen root
    class_id: int | None = None
    instance_fields: list = field(default_factory=list)


# ---------------------------------------------------------------- helpers
_CL_CACHE: dict = {}


def composable_lambda_classes(tree: dict, dex: Dex | None = None) -> set[str]:
    """ComposableLambda type = return type of the 'wrapper' emits (rememberComposableLambda).
    1-compass-static: no runtime names; with `dex`, also the classes of ComposableLambda *shape*
    (nav_shape.composable_lambda_types), so noR8 and R8full builds get the same set."""
    if dex is not None:
        key = (id(tree), id(dex))                           # cleared per APK (compass_static.reset_caches)
        if key not in _CL_CACHE:
            from .nav_shape import composable_lambda_types
            _CL_CACHE[key] = composable_lambda_types(dex, tree)
        return _CL_CACHE[key]
    out = set()
    for n in tree["nodes"].values():
        for e in n["emits"]:
            if e["kind"] == "wrapper" and e.get("callee"):
                out.add(e["callee"].split(")")[-1])
    return out


def _lambda_from_value(dex: Dex, v, cl_types: set[str], depth=0) -> Lambda | None:
    if not v:
        return None
    if v[0] == "new" and v[1] in cl_types and v[2]:
        key = v[2][0][1] if v[2][0] and v[2][0][0] == "const" else None
        inner = v[2][-1]
        if inner and inner[0] == "new":
            cid = None
            if inner[2] and inner[2][-1] and inner[2][-1][0] == "const":
                init = _init_desc(dex, inner[1])
                if init and params_of(init)[-1:] in (["B"], ["I"], ["S"]):
                    cid = inner[2][-1][1]
            return Lambda(inner[1], cid, key, "inline")
        if inner and inner[0] == "sget":
            return _lambda_from_field(dex, inner[1], cl_types, depth + 1, key)
    if v[0] == "sget" and depth < 3:
        return _lambda_from_field(dex, v[1], cl_types, depth + 1)
    return None


def _init_desc(dex: Dex, cls: str) -> str | None:
    for em in dex.by_class.get(cls, []):
        if em.get_name() == "<init>":
            return em.get_descriptor().replace(" ", "")
    return None


def _lambda_from_field(dex: Dex, fld: str, cl_types, depth, key=None) -> Lambda | None:
    """Static field holding a lambda (ComposableSingletons): find the sput that fills it."""
    name = fld.split(" ")[0]
    owner = name.split("->")[0]
    for m in dex.methods(owner):
        val = None
        for i in m.ins:
            if i.op.startswith("sput-object") and i.arg.split(" ")[0] == name:
                val = track(m)(i.k, i.regs[0])
                break
        if val:
            lam = _lambda_from_value(dex, val, cl_types, depth)
            if lam:
                lam.via = f"static-field {name}"
                if key is not None and lam.key is None:
                    lam.key = key
                return lam
    return None


def lambda_body(tree: dict, dex: Dex, lam: Lambda) -> tuple[str | None, tuple | None]:
    """ui-tree node that holds the lambda body (+ the class-id region inside it)."""
    cands = [s for s, n in tree["nodes"].items()
             if s.startswith(lam.cls + "->") and n["cls"] == "LAMBDA_BODY"]
    if not cands:
        cands = [s for s in tree["nodes"] if s.startswith(lam.cls + "->")]
    if cands:
        sig = max(cands, key=lambda s: len(tree["nodes"][s]["emits"]))
    else:
        # merged non-capturing lambdas may hold no ui-tree node (no restart group of their own):
        # take the class's largest non-constructor method from the DEX
        ms = [m for m in dex.methods(lam.cls) if not m.name.startswith("<")]
        if not ms:
            return None, None
        sig = max(ms, key=lambda m: len(m.ins)).sig
    region = None
    m = dex.get(sig)
    if m is not None and lam.class_id is not None:
        disp = class_id_dispatch(m)
        if disp:
            regions = disp[1]
            region = regions.get(lam.class_id, regions.get(-1))
    return sig, region


# ---------------------------------------------------------------- Nav2 string routes
def nav_library_classes(dex: Dex) -> set[str]:
    """Classes of the (renamed) Navigation library: they hold its error/deep-link strings."""
    out = set()
    for m in dex.methods():
        for i in m.ins:
            if i.op.startswith("const-string") and (i.arg.startswith(FINGERPRINTS["nav2"]) or
                                                    i.arg.startswith(NAV_STRINGS)):
                out.add(m.cls)
                break
    return out


def nav2_destinations(dex: Dex, tree: dict) -> tuple[list[Destination], set[str]]:
    """invoke(<nav builder>, const-string route, ..., <ComposableLambda>) -> composable(route).
    The builder parameter type must be a Navigation library class (fingerprints), which keeps
    LazyList item(key) { } calls out."""
    cl_types = composable_lambda_classes(tree, dex)
    nav_classes = nav_library_classes(dex)
    found = collections.defaultdict(list)
    for m in dex.methods():
        if not any(i.op.startswith("const-string") for i in m.ins):
            continue
        val = None
        for i in m.ins:
            if not i.op.startswith("invoke") or len(i.regs) < 2 or "(" not in i.arg:
                continue
            ps = params_of(i.arg[i.arg.index("("):])
            if "Ljava/lang/String;" not in ps or not any(p in nav_classes for p in ps):
                continue
            val = val or track(m)
            regs = i.regs[1:] if not i.op.startswith("invoke-static") else i.regs
            if len(regs) != len(ps):
                regs = i.regs[-len(ps):]
            route = lam = None
            for r, p in zip(regs, ps):
                v = val(i.k, r)
                if p == "Ljava/lang/String;" and v and v[0] == "str":
                    route = v[1]
                # 1-compass-static: the content is recognised by its VALUE (R8 may retype the parameter
                # to an obfuscated Function supertype)
                if lam is None and _is_content(dex, v, cl_types):
                    lam = _lambda_from_value(dex, v, cl_types) or _content_lambda(dex, v, cl_types)
            if route is not None and lam is not None:
                found[i.arg].append((route, lam, m.sig, i.pc))
    regs = set(found)
    out = []
    for callee, items in found.items():
        for route, lam, where, pc in items:
            body, region = lambda_body(tree, dex, lam)
            out.append(Destination(
                kind="nav2-composable", route=route,
                graph=route.split("/")[0] if "/" in route else None,
                registration={"method": where, "pc": pc, "callee": callee},
                content={"method": body, "region": region, "lambda_class": lam.cls,
                         "class_id": lam.class_id, "lambda_key": lam.key, "via": lam.via}))
    return out, regs


# ---------------------------------------------------------------- destination objects
def _string_returns(m: Method) -> dict[int, tuple[str, int]]:
    """()String method returning literals, possibly per class id -> {class_id: (literal, pc)}."""
    disp = class_id_dispatch(m)
    lits = [(i, m.ins[k + 1]) for k, i in enumerate(m.ins[:-1])
            if i.op.startswith("const-string") and m.ins[k + 1].op == "return-object"]
    if not lits:
        return {}
    if disp:
        out = {}
        for cid, region in disp[1].items():
            for i, _ in lits:
                if in_region(i, region):
                    out[cid] = (i.arg, i.pc)
                    break
        return out
    if len(lits) == 1:
        return {None: (lits[0][0].arg, lits[0][0].pc)}
    return {}


def _string_returns_dex(dex: Dex, m: Method, depth: int = 0) -> dict[int, tuple[str, int]]:
    """_string_returns, plus the non-minified shape (1-compass-static): `sget-object F; return-object`
    where the static String field F is filled in its class's <clinit> by a const-string or by the
    result of another ()String getter (Compose Destinations: route = getBaseRoute(), baseRoute = "x/y").
    R8 inlines this into a literal return, so only R8 builds matched before."""
    out = _string_returns(m)
    if out or depth > 3 or len(m.ins) > 4:
        return out
    for k, i in enumerate(m.ins[:-1]):
        if i.op.startswith("sget-object") and m.ins[k + 1].op == "return-object" \
                and i.arg.endswith(" Ljava/lang/String;"):
            v = _static_string(dex, i.arg.split(" ")[0], depth + 1)
            if v is not None:
                return {None: (v, i.pc)}
    return {}


def _static_string(dex: Dex, fld: str, depth: int) -> str | None:
    """Value a <clinit> stores into the static String field `Lcls;->name`: a literal, or a ()String
    getter's result (resolved recursively)."""
    cls = fld.split("->")[0]
    ci = dex.get(f"{cls}-><clinit>()V")
    if ci is None:
        return None
    last: dict[str, tuple] = {}                     # register -> ('lit', s) | ('call', sig)
    for k, i in enumerate(ci.ins):
        if i.op.startswith("const-string") and i.regs:
            last[i.regs[0]] = ("lit", i.arg)
        elif i.op.startswith("move-result-object") and i.regs and k > 0 and ci.ins[k - 1].op.startswith("invoke"):
            last[i.regs[0]] = ("call", ci.ins[k - 1].arg)
        elif i.op.startswith("sput-object") and i.regs and i.arg.split(" ")[0] == fld:
            src = last.get(i.regs[0])
            if src is None:
                return None
            if src[0] == "lit":
                return src[1]
            g = src[1]
            if g.endswith("()Ljava/lang/String;") and (gm := dex.get(g)) is not None:
                r = _string_returns_dex(dex, gm, depth)
                return r[None][0] if None in r else None
            return None
    return None


def _content_shape(desc: str, composer: str) -> bool:
    """Destination.Content(scope, Composer, $changed)V. R8 full mode reorders parameters and drops unused ones,
    so accept the Composer anywhere among 2-3 params, with at most one other non-int param."""
    if not desc.endswith(")V"):
        return False
    ps = params_of(desc)
    return (ps.count(composer) == 1 and 2 <= len(ps) <= 3
            and sum(p not in (composer, "I") for p in ps) <= 1)


def destination_objects(dex: Dex, tree: dict) -> list[Destination]:
    composer = tree["composer"]
    nodes = tree["nodes"]
    out = []
    for cls, ems in dex.by_class.items():
        str_methods = [em for em in ems if em.get_descriptor().replace(" ", "") == "()Ljava/lang/String;"]
        if not str_methods:
            continue
        content = [f"{cls}->{em.get_name()}{em.get_descriptor().replace(' ', '')}" for em in ems
                   if _content_shape(em.get_descriptor().replace(" ", ""), composer)]
        content = [c for c in content if c in nodes]
        if not content:
            continue
        routes, labels = {}, {}
        for em in str_methods:
            m = dex.get(f"{cls}->{em.get_name()}()Ljava/lang/String;", em)
            lits = _string_returns_dex(dex, m) if m else {}
            if lits and all(ROUTE_RE.match(s) for s, _ in lits.values()):
                # prefer the method whose routes carry argument templates (full route)
                if not routes or any("{" in s for s, _ in lits.values()):
                    routes = {cid: (s, m.sig, pc) for cid, (s, pc) in lits.items()}
            elif lits and all(LABEL_RE.match(s) for s, _ in lits.values()):
                labels = {cid: s for cid, (s, _) in lits.items()}
        if not routes:
            continue
        cm = dex.get(content[0])
        disp = class_id_dispatch(cm) if cm else None
        fields = _instance_fields(dex, cls)
        known = set(routes)
        # an instance built with a class id outside the switch keys runs the default case
        fields = {f: (c if c in known else -1 if -1 in known else c) for f, c in fields.items()}
        for cid, (route, rsig, rpc) in sorted(routes.items(), key=lambda x: (x[0] is None, x[0] or 0)):
            region = disp[1].get(cid, disp[1].get(-1)) if (disp and cid is not None) else None
            out.append(Destination(
                kind="destination-object", route=route, label=labels.get(cid),
                graph=route.split("/")[0] if "/" in route else None,
                registration={"method": rsig, "pc": rpc, "class": cls},
                content={"method": content[0], "region": region},
                class_id=cid,
                instance_fields=[f for f, c in fields.items() if c == cid or (cid is None and c is None)]))
    return out


def _id_param(dex: Dex, cls: str, ctor_sig: str) -> int | None:
    """Constructor parameter stored into the class's class-id dispatch field (R8 puts the id at
    any position; changed from ui-navigation, which assumed the last argument)."""
    fld = next((d[0] for x in dex.methods(cls) if (d := class_id_dispatch(x))), None)
    ctor = dex.get(ctor_sig)
    if fld is None or ctor is None:
        return None
    first = ctor.nregs - ctor.nins
    ps = params_of(ctor_sig[ctor_sig.index("("):])
    for i in ctor.ins:
        if i.op.startswith("iput") and i.arg.split(" ")[0] == fld and i.regs:
            r = i.regs[0]
            n = (int(r[1:]) - first) if r.startswith("v") else int(r[1:])
            acc = 1                                             # p0 = this
            for k, t in enumerate(ps):
                if acc == n:
                    return k
                acc += 2 if t in ("J", "D") else 1
    return None


def _instance_fields(dex: Dex, cls: str) -> dict[str, int | None]:
    """static singleton fields of the class -> class id they were constructed with."""
    out = {}
    for m in dex.methods(cls):
        if m.name != "<clinit>":
            continue
        val = track(m)
        for i in m.ins:
            if i.op.startswith("sput-object") and i.arg.startswith(cls + "->"):
                v = val(i.k, i.regs[0])
                if v and v[0] == "new" and v[1] == cls:
                    ctor = next((x for x in m.ins[i.k::-1] if x.op.startswith("invoke-direct")
                                 and x.arg.startswith(cls + "-><init>")), None)
                    pos = _id_param(dex, cls, ctor.arg) if ctor else None
                    args = v[2] or []
                    if pos is not None and pos < len(args) and args[pos] and args[pos][0] == "const":
                        cid = args[pos][1]
                    else:
                        cid = args[-1][1] if args and args[-1] and args[-1][0] == "const" else None
                    out[i.arg.split(" ")[0]] = cid
    return out


# ---------------------------------------------------------------- transitions
def transitions(dex: Dex, tree: dict, dests: list[Destination], registration_callees: set[str],
                aliases: dict | None = None, strings=None):
    """navigate(...) sites: a route literal passed to a non-composable call that is not the
    registration itself, or a read of a destination singleton outside its own class."""
    composer = tree["composer"]
    # route literals of EVERY destination (changed from ui-navigation, which used Nav2 routes only):
    # R8 inlines `XDestination.route` / devirtualises Navigator methods, leaving the literal at the
    # navigate call. The base route (before `?` / `/{`) counts too.
    routes = {}
    typed = [d for d in dests if d.kind in ("type-safe", "nav3-entry")]
    for d in dests:
        if d in typed or d.route.startswith("?"):
            continue                                        # a type route / unresolved route has no route string
        routes.setdefault(d.route, d.route)
        base = re.split(r"[?]|/\{", d.route)[0]
        if base:
            routes.setdefault(base, d.route)
    known_routes = set(routes.values())
    for g, st in (aliases or {}).items():                  # 1-compass-static: nested graph route -> start
        if st in known_routes:
            routes.setdefault(g, st)
    bases = sorted(((re.split(r"[?]|/\{", r)[0], r) for r in routes.values() if "{" in r or "?" in r),
                   key=lambda x: -len(x[0]))
    field_to = {f: d for d in dests for f in d.instance_fields}
    dest_classes = {d.registration.get("class") for d in dests if d.kind in ("destination-object", "type-safe", "nav3-entry")}
    # type routes: creating the route / key object (navigate(Detail(id)), backStack.add(Key)) is the
    # navigation; serializer classes (they hold the serialName) and the route class itself do not count
    typed_cls = {d.registration["class"]: d.route for d in typed}
    serializer_classes = set()
    if typed_cls:
        names = {d.route for d in typed if not d.route.startswith("type:")}
        for mm in dex.methods():
            if any(i.op.startswith("const-string") and i.arg in names for i in mm.ins):
                serializer_classes.add(mm.cls)
    # a call INTO a single-route destination class from outside (R8 turns `XDestination(args)` /
    # `.invoke(args)` into a static factory on the class): navigates to that destination
    per_class = collections.defaultdict(set)
    for d in dests:
        if d.kind == "destination-object":                 # not type routes: their getters read args
            per_class[d.registration.get("class")].add(d.route)
    single = {c: next(iter(r)) for c, r in per_class.items() if len(r) == 1}
    content_methods = {d.content.get("method") for d in dests}
    out = []
    pending = collections.defaultdict(list)                  # callee -> route-value candidates
    literal_targets = collections.defaultdict(set)           # callee -> routes passed as literals
    for m in dex.methods():
        val = None
        if m.cls in dest_classes:
            continue
        for i in m.ins:
            if typed_cls and i.op == "new-instance" and i.arg in typed_cls and m.cls not in serializer_classes:
                out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": typed_cls[i.arg],
                            "via": f"route object new {i.arg}"})
            if i.op.startswith("invoke") and i.arg.split("->")[0] in single and i.arg not in content_methods \
                    and "-><init>" not in i.arg:
                out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": single[i.arg.split("->")[0]],
                            "via": f"destination builder {i.arg.split('(')[0]}"})
            if routes and i.op.startswith("invoke") and i.arg not in registration_callees \
                    and composer not in i.arg:
                val = val or track(m)
                hit = False
                for r in i.regs:
                    v = val(i.k, r)
                    if v and v[0] == "str" and v[1] in routes:
                        out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": routes[v[1]],
                                    "via": f"route literal '{v[1]}' -> {i.arg}"})
                        literal_targets[i.arg].add(routes[v[1]])
                        hit = True
                # 1-compass-static: navigate(<getter / constant / "base/" + arg>). Which callee navigates is
                # decided by shape, not by its name: candidates are kept per callee and accepted below
                # when the callee receives at least 2 different known routes (a navigate function)
                if strings is not None and not hit and "->" in i.arg:
                    for r in i.regs:
                        v = val(i.k, r)
                        s_ = strings.of(v) if v and v[0] in ("sget", "result") else None
                        if s_ in routes:
                            pending[i.arg].append({"source": m.sig, "pc": i.pc, "k": i.k, "target": routes[s_],
                                                   "via": f"route value '{s_}' -> {i.arg}"})
                            hit = True
                    concat = any((v := val(i.k, r)) and v[0] == "result" and v[1] and
                                 v[1].startswith("Ljava/lang/StringBuilder;->toString(") for r in i.regs)
                    if not hit and bases and concat:         # "detail/" + id: a route-base literal before the call
                        lits = [x.arg for x in m.ins[max(0, i.k - 40):i.k] if x.op.startswith("const-string")]
                        lits += [s2 for x in m.ins[max(0, i.k - 40):i.k] if x.op.startswith("invoke")
                                 and x.arg.endswith(")Ljava/lang/String;") and x.arg.split("->")[0] not in
                                 ("Ljava/lang/StringBuilder;", "Ljava/lang/String;")
                                 for s2 in [strings.call(x.arg, [], 0)] if s2]
                        for lit in reversed(lits):
                            t = next((r for b, r in bases if lit == b or lit.startswith(b + "/") or
                                      (lit.endswith("/") and b.startswith(lit.rstrip("/")) and lit.rstrip("/") == b)), None)
                            if t:
                                pending[i.arg].append({"source": m.sig, "pc": i.pc, "k": i.k, "target": t,
                                                       "via": f"route base '{lit}' -> {i.arg}"})
                                break
            if field_to and i.op.startswith("sget-object") and m.cls not in dest_classes:
                d = field_to.get(i.arg.split(" ")[0])
                if d and serializer_read(m, i, d):
                    d = None                 # v10: `ObjectSerializer("<dest FQN>", Dest.INSTANCE, ..)`, not a navigation
                if d:
                    out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": d.route,
                                "via": f"destination object {i.arg.split(' ')[0]}"})
    for callee, cands in pending.items():
        if len({c["target"] for c in cands} | literal_targets.get(callee, set())) >= 2:
            out.extend(cands)
    return out


def serializer_read(m, i, d) -> bool:
    """v10: the read of a destination singleton only builds its kotlinx-serialization descriptor: within a few
    instructions the value goes into a constructor `(String, Object, Annotation[])` next to a string literal that is
    the destination's own serial name (its FQN / route). R8 merges these lazy serializer initialisers into one class
    (GoodTime: `ea4` case 8 = `ObjectSerializer("…StatsDest", StatsDest.INSTANCE, [])` created in StatsDest.<clinit>);
    v9 took them for navigation sinks, so every such destination got a bogus `<app-shell>` handler."""
    names = {d.route, (d.registration.get("class") or "")[1:-1].replace("/", ".")}
    lo, hi = max(0, i.k - 6), min(len(m.ins), i.k + 8)
    lit = any(x.op.startswith("const-string") and x.arg in names for x in m.ins[lo:hi])
    ctor = any(x.op.startswith("invoke-direct") and "-><init>(Ljava/lang/String;Ljava/lang/Object;" in x.arg
               for x in m.ins[i.k:hi])
    return lit and ctor


def fingerprints(dex: Dex) -> dict[str, int]:
    hits = collections.Counter()
    for m in dex.methods():
        for i in m.ins:
            if i.op.startswith("const-string"):
                for k, s in FINGERPRINTS.items():
                    if i.arg.startswith(s):
                        hits[k] += 1
    return dict(hits)


# ---------------------------------------------------------------- type-safe routes / Navigation 3
# 1-compass-static: non-minified builds keep `Function4` (not ComposableLambda) as the content type
FUNC_TYPES = {f"Lkotlin/jvm/functions/Function{n};" for n in range(1, 8)}


def composable_value(v, cl_types: set[str]) -> bool:
    """A Function-typed value that is a composable lambda (not e.g. a Koin definition lambda)."""
    if not v:
        return False
    if v[0] == "new":
        return v[1] in cl_types
    if v[0] == "result":
        return v[1].split(")")[-1] in cl_types
    if v[0] == "sget":
        return v[1].split(" ")[-1] in cl_types
    return False


def _is_content(dex: Dex, v, cl_types: set[str]) -> bool:
    from .nav_shape import is_content
    return is_content(dex, v, cl_types)


# 1-compass-static: no `$` - a Kotlin serialName joins nested classes with `.`; `a.b.C$D` is a Java class
# name string (reflection), which mislabelled a route (Mauth R8full: Auth -> android.text.DynamicLayout$ChangeWatcher)
FQN_RE = re.compile(r"^[a-z]\w*(\.\w+)+\.[A-Z]\w*$")


def _ctor_args_class_id(dex: Dex, cls: str, args: list) -> int | None:
    """Class id among the tracked constructor args of an R8-merged lambda class."""
    for em in dex.by_class.get(cls, []):
        if em.get_name() != "<init>":
            continue
        desc = em.get_descriptor().replace(" ", "")
        if len(params_of(desc)) != len(args or []):
            continue
        pos = _id_param(dex, cls, f"{cls}-><init>{desc}")
        if pos is not None and pos < len(args) and args[pos] and args[pos][0] == "const":
            return args[pos][1]
    return None


def _content_lambda(dex: Dex, v, cl_types: set[str], depth=0) -> Lambda | None:
    """ComposableLambda(key, <lambda>, tracked) in any argument order, inline or from a static
    field (ComposableSingletons)."""
    if not v or depth > 3:
        return None
    if v[0] == "new" and v[1] in cl_types:
        key = next((a[1] for a in (v[2] or []) if a and a[0] == "const"), None)
        for a in v[2] or []:
            if a and a[0] == "new" and a[1] not in cl_types:
                return Lambda(a[1], _ctor_args_class_id(dex, a[1], a[2]), key, "inline")
            if a and a[0] == "sget":
                lam = _content_lambda(dex, a, cl_types, depth + 1)
                if lam:
                    return lam
        return None
    if v[0] == "new":                                       # a plain lambda object
        return Lambda(v[1], _ctor_args_class_id(dex, v[1], v[2]), None, "inline")
    if v[0] == "result" and v[1] and v[1].split("(")[1].startswith(")") and \
            (g0 := dex.get(v[1])) is not None and len(g0.ins) <= 8:
        # 1-compass-static (non-minified): ComposableSingletons$XKt.INSTANCE.getLambda$123$app() reads a field
        # that the singleton's <clinit> / <init> fills with composableLambdaInstance(key, tracked, <lambda>)
        g = dex.get(v[1])
        fld = next((i.arg.split(" ")[0] for i in (g.ins if g else []) if i.op.startswith(("sget-object", "iget-object"))), None)
        if fld is None:
            return None
        owner = fld.split("->")[0]
        for m in dex.methods(owner):
            if m.name not in ("<clinit>", "<init>"):
                continue
            val = track(m)
            for i in m.ins:
                if i.op.startswith(("sput-object", "iput-object")) and i.arg.split(" ")[0] == fld:
                    lam = _content_lambda(dex, val(i.k, i.regs[0]), cl_types, depth + 1)
                    if lam:
                        lam.via = f"static-field {fld}"
                    return lam
        return None
    if v[0] == "result" and len(v) > 2 and v[1].split(")")[-1] in cl_types:
        # 1-compass-static (non-minified): rememberComposableLambda(key, tracked, <lambda>, composer) /
        # composableLambdaInstance(key, tracked, <lambda>) is a call, not an inlined `new ComposableLambdaImpl`
        key = next((a[1] for a in v[2] if a and a[0] == "const"), None)
        for a in v[2]:
            if a and a[0] == "new" and a[1] not in cl_types:
                lam = Lambda(a[1], _ctor_args_class_id(dex, a[1], a[2]), key, "inline")
                return lam
            if a and a[0] == "sget":
                lam = _content_lambda(dex, a, cl_types, depth + 1)
                if lam:
                    return lam
        return None
    if v[0] == "sget":
        name = v[1].split(" ")[0]
        owner = name.split("->")[0]
        for m in dex.methods(owner):
            if m.name != "<clinit>":
                continue
            val = track(m)
            for i in m.ins:
                if i.op.startswith("sput-object") and i.arg.split(" ")[0] == name:
                    lam = _content_lambda(dex, val(i.k, i.regs[0]), cl_types, depth + 1)
                    if lam:
                        lam.via = f"static-field {name}"
                    return lam
    return None


_SINGLETON_NAMES: dict[str, str] | None = None


def _object_serial_names(dex: Dex) -> dict[str, str]:
    """object keys: `ObjectSerializer("serialName", Key.INSTANCE)` puts the serialName string and a
    read of the key's singleton field in one method -> {key class: nearest FQN string}."""
    global _SINGLETON_NAMES
    if _SINGLETON_NAMES is None:
        _SINGLETON_NAMES = {}
        for m in dex.methods():
            strs = [(i.k, i.arg) for i in m.ins if i.op.startswith("const-string") and FQN_RE.match(i.arg)]
            if not strs:
                continue
            for i in m.ins:
                if i.op.startswith("sget-object"):
                    owner, typ = i.arg.split("->")[0], i.arg.split(" ")[-1]
                    if owner == typ:                         # static field Owner.INSTANCE of type Owner
                        k, s = min(strs, key=lambda x: abs(x[0] - i.k))
                        if abs(k - i.k) <= 8:
                            _SINGLETON_NAMES.setdefault(owner, s)
        # data-class keys: the generated `$$serializer` holds exactly one serialName (descriptor in
        # <clinit>) and builds the key in deserialize() -> label every class it constructs with it
        per_class_strs, per_class_new = collections.defaultdict(set), collections.defaultdict(set)
        for m in dex.methods():
            for i in m.ins:
                if i.op.startswith("const-string") and FQN_RE.match(i.arg):
                    per_class_strs[m.cls].add(i.arg)
                elif i.op == "new-instance":
                    per_class_new[m.cls].add(i.arg)
        for c, strs in per_class_strs.items():
            if len(strs) == 1:
                name = next(iter(strs))
                for t in per_class_new.get(c, ()):
                    if t != c:
                        _SINGLETON_NAMES.setdefault(t, name)
    return _SINGLETON_NAMES


def _serial_name(dex: Dex, cls: str) -> str | None:
    """Route label of a @Serializable route / key class: its (kept) class name, else the serialName
    in the generated serializer that the class's serializer() reads, else (object keys) the
    serialName next to a read of its singleton."""
    parts = cls[1:-1].split("/")
    simple = parts[-1]
    if len(parts) >= 3 and len(simple.split("$")[0]) > 3:
        return ".".join(parts[:-1] + [simple.replace("$", ".")])
    obj = _object_serial_names(dex).get(cls)
    if obj:
        return obj
    for m in dex.methods(cls):
        if m.name == "<clinit>" or not m.desc.startswith("()"):
            continue
        for i in m.ins:
            if i.op.startswith("sget-object"):
                owner = i.arg.split("->")[0]
                for sm in dex.methods(owner):
                    if sm.name != "<clinit>":
                        continue
                    for x in sm.ins:
                        if x.op.startswith("const-string") and FQN_RE.match(x.arg):
                            return x.arg
    return None


def typed_destinations(dex: Dex, tree: dict) -> list[Destination]:
    """Type-safe Navigation-Compose `composable<T> { }` and Navigation 3 `entry<T> { }`: a call
    whose parameters include a KClass built from `const-class T` (through a static
    (Class)KClass factory) AND a ComposableLambda. The route is class T, labelled by its kept name
    or serialName. Kind is 'nav3-entry' when the app holds Navigation 3's NavKey serial name."""
    cl_types = composable_lambda_classes(tree, dex)
    if not cl_types:
        return []
    nav3 = any(i.op.startswith("const-string") and i.arg == "androidx.navigation.runtime.NavKey"
               for m in dex.methods() for i in m.ins)
    found = collections.defaultdict(list)
    for m in dex.methods():
        val = None
        last_class = {}                                     # (Class)K factory -> (k, const-class)
        for k, i in enumerate(m.ins):
            if i.op == "const-class":
                nxt = m.ins[k + 1] if k + 1 < len(m.ins) else None
                # 1-compass-static: the (Class)KClass factory may be static or, after R8 inlining of
                # Reflection.getOrCreateKotlinClass, a virtual call on the factory instance
                if nxt and nxt.op.startswith("invoke") and nxt.arg.split("(", 1)[1].startswith("Ljava/lang/Class;)"):
                    last_class[nxt.arg.split(")")[-1]] = (k, i.arg)
                continue
            if not i.op.startswith("invoke") or not last_class or "(" not in i.arg:
                continue
            ps = params_of(i.arg[i.arg.index("("):])
            ktypes = [p for p in ps if p in last_class]
            if not ktypes:
                continue
            val = val or track(m)
            regs = i.regs[1:] if not i.op.startswith("invoke-static") else i.regs
            if len(regs) != len(ps):
                regs = i.regs[-len(ps):]
            lam = None
            for r, p in zip(regs, ps):
                v = val(i.k, r)
                # 1-compass-static: content by VALUE, whatever the (possibly R8-retyped) parameter type
                if lam is None and _is_content(dex, v, cl_types):
                    lam = _content_lambda(dex, v, cl_types)
            route_cls = last_class[ktypes[0]][1]
            if route_cls.startswith(("Ljava/", "Lkotlin/", "Landroid/")):
                lam = None                                  # a reified helper's own body: entry<Object>
            if lam is not None:
                found[i.arg].append((route_cls, lam, m.sig, i.pc))
            last_class.clear()
    out = []
    for callee, items in found.items():
        if len({c for c, *_ in items}) < 2:                   # a registration function serves many routes
            continue
        for route_cls, lam, where, pc in items:
            label = _serial_name(dex, route_cls)
            body, region = lambda_body(tree, dex, lam)
            singles = [f for m in dex.methods(route_cls) if m.name == "<clinit>"
                       for i in m.ins if i.op.startswith("sput-object") and i.arg.startswith(route_cls + "->")
                       and i.arg.endswith(" " + route_cls) for f in [i.arg.split(" ")[0]]]
            route = label or f"type:{route_cls}"
            out.append(Destination(
                kind="nav3-entry" if nav3 else "type-safe", route=route,
                label=route_cls, graph=(label.rsplit(".", 2)[-2] if label and label.count(".") >= 2 else None),
                registration={"method": where, "pc": pc, "callee": callee, "class": route_cls},
                content={"method": body, "region": region, "lambda_class": lam.cls,
                         "class_id": lam.class_id, "via": lam.via},
                instance_fields=singles))
    return out


# ---------------------------------------------------------------- Navigation 3: hand-written entry providers
def _key_test(m: Method, i, val):
    """Route class tested by instruction i (a `when (key)` branch), else None:
    `key.equals(K.INSTANCE)` / `areEqual(key, K.INSTANCE)` (a 2-argument boolean call with a singleton
    read: a static field of its owner's own type), `if-eq/ne key, K.INSTANCE`, or `instance-of x, key, K`
    -> (route class, tested value) or None; the tested value must be a parameter of m (the key)."""
    if i.op == "instance-of" and len(i.regs) >= 2:
        k = val(i.k, i.regs[1])
        t = i.arg.split(", ")[-1].strip() if ", " in i.arg else None
        return (t, k) if t and k and k[0] == "param" else None
    regs = i.regs
    if (i.op.startswith("invoke") and i.arg.endswith(")Z") and len(regs) == 2) or \
            (i.op in ("if-eq", "if-ne") and len(regs) == 2):
        vs = [val(i.k, r) for r in regs]
        for a, b in ((0, 1), (1, 0)):
            v, k = vs[a], vs[b]
            if v and v[0] == "sget" and k and k[0] == "param":
                fld, typ = v[1].split(" ")[0], v[1].split(" ")[-1]
                if fld.split("->")[0] == typ:
                    return typ, k
    return None


def when_destinations(dex: Dex, tree: dict) -> list[Destination]:
    """Navigation 3 entry providers written by hand, without the `entry<K> { }` DSL:

        entryProvider = { key -> when (key) {
            Route.Feeds -> NavEntry(key) { FeedsPage() }
            is Route.Reading -> NavEntry(key) { ReadingPage(key.id) }
            … } }

    Each branch is a key test (see `_key_test`) followed by a constructor call that receives composable
    content (a ComposableLambda value, by shape) - the NavEntry; the content lambda is the screen, the
    tested class the route. A method with at least 2 such branches is an entry provider (one test + one
    composable object is too common to count). No names are used."""
    cl_types = composable_lambda_classes(tree, dex)
    if not cl_types:
        return []
    from .nav_shape import content_lambda, is_content
    nav3 = any(i.op.startswith("const-string") and i.arg == "androidx.navigation.runtime.NavKey"
               for m in dex.methods() for i in m.ins)
    out = []
    for m in dex.methods():
        if not any(i.op == "instance-of" or (i.op.startswith("invoke") and i.arg.endswith(")Z")) for i in m.ins):
            continue
        val = None
        key = None
        cases, cur, cands = [], None, []                    # cands: (lam, pc, callee, constructed reg, k)

        def close():
            # the branch's entry is the object it returns (the content lambda's own constructor may also
            # receive a stale composable value: tracking is linear); else the last candidate
            if cur and cands:
                pick = next((c for c in cands if c[5]), cands[-1])
                cases.append((cur, pick[0], pick[1], pick[2], key))
        for i in m.ins:
            if i.op == "instance-of" or (i.op.startswith("invoke") and i.arg.endswith(")Z")) or \
                    i.op in ("if-eq", "if-ne"):
                val = val or track(m, params=True)
                kt = _key_test(m, i, val)
                t = kt[0] if kt else None
                if t and t.startswith("L") and not t.startswith(("Ljava/", "Lkotlin/", "Landroid/")):
                    close()
                    cur, cands, key = t, [], kt[1]
                continue
            if cur and i.op.startswith("return-object") and i.regs:
                cands = [c[:5] + (c[5] or c[3] == i.regs[0],) for c in cands]
                continue
            if cur and i.op.startswith("move-object") and len(i.regs) == 2:
                cands = [c[:3] + (i.regs[0],) + c[4:] if c[3] == i.regs[1] else c for c in cands]
                continue
            if cur and i.op.startswith("invoke-direct") and "-><init>(" in i.arg and len(i.regs) > 1:
                val = val or track(m, params=True)
                if key not in [val(i.k, r) for r in i.regs[1:]]:
                    continue                                # NavEntry(key, …) receives the tested key
                for r in i.regs[1:]:
                    v = val(i.k, r)
                    if is_content(dex, v, cl_types):
                        lam = content_lambda(dex, v, cl_types)
                        if lam is not None:
                            cands.append((lam, i.pc, i.arg, i.regs[0], i.k, False))
                        break
        close()
        if cases:                                           # every branch tests the same parameter
            main = collections.Counter(c[4] for c in cases).most_common(1)[0][0]
            cases = [c for c in cases if c[4] == main]
        if len({c[0] for c in cases}) < 2:
            continue
        for route_cls, lam, pc, callee, _k in cases:
            label = _serial_name(dex, route_cls)
            body, region = lambda_body(tree, dex, lam)
            singles = [f for mm in dex.methods(route_cls) if mm.name == "<clinit>"
                       for x in mm.ins if x.op.startswith("sput-object") and x.arg.startswith(route_cls + "->")
                       and x.arg.endswith(" " + route_cls) for f in [x.arg.split(" ")[0]]]
            out.append(Destination(
                kind="nav3-entry" if nav3 else "type-safe", route=label or f"type:{route_cls}",
                label=route_cls, graph=(label.rsplit(".", 2)[-2] if label and label.count(".") >= 2 else None),
                registration={"method": m.sig, "pc": pc, "callee": callee, "class": route_cls, "form": "when"},
                content={"method": body, "region": region, "lambda_class": lam.cls,
                         "class_id": lam.class_id, "via": lam.via},
                instance_fields=singles))
    return out
