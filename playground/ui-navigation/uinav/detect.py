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
def composable_lambda_classes(tree: dict) -> set[str]:
    """ComposableLambda type = return type of the 'wrapper' emits (rememberComposableLambda)."""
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
    cl_types = composable_lambda_classes(tree)
    nav_classes = nav_library_classes(dex)
    found = collections.defaultdict(list)
    for m in dex.methods():
        if not any(i.op.startswith("const-string") for i in m.ins):
            continue
        val = None
        for i in m.ins:
            if not i.op.startswith("invoke") or len(i.regs) < 2:
                continue
            ps = params_of(i.arg[i.arg.index("("):])
            if not any(p in cl_types for p in ps) or "Ljava/lang/String;" not in ps:
                continue
            if not any(p in nav_classes for p in ps):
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
                if p in cl_types:
                    lam = _lambda_from_value(dex, v, cl_types)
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
def _static_string_return(dex: Dex, cls: str, m: Method) -> dict[int, tuple[str, int]]:
    """Non-minified builds: `()String` returns a static field of its own class (`sget-object
    cls->baseRoute; return-object`) that `<clinit>` sets from a literal. R8 inlines the literal."""
    if len(m.ins) != 2 or not m.ins[0].op.startswith("sget-object") or m.ins[1].op != "return-object":
        return {}
    fld = m.ins[0].arg
    if not fld.startswith(cls + "->"):
        return {}
    for cm in dex.methods(cls):
        if cm.name != "<clinit>":
            continue
        for k, i in enumerate(cm.ins[1:], 1):
            p = cm.ins[k - 1]
            if i.op.startswith("sput-object") and i.arg == fld and p.op.startswith("const-string") \
                    and p.regs[:1] == i.regs[:1]:
                return {None: (p.arg, m.ins[0].pc)}
    return {}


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
            lits = (_string_returns(m) or _static_string_return(dex, cls, m)) if m else {}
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
                    cid = v[2][-1][1] if v[2] and v[2][-1] and v[2][-1][0] == "const" else None
                    out[i.arg.split(" ")[0]] = cid
    return out


# ---------------------------------------------------------------- transitions
def transitions(dex: Dex, tree: dict, dests: list[Destination], registration_callees: set[str]):
    """navigate(...) sites: a route literal passed to a non-composable call that is not the
    registration itself, or a read of a destination singleton outside its own class."""
    composer = tree["composer"]
    routes = {d.route for d in dests if d.kind == "nav2-composable"}
    field_to = {f: d for d in dests for f in d.instance_fields}
    dest_classes = {d.registration.get("class") for d in dests if d.kind == "destination-object"}
    out = []
    for m in dex.methods():
        val = None
        for i in m.ins:
            if routes and i.op.startswith("invoke") and i.arg not in registration_callees \
                    and composer not in i.arg and not i.arg.startswith(("Ljava/", "Lkotlin/")):
                val = val or track(m)
                for r in i.regs:
                    v = val(i.k, r)
                    if v and v[0] == "str" and v[1] in routes:
                        out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": v[1],
                                    "via": f"route literal -> {i.arg}"})
            if field_to and i.op.startswith("sget-object") and m.cls not in dest_classes:
                d = field_to.get(i.arg.split(" ")[0])
                if d:
                    out.append({"source": m.sig, "pc": i.pc, "k": i.k, "target": d.route,
                                "via": f"destination object {i.arg.split(' ')[0]}"})
    return out


def fingerprints(dex: Dex) -> dict[str, int]:
    hits = collections.Counter()
    for m in dex.methods():
        for i in m.ins:
            if i.op.startswith("const-string"):
                for k, s in FINGERPRINTS.items():
                    if i.arg.startswith(s):
                        hits[k] += 1
    return dict(hits)
