# Vendored unchanged from ../ui-navigation/uinav/screens.py
"""Screens: resolve each destination's content to its screen composable, assign ui-tree nodes
(and their widgets) to screens, and link navigation transitions to the screen they start from."""
from __future__ import annotations

import collections

from .dex import Dex, class_id_dispatch, in_region, track
from .detect import Destination


class Tree:
    def __init__(self, tree: dict):
        self.t = tree
        self.nodes = tree["nodes"]
        # library = callees that yaml/compose-widget-db named (androidx widgets); everything else is app
        self.lib = {e["callee"] for n in self.nodes.values() for e in n["emits"]
                    if e.get("named_by") and e.get("callee")}
        self.out_edges = collections.defaultdict(set)
        for ed in tree["edges"]:
            if ed["to"] in self.nodes:
                self.out_edges[ed["from"]].add(ed["to"])
        self.lambda_nodes = collections.defaultdict(list)       # class -> LAMBDA_BODY nodes
        for s, n in self.nodes.items():
            if n["cls"] == "LAMBDA_BODY":
                self.lambda_nodes[s.split("->")[0]].append(s)

    def is_app(self, sig: str) -> bool:
        return sig in self.nodes and sig not in self.lib

    def succ(self, sig: str, idx_range: tuple[int, int] | None = None) -> set[str]:
        """App successors of a node; with idx_range only emits inside that instruction range."""
        out = set()
        for e in self.nodes.get(sig, {}).get("emits", []):
            if idx_range and not (idx_range[0] <= e["idx"] < idx_range[1]):
                continue
            for t in [e.get("callee")] + list(e.get("content") or []):
                if t and self.is_app(t):
                    out.add(t)
        if idx_range is None:
            out |= {t for t in self.out_edges.get(sig, ()) if self.is_app(t)}
        return out


def _idx_range(dex: Dex, sig: str, region):
    if region is None:
        return None
    m = dex.get(sig)
    ks = [i.k for i in m.ins if in_region(i, region)] if m else []
    return (min(ks), max(ks) + 1) if ks else None


def root_successors(dex: Dex, T: Tree, sig: str, region) -> tuple[set[str], str | None]:
    """First hop from a screen root (content method + class-id region) and the screen composable
    (first app composable called there)."""
    succ, first = set(), None
    if sig in T.nodes:
        rng = _idx_range(dex, sig, region)
        succ = T.succ(sig, rng)
        calls = sorted((e["idx"], e["callee"]) for e in T.nodes[sig]["emits"]
                       if e.get("callee") and T.is_app(e["callee"])
                       and (rng is None or rng[0] <= e["idx"] < rng[1]))
        first = next((c for _, c in calls if T.nodes[c]["cls"] != "LAMBDA_BODY"), None)
    m = dex.get(sig)
    if m is not None and (sig not in T.nodes or not succ):
        # body without a ui-tree node of its own: read the DEX region directly
        for i in m.ins:
            if not in_region(i, region):
                continue
            if i.op.startswith("invoke") and T.is_app(i.arg):
                succ.add(i.arg)
                if first is None and T.nodes[i.arg]["cls"] != "LAMBDA_BODY":
                    first = i.arg
            if i.op == "new-instance":
                succ |= set(T.lambda_nodes.get(i.arg, []))
    return succ, first


def _case_regions(dex: Dex, src: str, src_region, target: str) -> list | None:
    """target is an R8-merged lambda method (dispatch on its class id): the class ids that `src`
    constructs it with (inside src_region) select the case regions to follow. None = unknown."""
    tm = dex.get(target)
    disp = class_id_dispatch(tm) if tm else None
    if not disp:
        return None
    sm = dex.get(src)
    if sm is None:
        return None
    cls, val, ids = tm.cls, track(sm), set()
    singletons = _singleton_ids(dex, cls)
    for i in sm.ins:
        if not in_region(i, src_region):
            continue
        if i.op.startswith("invoke-direct") and i.arg.startswith(cls + "-><init>") and i.regs \
                and i.k + 1 < len(sm.ins):
            v = val(i.k + 1, i.regs[0])
            if v and v[0] == "new" and v[2] and v[2][-1] and v[2][-1][0] == "const":
                ids.add(v[2][-1][1])
        elif i.op.startswith("sget-object"):
            f = i.arg.split(" ")[0]
            if f in singletons:
                # non-capturing merged lambdas are read from a singleton built in <clinit>
                ids.add(singletons[f])
            else:
                # ComposableSingletons field holding ComposableLambda(key, new Target(id))
                cid = _field_ids(dex, f).get(cls)
                if cid is not None:
                    ids.add(cid)
    if not ids:
        return None
    return [disp[1].get(c, disp[1].get(-1)) for c in sorted(ids)]


_SINGLETONS: dict[str, dict[str, int]] = {}
UNRESOLVED: set[str] = set()
_FIELDS: dict[str, dict[str, int]] = {}


def _field_ids(dex: Dex, fld: str) -> dict[str, int]:
    """Static field -> {lambda class: class id} for the object its owner's <clinit> stores there
    (the object itself or the lambda wrapped in a ComposableLambda)."""
    if fld not in _FIELDS:
        out, owner = {}, fld.split("->")[0]
        for m in dex.methods(owner):
            if m.name != "<clinit>":
                continue
            val = track(m)
            for i in m.ins:
                if i.op.startswith("sput-object") and i.arg.split(" ")[0] == fld:
                    v = val(i.k, i.regs[0])
                    for w in [v] + (list(v[2] or []) if v and v[0] == "new" else []):
                        if w and w[0] == "new" and w[2] and w[2][-1] and w[2][-1][0] == "const":
                            out.setdefault(w[1], w[2][-1][1])
        _FIELDS[fld] = out
    return _FIELDS[fld]       # merged lambda methods entered without a known class id


def _singleton_ids(dex: Dex, cls: str) -> dict[str, int]:
    """static fields of `cls` -> class id of the instance <clinit> stored there."""
    if cls not in _SINGLETONS:
        out = {}
        for m in dex.methods(cls):
            if m.name != "<clinit>":
                continue
            val = track(m)
            for i in m.ins:
                if i.op.startswith("sput-object") and i.arg.startswith(cls + "->"):
                    v = val(i.k, i.regs[0])
                    if v and v[0] == "new" and v[1] == cls and v[2] and v[2][-1] and v[2][-1][0] == "const":
                        out[i.arg.split(" ")[0]] = v[2][-1][1]
        _SINGLETONS[cls] = out
    return _SINGLETONS[cls]


def unit_id(sig: str, region) -> str:
    """Membership unit: a method, or one class-id case of an R8-merged method (sig@start-end)."""
    return sig if region is None else f"{sig}@{region[0]}-{region[1]}"


def parse_unit(u: str):
    if "@" in u and u.rsplit("@", 1)[1].replace("-", "").isdigit():
        sig, r = u.rsplit("@", 1)
        a, b = r.split("-")
        return sig, (int(a), int(b))
    return u, None


def walk(dex: Dex, T: Tree, root: str, root_region, first: set[str], barrier: set[str]) -> set[str]:
    """BFS over app nodes. A merged lambda method (dispatch on its class id) is entered only in
    the case region(s) its caller selects. If the caller does not construct it (the lambda was
    built elsewhere and only passed through, e.g. a content parameter), it is not entered:
    otherwise lambdas of every screen merged into that class would be pulled in.
    Returns membership units (see unit_id)."""
    seen_state, nodes = set(), set()
    todo = []

    def expand(src, src_reg, t):
        regs = _case_regions(dex, src, src_reg, t)
        if regs:
            return [(t, r) for r in regs]
        tm = dex.get(t)
        if tm is not None and class_id_dispatch(tm):
            UNRESOLVED.add(t)
            return []
        return [(t, None)]

    for x in first:
        if x not in barrier:
            todo += expand(root, root_region, x)
    while todo:
        x, reg = todo.pop()
        if (x, reg) in seen_state:
            continue
        seen_state.add((x, reg))
        nodes.add(unit_id(x, reg))
        rng = _idx_range(dex, x, reg) if reg else None
        for t in T.succ(x, rng) - barrier:
            todo += expand(x, reg, t)
    return nodes


def assign(dex: Dex, T: Tree, dests: list[Destination]) -> tuple[list[dict], dict[str, set[int]]]:
    screens, reach = [], collections.defaultdict(set)
    # every destination's content root is a boundary: reaching another screen's root (or a
    # merged Content method holding many screens) must not pull that screen in
    barrier = {d.content.get("method") for d in dests if d.content.get("method")}
    for n, d in enumerate(dests):
        sig, region = d.content.get("method"), d.content.get("region")
        if not sig:
            screens.append({"route": d.route, "error": "content not resolved"})
            continue
        first, composable = root_successors(dex, T, sig, region)
        seen = walk(dex, T, sig, region, first, barrier)
        for x in seen:
            reach[x].add(n)
        if sig in T.nodes and region is None:
            reach[sig].add(n)
            seen.add(sig)
        screens.append({"route": d.route, "root": sig, "region": region,
                        "screen_composable": composable, "nodes": sorted(seen),
                        "root_widgets": _root_widgets(dex, T, sig, region)})
    for n, s in enumerate(screens):
        if "nodes" not in s:
            continue
        s["owned"] = [x for x in s["nodes"] if reach[x] == {n}]
        s["shared"] = [x for x in s["nodes"] if len(reach[x]) > 1]
        s["widgets"] = s.get("root_widgets", []) + _widgets(dex, T, s["owned"])
    return screens, reach


def _root_widgets(dex: Dex, T: Tree, sig: str, region) -> list[dict]:
    """Widgets placed directly in the destination's content (the root region): named library
    calls and string literals. Needed when the content calls no app composable at all."""
    names = {e["callee"]: e["name"] for n in T.nodes.values() for e in n["emits"]
             if e.get("name") and e.get("callee")}
    m = dex.get(sig)
    if m is None:
        return []
    if sig in T.nodes:
        # the root is a ui-tree node: its own emits inside the region (literals, named widgets)
        rng = _idx_range(dex, sig, region)
        out = []
        for e in T.nodes[sig]["emits"]:
            if rng and not (rng[0] <= e["idx"] < rng[1]):
                continue
            texts = [a["src"][5:-1] for a in e.get("args", []) if a["src"].startswith('str "')]
            if e.get("name") or texts:
                out.append({"node": unit_id(sig, region), "idx": e["idx"],
                            "name": e.get("name") or e.get("role"), "text": texts})
        return out
    val, out = track(m), []
    for i in m.ins:
        if not in_region(i, region) or not i.op.startswith("invoke") or i.arg not in names:
            continue
        texts = [v[1] for v in (val(i.k, r) for r in i.regs) if v and v[0] == "str"]
        out.append({"node": unit_id(sig, region), "idx": i.k, "name": names[i.arg], "text": texts})
    return out


def _widgets(dex: Dex, T: Tree, units: list[str]) -> list[dict]:
    """Named widgets and string literals emitted by the screen's own units (its fingerprint)."""
    out = []
    for u in units:
        sig, reg = parse_unit(u)
        rng = _idx_range(dex, sig, reg) if reg else None
        for e in T.nodes[sig]["emits"]:
            if rng and not (rng[0] <= e["idx"] < rng[1]):
                continue
            texts = [a["src"][5:-1] for a in e.get("args", []) if a["src"].startswith('str "')]
            if e.get("name") or texts:
                out.append({"node": u, "idx": e["idx"], "name": e.get("name") or e.get("role"),
                            "text": texts})
    return out


# ---------------------------------------------------------------- transitions -> screens
def _creators(dex: Dex, T: Tree, cls: str, class_id: int | None):
    """(method, instruction index) pairs that construct `cls` (with the given class id)."""
    out = []
    for s in T.nodes:
        for e in T.nodes[s]["emits"]:
            for h in e.get("handlers", []) + e.get("args", []):
                if h.get("src") == f"new-instance {cls}":
                    out.append((s, e["idx"]))
    if class_id is None:
        return out
    keep = []
    for s, k in out:
        m = dex.get(s)
        if m is None:
            continue
        val = track(m)
        for i in m.ins:
            if i.op.startswith("invoke-direct") and i.arg.startswith(cls + "-><init>") and i.regs:
                v = val(i.k + 1, i.regs[0]) if i.k + 1 < len(m.ins) else None
                if v and v[0] == "new" and v[2] and v[2][-1] and v[2][-1][0] == "const" \
                        and v[2][-1][1] == class_id:
                    keep.append((s, i.k))
    return keep or out


def link_transitions(dex: Dex, T: Tree, screens: list[dict], reach, transitions: list[dict],
                     dests: list[Destination]):
    routes = {d.route for d in dests}
    for tr in transitions:
        src = tr["source"]
        m = dex.get(src)
        cid = None
        if m is not None:
            disp = class_id_dispatch(m)
            if disp:
                cid = next((c for c, r in disp[1].items() if r[0] <= tr["pc"] < r[1]), None)
        sites = [(src, tr["k"])] if src in T.nodes else _creators(dex, T, m.cls if m else "", cid)
        from_screens = set()
        units = collections.defaultdict(list)
        for u in reach:
            sig, reg = parse_unit(u)
            units[sig].append((u, reg))
        for s, k in sites:
            pcs = dex.get(s)
            pc = pcs.ins[k].pc if pcs and k < len(pcs.ins) else None
            for u, reg in units.get(s, []):
                if reg and pc is not None and not (reg[0] <= pc < reg[1]):
                    continue
                from_screens |= {screens[n]["route"] for n in reach[u]}
            # the site is inside a screen's root region (content method of the destination)
            for sc in screens:
                if sc.get("root") == s and (sc.get("region") is None or
                                            (pc is not None and sc["region"][0] <= pc < sc["region"][1])):
                    from_screens.add(sc["route"])
        tr["from_screens"] = sorted(from_screens)
        tr["sites"] = [f"{s}@{k}" for s, k in sites][:8]
        graph_def = tr["via"].startswith("destination object") and not sites and (
            src.split("->")[1].startswith("<clinit>") or _reads_many(dex, src, dests))
        tr["kind"] = ("navigate" if from_screens else "graph-definition" if graph_def else "unlinked")
        tr["target_known"] = tr["target"] in routes
    return transitions


def _reads_many(dex: Dex, sig: str, dests) -> bool:
    fields = {f for d in dests for f in d.instance_fields}
    m = dex.get(sig)
    return m is not None and len({i.arg.split(" ")[0] for i in m.ins
                                  if i.op.startswith("sget-object") and i.arg.split(" ")[0] in fields}) >= 2
