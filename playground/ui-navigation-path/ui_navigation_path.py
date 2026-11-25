"""ui-navigation-path: every navigation graph, its routes (sub-screens), which route can navigate
to which, and the navigation cycles of a Jetpack Compose APK.

Standalone: the DEX / destination code is copied from ../ui-navigation (navpath/dex.py,
navpath/detect.py), the mapping reader from ../ui-handlers; graphs, reachability and cycles are
new (navpath/graphs.py, navpath/reach.py). Input is the APK plus its ui-tree output (../ui-tree).

usage: python ui_navigation_path.py <app.apk> <ui-tree.json> [--mapping mapping.txt]
                                    [--app-prefix PKG ...] [--out-dir output]
writes <out-dir>/no-mapping/<stem>.navigation-path.json   (APK only)
       <out-dir>/<stem>.navigation-path.json              (+ original names, with --mapping)
"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import re
import time
from pathlib import Path

from loguru import logger

from navpath import detect
from navpath.dex import Dex
from navpath.graphs import find_graphs
from navpath.reach import Backward, index_sinks, sccs, simple_cycles

logger.remove()


def screen_composable(tree: dict, d) -> str | None:
    """First app composable the destination's content calls (inside its class-id region)."""
    sig, region = d.content.get("method"), d.content.get("region")
    node = tree["nodes"].get(sig)
    if not node:
        return None
    lib = {e["callee"] for n in tree["nodes"].values() for e in n["emits"] if e.get("named_by") and e.get("callee")}
    calls = sorted((e["idx"], e["callee"]) for e in node["emits"]
                   if e.get("callee") in tree["nodes"] and e["callee"] not in lib
                   and tree["nodes"][e["callee"]]["cls"] != "LAMBDA_BODY")
    if region is None:
        return calls[0][1] if calls else None
    return calls[0][1] if calls else None


def analyse(apk: str, tree: dict) -> dict:
    t0 = time.time()
    dex = Dex(apk)
    nav2, reg_callees = detect.nav2_destinations(dex, tree)
    dests = nav2 + detect.destination_objects(dex, tree) + detect.typed_destinations(dex, tree)
    graphs = find_graphs(dex, dests)
    by_cls = {g.cls: g for g in graphs}
    trans = detect.transitions(dex, tree, dests, reg_callees)
    sinks = index_sinks(dex, tree, dests, graphs, trans)
    skip = detect.nav_library_classes(dex)
    B = Backward(dex, tree, dests, graphs, sinks, skip)

    def graph_start(gcls: str, depth=0) -> str | None:
        g = by_cls.get(gcls)
        if g is None or depth > 5:
            return None
        return g.start or (graph_start(g.start_graph, depth + 1) if g.start_graph else None)

    route_graph = {}
    for g in graphs:
        for r in g.routes:
            route_graph.setdefault(r, g.cls)

    # every sink: which screens reach it (backward search)
    best: dict[tuple, dict] = {}
    entry = []
    for msig, ss in sinks.items():
        for s_ in ss:
            to = s_["target"] if s_["kind"] != "graph" else graph_start(s_["target"])
            found = B.screens_reaching(msig, s_["pc"])
            if not found:
                entry.append({"method": msig, "pc": s_["pc"], "to": to, "kind": s_["kind"], "via": s_["via"]})
            for route, path in found.items():
                e = {"from": route, "to": to, "kind": s_["kind"],
                     "target_graph": s_["target"] if s_["kind"] == "graph" else None,
                     "sink": {"method": msig, "pc": s_["pc"], "via": s_["via"]},
                     "chain": path, "chain_length": len(path),
                     "through_dispatch": False}
                key = (route, to)
                if key not in best or e["chain_length"] < best[key]["chain_length"]:
                    best[key] = e
    edges = sorted(best.values(), key=lambda e: (e["from"], str(e["to"])))

    routes = []
    for d in dests:
        sig, region = d.content.get("method"), d.content.get("region")
        routes.append({"route": d.route, "label": d.label, "kind": d.kind,
                       "graph": route_graph.get(d.route), "graph_prefix": d.graph,
                       "destination_class": d.registration.get("class"), "class_id": d.class_id,
                       "content": {"method": sig, "region": list(region) if region else None},
                       "screen_composable": screen_composable(tree, d) if sig else None,
                       "navigates_to": [{k: e[k] for k in ("to", "kind", "target_graph", "chain_length")}
                                        | {"sink": e["sink"]} for e in edges if e["from"] == d.route],
                       "navigated_from": sorted({e["from"] for e in edges if e["to"] == d.route})})

    # graphs
    gout = []
    for g in graphs:
        gout.append({"class": g.cls, "label": g.label, "route": g.route, "start_route": g.start,
                     "start_graph": g.start_graph, "routes": g.routes, "nested_graphs": g.nested,
                     "parent_graph": g.parent})

    def tree_of(gcls, seen=()):
        g = by_cls[gcls]
        return {"graph": g.label or g.cls, "route": g.route, "start": g.start or (
            by_cls[g.start_graph].label if g.start_graph in by_cls else None),
                "routes": g.routes,
                "nested": [tree_of(n, seen + (gcls,)) for n in g.nested if n not in seen]}
    roots = [g.cls for g in graphs if g.parent is None]

    # route graph, cycles
    adj = collections.defaultdict(set)
    for e in edges:
        if e["to"]:
            adj[e["from"]].add(e["to"])
    nodes = [r["route"] for r in routes]
    comps = sccs(nodes, adj)
    cycles = simple_cycles(adj, comps)
    selfl = sorted(v for v in nodes if v in adj.get(v, ()))
    gname = {g.cls: (g.label or g.cls) for g in graphs}
    gadj = collections.Counter()
    for e in edges:
        a, b = route_graph.get(e["from"]), route_graph.get(e["to"])
        if a and b and a != b:
            gadj[(gname[a], gname[b])] += 1

    # entry points grouped by method: one method reaching several top-level routes = global /
    # shell navigation (bottom bar, drawer); a graph read in a <clinit> = the app's start graph
    groups = collections.defaultdict(set)
    for p in entry:
        if p["to"]:
            groups[p["method"]].add(p["to"])
    for p in entry:
        p["method_targets"] = len(groups.get(p["method"], ()))

    # reachability from the app start (root graph start) plus every entry point
    starts = {graph_start(r) for r in roots} - {None}
    seeds = starts | {p["to"] for p in entry if p["to"]}
    seen, todo = set(), list(seeds)
    while todo:
        v = todo.pop()
        if v in seen:
            continue
        seen.add(v)
        todo += list(adj.get(v, ()))
    unreachable = sorted(set(nodes) - seen)

    return {
        "apk": tree["apk"], "package": tree["package"],
        "fingerprints": detect.fingerprints(dex),
        "summary": {
            "graphs": len(graphs), "root_graphs": [gname[r] for r in roots], "routes": len(routes),
            "edges": len(edges),
            "routes_with_outgoing": sum(1 for r in routes if r["navigates_to"]),
            "routes_never_navigated_to": sorted(r["route"] for r in routes if not r["navigated_from"]),
            "cyclic_components": len(comps), "simple_cycles": len(cycles), "self_loops": len(selfl),
            "entry_point_sites": len(entry),
            "app_start_routes": sorted(starts),
            "reachable_from_start_or_entry_points": len(seen & set(nodes)),
            "unreachable_routes": unreachable,
            "seconds": round(time.time() - t0, 1)},
        "graph_tree": [tree_of(r) for r in roots],
        "graphs": gout,
        "routes": routes,
        "adjacency": {k: sorted(v) for k, v in sorted(adj.items())},
        "graph_adjacency": [{"from": a, "to": b, "edges": n} for (a, b), n in sorted(gadj.items())],
        "edges": edges,
        "cycles": {"strongly_connected_components": comps, "simple_cycles": cycles, "self_loops": selfl},
        "entry_points": entry,
    }


def annotate(res: dict, mapping: str, app_prefix: list[str]) -> dict:
    from navpath.mapping import Mapping
    out = copy.deepcopy(res)
    want = set(re.findall(r"L[A-Za-z0-9_$/]+;", json.dumps(res)))
    pkg = res.get("package") or ""
    prefixes = [".".join(pkg.split(".")[:2]) + "."] + [p.rstrip(".") + "." for p in app_prefix]
    mp = Mapping(mapping, want, prefixes)

    def unit_name(u: str) -> str | None:
        if "@" in u and re.fullmatch(r"\d+-\d+", u.rsplit("@", 1)[1]):
            s, r = u.rsplit("@", 1)
            a, b = (int(x) for x in r.split("-"))
            fr = mp.frames(s, (a, b))
            return fr[0] if fr else mp.method(s)
        return mp.method(u)

    for r in out["routes"]:
        if r.get("destination_class"):
            r["destination_class_original"] = mp.class_name(r["destination_class"])
        if r.get("screen_composable"):
            r["screen_composable_original"] = mp.method(r["screen_composable"])
        for n in r["navigates_to"]:
            n["sink"]["original"] = mp.method(n["sink"]["method"])
            n["sink"]["frames_at_pc"] = mp.frames(n["sink"]["method"], (n["sink"]["pc"], n["sink"]["pc"] + 1))[:3]
    def at_pc(sig: str, pc: int) -> list[str]:
        return mp.frames(sig, (pc, pc + 1))[:3]

    for e in out["edges"]:
        e["sink"]["original"] = mp.method(e["sink"]["method"])
        e["sink"]["frames_at_pc"] = at_pc(e["sink"]["method"], e["sink"]["pc"])
        for c in e["chain"]:
            c["original"] = unit_name(c["unit"])
    for p in out["entry_points"]:
        p["original"] = mp.method(p["method"])
        p["frames_at_pc"] = at_pc(p["method"], p["pc"])
    out["mapping"] = mapping
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("ui_tree")
    ap.add_argument("--mapping")
    ap.add_argument("--app-prefix", action="append", default=[])
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()
    tree = json.loads(Path(a.ui_tree).read_text())
    res = analyse(a.apk, tree)
    res["mapping"] = None
    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
    out = Path(a.out_dir)
    (out / "no-mapping").mkdir(parents=True, exist_ok=True)
    p1 = out / "no-mapping" / f"{stem}.navigation-path.json"
    p1.write_text(json.dumps(res, indent=1, default=str))
    print(json.dumps(res["summary"], indent=1))
    print(f"-> {p1}")
    if a.mapping:
        mapped = annotate(res, a.mapping, a.app_prefix)
        p2 = out / f"{stem}.navigation-path.json"
        p2.write_text(json.dumps(mapped, indent=1, default=str))
        print(f"-> {p2}")


if __name__ == "__main__":
    main()
