"""Navigation model of a Compose APK: destinations (routes), graphs, route -> route edges with their
call chains, the app start route(s) and entry points.

Adapted from ../ui-navigation-path/ui_navigation_path.py `analyse()`: same detection and the same
reverse DEX graph (`reach.Backward`), but the internals (destinations, the Backward graph, edges with
chains) are kept as objects so the route search can reuse them instead of a JSON file."""
from __future__ import annotations

import collections
from dataclasses import dataclass, field

from . import detect
from .dex import Dex
from .graphs import find_graphs
from .reach import Backward, index_sinks
from .screens import _idx_range


def screen_composable(dex: Dex, tree: dict, d) -> str | None:
    """First app composable the destination's content calls INSIDE its class-id region.

    Adapted from ui-navigation-path, which ignores the region: R8 merges several destinations'
    Content into one method (one class-id case each), so the first call of the whole method is the
    screen of only one of them. ui-tree may also hold emits for one case only; then the region is
    read from the DEX."""
    sig, region = d.content.get("method"), d.content.get("region")
    node = tree["nodes"].get(sig)
    if not node:
        return None
    nodes = tree["nodes"]
    lib = {e["callee"] for n in nodes.values() for e in n["emits"] if e.get("named_by") and e.get("callee")}

    def screenish(c):
        return c in nodes and c not in lib and nodes[c]["cls"] != "LAMBDA_BODY"

    rng = _idx_range(dex, sig, tuple(region)) if region else None
    calls = sorted((e["idx"], e["callee"]) for e in node["emits"]
                   if screenish(e.get("callee")) and (rng is None or rng[0] <= e["idx"] < rng[1]))
    if calls:
        return calls[0][1]
    m = dex.get(sig) if region else None
    for i in (m.ins if m else []):
        if region[0] <= i.pc < region[1] and i.op.startswith("invoke") and screenish(i.arg):
            return i.arg
    return None


@dataclass
class Nav:
    dex: Dex
    tree: dict
    dests: list
    graphs: list
    B: Backward
    edges: list[dict] = field(default_factory=list)       # {from, to, kind, sink, chain}
    entry: list[dict] = field(default_factory=list)       # sinks no screen reaches
    starts: set[str] = field(default_factory=set)         # app start route(s)
    by_route: dict = field(default_factory=dict)          # route -> Destination
    screen_of: dict = field(default_factory=dict)         # route -> screen composable sig

    @property
    def adj(self) -> dict[str, set[str]]:
        a = collections.defaultdict(set)
        for e in self.edges:
            if e["to"]:
                a[e["from"]].add(e["to"])
        return a

    def nav_path(self, route: str) -> tuple[list[str], str]:
        """Shortest route sequence app-start -> route (BFS over nav edges). Falls back to an entry
        point (bottom bar, deep link, start resolver) when the start route cannot reach it.
        -> ([routes...], origin) with origin 'app-start' | 'entry-point:<method>' | 'unreachable'."""
        adj = self.adj
        seeds = [(s, "app-start") for s in sorted(self.starts)]
        seeds += [(p["to"], f"entry-point:{p['method']}") for p in self.entry if p.get("to")]
        best = None
        for seed, origin in seeds:
            prev, q = {seed: None}, collections.deque([seed])
            while q:
                v = q.popleft()
                if v == route:
                    break
                for w in sorted(adj.get(v, ())):
                    if w not in prev:
                        prev[w] = v
                        q.append(w)
            if route in prev:
                p, x = [], route
                while x is not None:
                    p.append(x)
                    x = prev[x]
                p.reverse()
                # the real app start wins over entry points of equal length
                if best is None or len(p) < len(best[0]) or (len(p) == len(best[0]) and origin == "app-start"
                                                              and best[1] != "app-start"):
                    best = (p, origin)
        return best if best else ([route], "unreachable")

    def edge(self, a: str, b: str) -> dict | None:
        return next((e for e in self.edges if e["from"] == a and e["to"] == b), None)


def build(dex: Dex, tree: dict) -> Nav:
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
                     "sink": {"method": msig, "pc": s_["pc"], "via": s_["via"]}, "chain": path}
                key = (route, to)
                if key not in best or len(path) < len(best[key]["chain"]):
                    best[key] = e
    roots = [g.cls for g in graphs if g.parent is None]
    nav = Nav(dex, tree, dests, graphs, B,
              edges=sorted(best.values(), key=lambda e: (e["from"], str(e["to"]))),
              entry=entry, starts={graph_start(r) for r in roots} - {None})
    nav.by_route = {d.route: d for d in dests}
    nav.screen_of = {d.route: screen_composable(dex, tree, d) for d in dests if d.content.get("method")}
    return nav
