"""GAPS-style backward queries on the app subgraph (docs/graph/report.md 6.4-6.6)."""
from __future__ import annotations

import rustworkx as rx
from rustworkx.visit import BFSVisitor, PruneSearch

from .graph import UIGraph, app_roots, app_subgraph


class Query:
    """Builds the app subgraph, its reversed copy and the roots once, for many targets."""

    def __init__(self, G: UIGraph):
        self.G = G
        self.sub, self.remap = app_subgraph(G)      # remap: old -> new (subgraph renumbers)
        self.rev = self.sub.copy()                   # reverse() works in place: copy first
        self.rev.reverse()
        self.roots = [self.remap[r] for r in app_roots(G) if r in self.remap]
        self._dom: dict[int, dict[int, int]] = {}

    def ids(self, nodes) -> list[str]:
        return [self.sub[n]["id"] for n in nodes]

    def shortest_path(self, target: int) -> tuple[int | None, list[int] | None]:
        """Shortest app-only path from any root to the target (6.4); returns (root, path)."""
        t = self.remap.get(target)
        if t is None:
            return None, None
        best = (None, None)
        for r in self.roots:
            paths = rx.digraph_dijkstra_shortest_paths(self.sub, r, target=t)
            if t in paths and (best[1] is None or len(paths[t]) < len(best[1])):
                best = (r, list(paths[t]))           # no path -> {} (gotcha 9)
        return best

    def must_pass(self, root: int, target: int) -> list[int]:
        """Immediate-dominator chain root -> target: nodes every path must cross (6.5)."""
        if root not in self._dom:
            self._dom[root] = rx.immediate_dominators(self.sub, root)
        dom, t = self._dom[root], self.remap[target]
        chain, x = [], t
        while x != root and x in dom:
            chain.append(x)
            x = dom[x]
        return list(reversed(chain))

    def backward(self, target: int, max_depth: int = 6) -> list[int]:
        """Bounded backward BFS from the target: app composables (RESTARTABLE) above it (6.6)."""
        rev, t = self.rev, self.remap[target]

        class Back(BFSVisitor):
            def __init__(self):
                self.depth = {t: 0}
                self.hits = []

            def tree_edge(self, e):
                u, v, _ = e
                self.depth[v] = self.depth[u] + 1
                if self.depth[v] > max_depth:
                    raise PruneSearch

            def discover_vertex(self, v):
                if rev[v]["type"] == "method" and rev[v]["cls"] == "RESTARTABLE":
                    self.hits.append(v)

        vis = Back()
        rx.bfs_search(rev, [t], vis)
        return vis.hits

    def run(self, target: int, max_depth: int = 6) -> dict:
        d = self.G.g[target]
        out = {"target": d["id"], "name": d.get("name"), "text": d.get("text") or [],
               "original_callee": d.get("original_callee")}
        root, path = self.shortest_path(target)
        out["root"] = self.sub[root]["id"] if root is not None else None
        out["path"] = self.ids(path) if path else None
        out["must_pass"] = self.ids(self.must_pass(root, target)) if root is not None else None
        out["backward"] = self.ids(self.backward(target, max_depth))
        return out


def text_targets(G: UIGraph) -> list[int]:
    """Default targets: every app widget that carries a string literal."""
    g = G.g
    return [i for i in g.node_indices()
            if g[i]["type"] == "widget" and g[i]["origin"] == "app" and g[i].get("text")]
