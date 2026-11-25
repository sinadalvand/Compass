"""Widget / call-hierarchy graph of a ui-tree.json on rustworkx.

Port of docs/graph/rx_index.py (build, classify, app_roots, app_subgraph, ui_tree, path_to_widget,
write_graphml); the logic is unchanged so the output matches the reference.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import rustworkx as rx

WIDGET_KINDS = {"composable", "layout"}


def short(sig: str) -> str:
    return sig.split("(")[0]


def str_args(emit: dict) -> list[str]:
    return [a["src"][5:-1] for a in emit.get("args", []) if a["src"].startswith('str "')]


@dataclass
class UIGraph:
    """PyDiGraph + the id<->index map rustworkx does not keep for you."""
    g: rx.PyDiGraph = field(default_factory=lambda: rx.PyDiGraph(multigraph=True))
    idx: dict[str, int] = field(default_factory=dict)
    _edges: set[tuple[int, int, str]] = field(default_factory=set)  # edge-key dedup

    def node(self, nid: str, **attrs) -> int:
        i = self.idx.get(nid)
        if i is None:
            i = self.g.add_node({"id": nid, **attrs})
            self.idx[nid] = i
        return i

    def edge(self, u: int, v: int, kind: str, **attrs) -> None:
        k = (u, v, kind)
        if k in self._edges:
            return
        self._edges.add(k)
        # seq: rustworkx returns out_edges in REVERSE insertion order -> keep our own order
        self.g.add_edge(u, v, {"kind": kind, "seq": len(self._edges), **attrs})

    def __getitem__(self, nid: str) -> dict:
        return self.g[self.idx[nid]]


def build(data: dict) -> UIGraph:
    nodes = data["nodes"]
    G = UIGraph()
    G.g.attrs = {"apk": data.get("apk"), "package": data.get("package")}

    names, lib = {}, set()
    for n in nodes.values():
        for e in n["emits"]:
            if e.get("named_by") in ("keycat", "cwdb", "cwdb-library"):   # library code (named or marked)
                lib.add(e["callee"])
                if e.get("name"):
                    names.setdefault(e["callee"], e["name"])

    def method(sig: str) -> int:
        n = nodes.get(sig)
        return G.node(sig, type="method",
                      cls=n["cls"] if n else "EXTERNAL",
                      key=n.get("first_key") if n else None,
                      origin=("lib" if sig in lib else None) if n else "external",
                      label=names.get(sig, short(sig)))

    for sig, n in nodes.items():
        m = method(sig)
        for e in n["emits"]:
            kind, callee = e["kind"], e.get("callee")
            label = e.get("name") or e.get("role")
            if kind in WIDGET_KINDS and label:
                w = G.node(f"{sig}#{e['idx']}", type="widget", method=sig, idx=e["idx"],
                           name=label, role=e.get("role"), key=e.get("key"), callee=callee,
                           text=str_args(e),
                           handlers=[h["type"] for h in e.get("handlers", [])])
                G.edge(m, w, "emits", idx=e["idx"])
                for c in e.get("content", []):
                    G.edge(w, method(c), "content")
                if callee in nodes:
                    G.edge(w, method(callee), "instance_of")
            elif kind in ("call", "composable") and callee in nodes:
                G.edge(m, method(callee), f"calls#{e['idx']}", idx=e["idx"], args=str_args(e))

    for ed in data["edges"]:
        u, v, kind, via = method(ed["from"]), method(ed["to"]), ed["kind"], ed.get("via")
        if kind == "call":
            # get_all_edge_data RAISES NoEdgeBetweenNodes if no edge -> guard with has_edge
            existing = G.g.get_all_edge_data(u, v) if G.g.has_edge(u, v) else []
            if not any(d["kind"].startswith("calls") for d in existing):
                G.edge(u, v, "calls")
        elif via and not via.startswith("L"):
            src = next((w for w in G.g.successor_indices(u)
                        if G.g[w]["type"] == "widget" and G.g[w]["name"] == via), u)
            G.edge(src, v, kind)

    for rc in data.get("route_candidates", []):
        if rc["content"] in G.idx:
            G[rc["content"]].setdefault("routes", []).append(rc["route"])

    classify(G)
    return G


def classify(G: UIGraph) -> None:
    g = G.g

    def owner(i: int) -> int:
        d = g[i]
        return G.idx[d["method"]] if d["type"] == "widget" else i

    for i in g.node_indices():
        d = g[i]
        if d["type"] == "method" and d["origin"] is None and d["cls"] != "LAMBDA_BODY":
            d["origin"] = "app"
    changed = True
    while changed:
        changed = False
        for i in g.node_indices():
            d = g[i]
            if d["type"] != "method" or d["origin"] is not None:
                continue
            preds = {g[owner(p)]["origin"] for p in g.predecessor_indices(i) if owner(p) != i}
            if not preds:
                reach = rx.descendants(g, i)
                d["origin"] = "app" if any(g[r]["type"] == "method" and g[r]["origin"] == "app"
                                           for r in reach) else "lib"
            elif preds <= {"lib", "external"}:
                d["origin"] = "lib"
            elif "app" in preds:
                d["origin"] = "app"
            else:
                continue
            changed = True
    for i in g.node_indices():
        if g[i]["type"] == "method" and g[i]["origin"] is None:
            g[i]["origin"] = "app"
    for i in g.node_indices():
        if g[i]["type"] == "widget":
            g[i]["origin"] = G[g[i]["method"]]["origin"]


def app_roots(G: UIGraph) -> list[int]:
    g = G.g

    def has_widget(i):
        return any(g[x]["type"] == "widget" and g[x]["origin"] == "app"
                   for x in rx.descendants(g, i) | {i})

    return [i for i in g.node_indices()
            if g[i]["type"] == "method" and g[i]["origin"] == "app"
            and all(g[p]["origin"] != "app" for p in g.predecessor_indices(i))
            and has_widget(i)]


def app_subgraph(G: UIGraph) -> tuple[rx.PyDiGraph, dict[int, int]]:
    """Returns (subgraph, old_index -> new_index). subgraph() RENUMBERS indices."""
    keep = [i for i in G.g.node_indices() if G.g[i]["origin"] == "app"]
    sub, node_map = G.g.subgraph_with_nodemap(keep)  # node_map: new -> old
    return sub, {old: new for new, old in node_map.items()}


def ui_tree(G: UIGraph, i: int, expand_lib=False, _path=frozenset(), _args=None) -> dict:
    g = G.g
    d = g[i]
    out = {"id": d["id"], "type": d["type"], "label": d.get("name") or d.get("label"),
           "origin": d["origin"]}
    for k in ("text", "routes"):
        if d.get(k):
            out[k] = d[k]
    if _args:
        out["call_args"] = _args
    if i in _path:
        out["cycle"] = True
        return out
    _path = _path | {i}
    kids = []
    for _, v, ed in sorted(g.out_edges(i), key=lambda e: (e[2].get("idx", 10**9), e[2]["seq"])):
        vd = g[v]
        if vd["origin"] == "external":
            continue
        if not expand_lib and vd["type"] == "method" and vd["origin"] == "lib":
            continue
        kids.append(ui_tree(G, v, expand_lib, _path, ed.get("args")))
    if kids:
        out["children"] = kids
    return out


def path_to_widget(G: UIGraph, target: int) -> list[str] | None:
    """Shortest app-only path from any root to `target` (GAPS backward path, Compose edition)."""
    sub, remap = app_subgraph(G)
    t = remap[target]
    best = None
    for r in app_roots(G):
        if r not in remap:
            continue
        paths = rx.digraph_dijkstra_shortest_paths(sub, remap[r], target=t)
        if t in paths and (best is None or len(paths[t]) < len(best)):
            best = [sub[n]["id"] for n in paths[t]]
    return best


def write_graphml(G: UIGraph, path: str) -> None:
    """GraphML needs typed scalar attributes -> copy into a flat-string graph."""
    h = G.g.copy()
    for i in h.node_indices():
        h[i] = {k: (",".join(map(str, v)) if isinstance(v, list) else "" if v is None else str(v))
                for k, v in h[i].items()}
    for e in h.edge_indices():
        h.update_edge_by_index(e, {"kind": h.get_edge_data_by_index(e)["kind"]})  # new dict, no mutation
    rx.write_graphml(h, path)
