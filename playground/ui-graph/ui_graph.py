"""ui-graph: widget / call-hierarchy graph of a ui-tree.json on rustworkx (docs/graph/report.md).

usage: python ui_graph.py <ui-tree.json> [--mapping mapping.txt] [--out-dir output]
                          [--target-text T] [--root SIG ...] [--expand-lib] [--max-depth 6]

writes <stem>.rx.tree.json, <stem>.rx.graphml, <stem>.queries.json, <stem>.html and rows in
<out-dir>/ui-graph.duckdb
"""
from __future__ import annotations

import argparse
import collections
import json
import time
from pathlib import Path

import rustworkx as rx

from uigraph.graph import app_roots, build, short, ui_tree, write_graphml
from uigraph.html import write_html
from uigraph.index import to_duckdb
from uigraph.queries import Query, text_targets


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ui_tree")
    ap.add_argument("--mapping", help="R8 mapping.txt of the same build: adds original names")
    ap.add_argument("--app-prefix", action="append",
                    help="extra package prefix counted as app code in the R8 truth (e.g. generated code)")
    ap.add_argument("--out-dir", default="output")
    ap.add_argument("--root", action="append")
    ap.add_argument("--target-text", help="also report the query for the first widget with this text")
    ap.add_argument("--expand-lib", action="store_true")
    ap.add_argument("--max-depth", type=int, default=6)
    a = ap.parse_args()

    t0 = time.time()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")

    G = build(json.loads(Path(a.ui_tree).read_text()))
    g = G.g
    truth = None
    if a.mapping:
        from uigraph.truth import annotate
        truth = annotate(G, a.mapping, a.app_prefix)

    roots = [G.idx[r] for r in a.root] if a.root else app_roots(G)
    trees = [ui_tree(G, r, a.expand_lib) for r in roots]
    (out / f"{stem}.rx.tree.json").write_text(json.dumps(trees, indent=1))

    graphml = out / f"{stem}.rx.graphml"
    write_graphml(G, str(graphml))
    back = rx.read_graphml(str(graphml))[0]          # round-trip check

    q = Query(G)
    targets = text_targets(G)
    results = [q.run(t, a.max_depth) for t in targets]
    focus = None
    if a.target_text:
        t = next((i for i in g.node_indices() if g[i]["type"] == "widget"
                  and a.target_text in (g[i].get("text") or [])), None)
        focus = q.run(t, a.max_depth) if t is not None else {"target_text": a.target_text, "found": False}
    (out / f"{stem}.queries.json").write_text(json.dumps(
        {"apk": g.attrs["apk"], "max_depth": a.max_depth, "target_text": focus, "targets": results},
        indent=1))

    db = to_duckdb(G, str(out / "ui-graph.duckdb"))

    types = collections.Counter((g[i]["type"], g[i]["origin"]) for i in g.node_indices())
    reached = [r for r in results if r["path"]]
    summary = {
        "apk": g.attrs["apk"], "package": g.attrs["package"],
        "nodes": g.num_nodes(), "edges": g.num_edges(),
        "edge_kinds": dict(collections.Counter(e["kind"].split("#")[0] for e in g.edges())),
        "nodes_by_type_origin": {f"{k[0]}/{k[1]}": v for k, v in sorted(types.items())},
        "roots": [short(g[r]["id"]) for r in roots],
        "graphml_roundtrip": [back.num_nodes(), back.num_edges()],
        "text_targets": len(results), "targets_with_path": len(reached),
        "avg_path_len": round(sum(len(r["path"]) for r in reached) / len(reached), 2) if reached else None,
        "avg_must_pass": round(sum(len(r["must_pass"]) for r in reached) / len(reached), 2) if reached else None,
        "duckdb_rows": db,
        "r8_truth": truth,
        "seconds": round(time.time() - t0, 2),
    }
    write_html(G, roots, trees, summary, str(out / f"{stem}.html"))
    (out / f"{stem}.summary.json").write_text(json.dumps(summary, indent=1))

    print(f"== {stem}: {summary['nodes']} nodes, {summary['edges']} edges, {len(roots)} roots")
    print("   roots:", summary["roots"])
    print(f"   text targets {len(results)}, with path {len(reached)}, avg path {summary['avg_path_len']},"
          f" avg must-pass {summary['avg_must_pass']}")
    if focus and focus.get("path"):
        sh = lambda p: short(p) + (p[p.index('#'):] if '#' in p else '')
        print("   path:", [sh(p) for p in focus["path"]])
        print("   must-pass:", [sh(p) for p in focus["must_pass"]])
        print("   backward:", [short(p) for p in focus["backward"]])
    print("   duckdb:", db, " graphml round-trip:", summary["graphml_roundtrip"])
    if truth:
        print("   r8 truth:", truth)
    print(f"   -> {out}/{stem}.{{rx.tree.json,rx.graphml,queries.json,html,summary.json}}  ({summary['seconds']}s)")


if __name__ == "__main__":
    main()
