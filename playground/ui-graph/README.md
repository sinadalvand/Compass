# ui-graph

Turns a `*.ui-tree.json` from [`../ui-tree`](../ui-tree) into a widget / call-hierarchy graph on
**rustworkx**, following [`docs/graph/report.md`](../../docs/graph/report.md). From the graph it builds:
- the ordered UI tree;
- the GAPS-style backward queries: paths, must-pass dominators, bounded backward BFS;
- a GraphML export, a DuckDB index and an interactive HTML viewer.

```
pip install -r requirements.txt                       # rustworkx 0.18.1, duckdb 2.0.0 (Python 3.10+)
python ui_graph.py <ui-tree.json> [--mapping mapping.txt] [--app-prefix PKG ...]
                   [--target-text T] [--root SIG ...] [--expand-lib] [--max-depth 6] [--out-dir output]
```

## Layout

| file | what |
|---|---|
| `uigraph/graph.py` | port of `docs/graph/rx_index.py` (build, classify, app_roots, app_subgraph, ui_tree, path_to_widget, write_graphml). The logic is unchanged, and the tree output is byte-identical to the reference. |
| `uigraph/queries.py` | report §6.4–6.6: shortest app-only path from a root, must-pass chain (`immediate_dominators`), bounded backward BFS (`BFSVisitor` + `PruneSearch`, depth 6) |
| `uigraph/index.py` | §6.7 DuckDB: tables `methods`, `widgets`, `edges`, `roots` and view `app_nodes`. Rows are keyed by `apk` + string id, never by the int index. |
| `uigraph/truth.py` | optional R8 ground truth (see below) |
| `uigraph/html.py` | self-contained viewer (vis-network 9.1.9 from cdnjs) |

Graph model (report §6.1):
- **Nodes:** `method` (smali signature) and `widget` (`<sig>#<emit idx>`, with name, text and handlers).
- **Edges:** `emits`, `calls#<idx>`, `content`, `instance_of`, `builder`.
- **Origins:** `app` / `lib` / `external`, from `classify()`.

All the gotchas in report §8 are handled: edge dedup + `seq`, `subgraph_with_nodemap` remap, `copy()` before `reverse()`, `has_edge` guard, stringified GraphML, `check_cycle=False`.

**R8 ground truth (`--mapping`).** The graph is built from the APK alone. With the build's `mapping.txt`, extra fields are added; `label` / `name` never change.
- Method nodes get `original`, `is_composable` and `truth_origin`.
- Widget nodes get `original_callee`.

Retracing reuses [`../ui-tree-check/check_r8.py`](../ui-tree-check). `truth_origin` looks at all frames of a method, because R8 synthetic lambda classes have no package of their own. `--app-prefix` adds packages that count as app code, e.g. generated navigation code.

## Outputs (`output/`)

| file | content |
|---|---|
| `<stem>.rx.tree.json` | ordered UI tree, one per app root |
| `<stem>.rx.graphml` | whole graph; round-trip checked with `rx.read_graphml` |
| `<stem>.queries.json` | for every app widget with a string literal: root, path, must-pass chain, backward hits; plus `--target-text` |
| `<stem>.html` | interactive viewer: filter by origin and type, search (including R8 names), node details, collapsible UI tree that focuses the graph |
| `<stem>.summary.json` | counts, query stats, DuckDB row counts, R8 truth stats |
| `ui-graph.duckdb` | every apk run so far (ToyApp); re-running an apk replaces its rows |

## Results (ToyApp R8 full build, cell 4)

```
python ui_graph.py ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json \
    --mapping ../../temp/apks/dev.sina.toyapp/release-R8full/ToyApp-4-release-R8full-mapping.txt --target-text go
```

| | ToyApp |
|---|---|
| nodes / edges | 391 / 514 |
| methods app / lib / external | 64 / 115 / 2 |
| widgets app / lib | 75 / 135 |
| edges: emits / instance_of / calls / content / builder | 210 / 167 / 85 / 42 / 10 |
| app roots | 7 |
| text targets reached from a root | 28 / 28 |
| avg path length / avg must-pass nodes | 3.61 / 2.57 |
| run time | ~1 s |

**Check against the doc on ToyApp.** Every value quoted in `docs/graph/report.md` is reproduced:
- 391 nodes and 514 edges;
- the same 7 roots;
- path `Lra;->f → Lh70;->c → #36 → Lqj;->c → #111` for `--target-text go`;
- must-pass `Lh70;->c → Button #36 → Lqj;->c → Text #111`;
- backward hits `Lh70;->c, Ldg1;->g`.

The `.rx.tree.json` is byte-identical to the output of `docs/graph/rx_index.py`.

**R8 truth.** Every ui-tree node was retraced (ToyApp 179/179). `is_composable` is 178/179, the same as [`../ui-tree-check`](../ui-tree-check). The doc's `classify()` heuristic compared with the true origin of the ui-tree's own methods:

| | ToyApp |
|---|---|
| classified app, truly app | 49 |
| classified app, truly lib | 15 |
| classified lib, truly app | 2 |
| classified lib, truly lib | 113 |
| accuracy | 90.5 % |

Most false "app" labels are library composables that keycat did not name. `classify()` treats an unnamed RESTARTABLE method as app code.

## Notes

- The HTML loads vis-network from cdnjs, so it needs network access the first time. Graph data is embedded.
