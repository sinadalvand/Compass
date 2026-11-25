# ui-screen-text

Finds every **fixed (build-time) text** of a Jetpack Compose APK and uses it as an **anchor** to tell which
route, in which navigation graph, is on screen. Dynamic text (view-model state, network data) is out of scope.

```
python ui_screen_text.py <app.apk> <ui-tree.json> <navigation.json> [--mapping mapping.txt]
       [--app-prefix PKG ...] [--min-confidence medium] [--out-dir output]
```
`pip install -r requirements.txt` (androguard 4.1.4, loguru). Inputs: the ui-tree JSON (`../ui-tree`) and
the navigation JSON (`../ui-navigation`; its `owned` / `shared` unit lists say what code belongs to a route).
No code is imported from sibling folders.

| run | output |
|---|---|
| with `--mapping` | `output/<stem>.screen-text.json` |
| without | `output/no-mapping/<stem>.screen-text.json` (feed it the `no-mapping` navigation JSON) |

The mapping only adds `original` names (unit, screen composable); it never finds or filters texts, so the
anchors are identical in both outputs.

## What is detected
| kind | how | confidence |
|---|---|---|
| `string-resource` | a `const` int in the route's DEX units that is a string id of `resources.arsc` (`stringResource(R.string.x)`); every locale of the APK is stored in `values` | high |
| `hardcoded` | string literal passed to a named widget (`Text("…")`) | high |
| `hardcoded` | literal passed to an app composable, readable text | medium |
| `hardcoded` | other readable `const-string` in the unit (template part, exception message) | low |

Anchors need `--min-confidence` (default medium), ≥ 2 letters, and a non-library resource name (`abc_`, `m3c_`, …).
Low ones stay in `routes[].texts` only.

## JSON
`graphs` (routes + graph-unique anchor ids) · `routes` (every text occurrence with unit, widget, ownership;
`anchor_ids`, `unique_anchor_ids`) · `anchors` (one per casefolded text: `values` per locale, `pattern` regex for
`%1$s` format strings, `routes`, `unique_to_route`, `unique_to_graph`, `weight` = 1/route_count) ·
`index` (normalised text in any locale → anchor ids) · `unassigned` (texts of units no route owns).

## Matching a screen
Take the visible texts (uiautomator dump), casefold + collapse whitespace, look each up in `index` (or test
`pattern`), add `weight` to every route of the anchor; the highest sum is the route, and the graphs of the
top routes give the graph. Anchors with `route_count` > 1 are weak; `unique_to_graph` ones decide the graph.

## Limits
- Routes whose screen code ui-navigation did not assign (R8-merged lambdas) have
  no anchors; their texts sit in `unassigned`. ui-screen-tree resolves these, ui-navigation does not yet.
- Shared units give a route the texts of helpers it calls even if a given branch is not shown.
- `plurals` and `string-array` resources are not resolved; resource ids stored in fields are not seen.
