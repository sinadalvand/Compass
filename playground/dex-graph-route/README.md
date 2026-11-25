# dex-graph-route

Given a **target smali method** of a Jetpack Compose APK, this tool finds every route from the outermost UI down to it. The target can be a ViewModel method, a repository call, an R8-merged lambda, or any other non-composable function. Each route is:

```
app start → screen → [tap widget] → screen → … → screen → [tap widget 'text'] → handler lambda → … → target
```

It writes the routes in the shape of GAPS' `legacy/demo/out/<app>/<app>/<app>-instr.json`. Each `path_N` keeps `call_sequence` and `path`, and adds `target`, `trigger`, `route`, `sequence` and `graph`. Every step carries its **real name** (from `mapping.txt`) next to the obfuscated one.

**Standalone.** Nothing outside this folder is imported, and no other tool's output is read. The code was copied from the other playground tools (`dgr/`):

| file | from | change |
|---|---|---|
| `dgr/{dex,detect,graphs,reach,mapping}.py` | `../ui-navigation-path/navpath` | none |
| `dgr/screens.py` | `../ui-navigation/uinav/screens.py` | none |
| `dgr/screen_tree.py` | `../ui-screen-tree/screen_tree.py` | CLI removed, relative imports |
| `dgr/handlers.py` | `../ui-handlers/ui_handlers.py` | CLI removed; `Dex.from_analysis` (one APK load); rows keep `_path_nodes` |
| `dgr/navigation.py` | `../ui-navigation-path/ui_navigation_path.py` `analyse()` | returns objects; `screen_composable` respects the class-id region |
| `dgr/route.py`, `dex_graph_route.py` | new | target cases, backward slice, all-path search, trigger / widget, names, output |

The only input besides the APK is its **ui-tree**, generated with ui-tree's code into `input/`.

```
pip install -r requirements.txt                 # androguard 4.1.4, loguru (Python 3.11+)
python ../ui-tree/ui_tree.py --keycat --out-dir input <app.apk>     # once per build
python dex_graph_route.py <app.apk> input/<stem>.ui-tree.json --target 'Lcls;->m(desc)ret' \
       [--mapping mapping.txt] [--app-prefix PKG ...] [--case ID|default ...] [--name SUBSTR] \
       [--max-paths 200] [--variants 1] [--max-depth 22] [--out-dir output]
# -> output/<stem>.<target>[.<filter>].route-instr.json   GAPS-style routes (main output)
#    output/<stem>.<target>[.<filter>].summary.json       per target case: counts, screens, non-UI entries
#    output/<stem>.<target>[.<filter>].route.txt          the same routes, readable
```

**Shortcut:** `./route.sh <app.apk> '<smali signature>' [mapping.txt] [options]`. It builds the APK's ui-tree into
`input/` if needed, runs the tool and prints the path of the `-instr.json`. With `mapping.txt` the result goes to
`output/` with original names; without it, to `output/no-mapping/`. Optional env: `APP_PREFIX=…`, `OUT_DIR=…`.
Example: `./route.sh $A/<app>.apk '<smali signature>' $A/<app>-mapping.txt --name <function name>`.

- `--case` / `--name`: an R8-merged lambda method (`switch` on its class-id field) holds many unrelated functions. By default every case is a separate target. `--case <id>` keeps the case(s) that class id selects. `--name <SUBSTR>` keeps cases whose mapped name or inlined frames contain the text (needs `--mapping`).
- `--variants N`: number of call-chain variants kept per (screen, trigger). The default 1 keeps the shortest.
- Without `--mapping`, steps are labelled with what survives R8: routes, destination labels, library widget names (keycat), widget texts and string resources.

## How it works: the GAPS method in Compose

GAPS (`src/gaps/static`) goes backward from the target over the call graph to an entry method (a listener's `onClick`). It then finds the **view id** that registers the listener, its activity, and the ICC path from the main activity. A Compose app has no XML ids and a single activity, so each step is mapped to its Compose counterpart:

| GAPS | dex-graph-route | code |
|---|---|---|
| backward call graph | reverse DEX graph over **units** = (method, R8 class-id case): direct / static / virtual calls, interface dispatch (≤ 8 impls), **lambda creation of exactly the case its class id selects** (`reach.Backward`) | `route.Slice` |
| entry method (`onClick`) | backward slice from the target unit, stopping at a destination's `Content` unit (a screen). All simple paths are enumerated, ordered by distance to a screen, and dead ends are pruned | `Slice.screen_paths` |
| listener registration | the **trigger hop**: walking from the screen side, the first edge leaving composition (ui-tree node → non-node). `creates X #id` means a lambda was handed to a widget; `call` means the code runs during composition | `route.trigger_hop` |
| view id | the **widget** that receives that lambda. The screen's widget tree is built top-down (ui-screen-tree) and the handler analysis (ui-handlers) traces each widget's handler argument through parameters and captured fields back to the `new X(…, id)` it came from; it must match the trigger hop's class + class id. The label is the enclosing app widget (e.g. an app button wrapper) and its text | `route.Screens` |
| activity | the screen: navigation destination / route | `navigation.build` |
| ICC path from the main activity | shortest navigation path from the app start route (root graph start) over the route → route edges of ui-navigation-path. Each step has its own trigger widget, found the same way from the edge's call chain. Entry points (bottom bar, start-destination resolver, deep links) are used when the start route cannot reach the screen | `Nav.nav_path` |

**Trigger kinds** (`trigger.kind`, also in each `route[].action.kind`):

| kind | meaning |
|---|---|
| `ui-event` | the handler of a widget was resolved: `event` = click / text-input / toggle / action / callback, with the widget, its app wrapper and its text |
| `ui-event-unresolved` | the lambda goes to an app composable (`received_by`), but the widget-tree analysis did not resolve the widget (e.g. inside a dialog content lambda) |
| `effect` | handed to `LaunchedEffect` / `DisposableEffect` / …: runs when the screen is shown |
| `composition` | the target is called while the screen composes |
| `lambda` | any other lambda (library callbacks, coroutines, …) |

**Names.** The mapping is parsed only for the classes the results mention. R8 full mode merges classes and drops or reorders parameters, so class-level names and argument-count matching are unreliable here, and the tool names code as follows:
- a method: by the **outer mapping frame at the call-site pc** where the route leaves it, or by a vote over its call sites;
- a class-id case: by the frames of its own pc region;
- the target case: by the app function inlined into it (the seed), with the lambda it was written in as `lambda`;
- a merged destination `Content`: by the kept destination label (`<Name>Destination.Content`), with the merge host's mapping name in `mapping_name`.

## Output (`*.route-instr.json`)

```jsonc
{ "<target smali>": {
    "path_0": {
      "call_sequence": ["> <caller>(...)V <", "> <content>(...)V <"],  // GAPS order: target's caller … screen Content
      "path": [["main activity"],                                       // GAPS run steps: [screen, widget, text]
               ["<route>", "<app widget>", "<text>"], …],
      "target":   {method, region, case, class_ids, name, lambda, inlined_frames},
      "origin":   "app-start" | "entry-point:<method>" | "unreachable",
      "trigger":  {screen, kind, event, widget, app_widget(_original), text, widget_path(_original), handler{…}, hop{…}},
      "route":    [{step, screen, destination, content(_original), screen_composable(_original),
                    action{kind, event, widget…, text, handler, navigates_to | runs, navigation_sink}}],
      "sequence": [{i, unit, method, region, role, name, call_pc, inlined_at_call, edge_to_next}],  // outermost → target
      "graph":    {nodes: [start | screen | widget | screen-content | composable | handler | method | target],
                   edges: [launch | contains | navigate | content | call | creates X #id | click …]},
      "length":   {screens, calls}
    }, … } }
```

`path` steps use GAPS' run format, `[activity, id, text]`. Compose has no view ids, so the widget name takes the id slot; GAPS' runner falls back to `findViewWithText(text)` when the id is not found. The first step is `["main activity"]` when the route starts at the app start, and `["entry point", <origin>]` otherwise.

## Limits

- **Library-created lambdas over-approximate.** When the target case is created by library code (the Composer, coroutines), the backward graph passes through generic glue and reaches many screens. The ranking puts short paths first, but these routes are not all real.
- **Widget resolution depends on the screen tree.** Handlers inside dialog / bottom-sheet content lambdas, or used through modifiers inside library widgets, can stay unresolved. They are then reported as `ui-event-unresolved` with the receiving composable.
- **Navigation:** the shortest path from the start only; back navigation, and conditions on the way (login state, permissions), are not modelled. Screens that only an entry point reaches (bottom bar, start resolver, deep link) get `origin: entry-point:<method>`. Their GAPS `path` then starts with `["entry point", …]`, and the steps before that screen are not known.
- **ui-tree gap for merged Content:** ui-tree may record emits for only one class-id case of an R8-merged destination `Content`. The tool reads the other cases' composable calls from the DEX (`Screens._dex_children`).
- **Bounds:** backward depth 22, 20 000 units, at most 30 units per chain, `--max-paths` per case, and a DFS budget of 300 000 steps. `summary.json` reports `slice_truncated`.
- **Names are labels only**, never used for detection. Inlined frames can still be noisy in `widget_path_original` for heavily inlined layouts.
