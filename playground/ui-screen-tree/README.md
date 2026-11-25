# ui-screen-tree

Extracts the **hierarchical widget tree of one navigation destination** (screen) of a Jetpack
Compose APK. It combines the other playground tools:
- [`ui-tree`](../ui-tree): what each composable emits, in order;
- [`ui-navigation`](../ui-navigation): route → content region → screen composable;
- [`ui-graph`](../ui-graph): the same widget / call / content model.

It walks the screen top-down. The tree is built from the APK; `mapping.txt` is optional and only
adds original names as labels.

```
pip install -r requirements.txt        # androguard 4.1.4, loguru (Python 3.11+)
python screen_tree.py <app.apk> <ui-tree.json> <navigation.json> --route ROUTE \
       [--mapping mapping.txt] [--app-prefix PKG ...] [--all] [--max-depth 40] [--out-dir output]
```

Output: `output/<stem>.<route>.screen-tree.json` (full tree) and `.txt` (an indented tree, as below).

## How it walks a screen

| step | what |
|---|---|
| root | the destination's content method + class-id region, taken from `navigation.json` |
| barriers | every other destination's content method and screen composable: shown as `→ screen`, not entered |
| emits | per unit, ui-tree emits in instruction order. Named library widgets (keycat / yaml) → widget nodes; app composables → nested `fn` nodes; content lambdas → children of the call that receives them; content-parameter calls → `slot` leaves |
| **R8-merged lambdas** | entered only in the class-id case(s) the caller constructs. The id is read from the constructor's **int** argument at any position (ui-navigation assumes the last one, so it misses lambdas built as `<init>(Object, int, Object)`). Static singleton / ComposableSingletons fields are handled as in ui-navigation. |
| **inline layouts** | `Column` / `Row` / `Box` are inline, so their children are flat in the bytecode. ui-tree records the node **end** (`node_end`); the script finds the node **start** = `Composer.createNode(factory)`, detected structurally (the composer `(F)V` call whose count equals the node_end count in the most methods), and nests everything in between. The label comes from the measure-policy marker before the start (`columnMeasurePolicy` → `Column`), else `Layout`. |
| unnamed composables | kept when they look like UI: they have handlers, text or content, or are void and take a `Modifier`. The Modifier type is detected structurally (the parameter most often placed right before the Composer), which catches R8 class-merged `Spacer` and app button wrappers. Helpers (`Updater.set`, `stringResource`, theme getters) are hidden unless `--all`. |
| texts | string literals plus **`stringResource(R.string.x)`**: the int id is tracked in the DEX and resolved through the APK's resource table (default locale) |

## Limits

- **Library composables keycat did not name** count as app code: `animateFloat`, `SideEffect`, `rememberAsyncImagePainter`. They appear as `fn` nodes; with `--mapping` their androidx original is shown.
- **Inline `Box` without a named measure policy** is labelled `Layout`.
- **Merged lambdas the caller does not construct** stay unresolved and are hidden (e.g. Compose's node-setter singleton).
- **Modifier handlers are not attributed.** E.g. `Modifier.clickable(onClick = …)` on the last `Text`; the `handlers` count on `Text` is its own lambda arguments.
- **Strings use the default locale only.**

## Mapping a runtime dump: `map_dump.py`

`map_dump.py` maps a uiautomator dump (the accessibility tree, e.g. from
[`scripts/capture_ui_pages.py`](../../scripts/capture_ui_pages.py)) onto one or more screen trees. It
ranks the screens, then pairs runtime nodes with static nodes.

```
python map_dump.py <dump.xml> <screen-tree.json> [more ...] --apk <app.apk> [--out-dir output]
# -> output/<dump stem>.mapping.{md,json}
```

| # | pattern | runtime side | static side |
|---|---|---|---|
| 1 | **resource-id anchor** (locale-independent) | text → string-resource id(s), looked up in *every* locale table of the APK; this also detects the runtime language | `text_res` = the `stringResource` id tracked in the DEX. Ids passed to a composable (`PageHeader(title, subtitle)`) are inherited by its `Text` children, in order. |
| 2 | **kind** | `TextView` → text; clickable `View` / `Button` → button (merged semantics: its child texts belong to it); leaf `View` → image; a node whose children are ≥ 2 clickable rows → list | `Text` → text; `Icon`/`Image` → image; `Lazy*` → list; a void composable with a handler (and text) → button |
| 3 | **invisible statics** | — | `Column`/`Row`/`Box` layouts, `Spacer`, slots: no accessibility node, skipped |
| 4 | **alternative branches** | — | content lambdas handed to one call (`expanded` / `stacked`) are tried one at a time; ties are broken by **geometry** (runtime nodes stacked vertically → `Column` branch, side by side → `Row`) |
| 5 | **composition order** | pre-order of the dump | pre-order of the tree: aligned with Needleman-Wunsch (anchor +6/+8, kind +2, compatible kind +1, mismatch −2, resource-id clash −3, gap −0.5) |
| 6 | **data-driven items** | list rows | the `LazyColumn`: its item lambda is not expanded statically; rows are reported as items |
| 7 | **conditional nodes** | — | static-only nodes (a back button or logo not shown) become gaps |
