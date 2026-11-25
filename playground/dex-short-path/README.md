# dex-short-path

Given a Compose APK's [`ui-tree`](../ui-tree) and a **target method**, this finds the UI paths from
a screen's root composable, through the **widget whose tap leads to the target**, down to the target,
and **ranks them by how hard they are to drive automatically** — so the top path is the easiest way
to reach the target (the "short path", GAPS-style).

The ranking uses four penalty families (higher = harder):

| family | what it penalises |
|---|---|
| **entry** | the path starts at an entry a test can't fire (BOOT_COMPLETED, push / FCM, app widget, shortcut) |
| **locator** | a widget step has no usable locator (no text / contentDescription / testTag, or it is a list / loop item with no stable index) |
| **guard** | a step is behind an unsatisfiable / out-of-scope guard (OTP, payment, camera, biometric, permission, live server data) |
| **external** | a step hands off to another app (share sheet, file / photo picker, browser, camera) |

Lowest penalty + shortest first.

**Standalone.** `dslib/{dex,mapping}.py` are copied from [`../ui-navigation-path`](../ui-navigation-path),
`dslib/graph.py` from [`../ui-graph`](../ui-graph); `dslib/{score,bridge}.py` are new.

```
pip install -r requirements.txt          # rustworkx 0.18.1, androguard 4.1.4, loguru
uv run --no-project --python 3.12 --with-requirements requirements.txt python dex_short_path.py \
    <ui-tree.json> --target <sig | Lcls;->name | composable-name> \
    [--apk app.apk] [--mapping mapping.txt] [--nav navigation-path.json] \
    [--bridge] [--max-paths 200] [--cutoff 14] [--out-dir output]
# -> output/<stem>.<target>.short-path.json
```

- `--target` matches a graph method node by exact signature, `Lcls;->name`, or (with `--mapping`) by
  the method's original simple name.
- `--apk` turns on the guard / external / locator checks that read the DEX; without it, scoring uses
  the ui-tree alone (text locators + length).
- `--nav` (a `../ui-navigation-path` JSON) sharpens the **entry** check (is the screen reachable only
  via a system entry?).
- `--bridge` (experimental) lets the target be a plain function (not a composable) by reaching it
  through the DEX call graph — see Limitations.

## How it works

1. **Graph.** Build the widget / call graph from the ui-tree (ui-graph model: method and widget
   nodes; `emits` / `calls` / `content` / `instance_of` edges).
2. **Target.** Resolve the target to one or more method nodes.
3. **Paths.** Take the slice `ancestors(target) ∪ roots that reach it`, and enumerate every simple
   path `screen-root → … → widget → … → target` in it (`rustworkx.all_simple_paths`, bounded by
   `--cutoff` and `--max-paths`). A path must contain at least one **interactive** widget (a tappable
   step: `handlers`, or a Button / Chip / TextField / clickable…), or it is dropped.
4. **Score.** Per path, sum the four families:
   - *entry* from the root screen (× level), using `--nav` when given;
   - *locator* per interactive widget — `0` text / resource / testTag, `1` type + stable index, `2`
     list / loop item (reused from ui-handlers / ui-conditions ideas);
   - *guard* and *external* per **app composable** on the path (name / anchor based: OTP, payment,
     camera, permission, server-data tokens; Intent `ACTION_SEND/VIEW/GET_CONTENT`, ActivityResult
     contracts, choosers, custom tabs);
   - plus path length as a tie-break.
5. **Rank.** Sort ascending, dedupe by (root, target, trigger widget) keeping the cheapest, output
   JSON. `best` is the easiest path; each path lists its `trigger_widget`, `reasons` and full `path`.

## Output (`<stem>.<target>.short-path.json`)

`targets`, `roots_reaching_target`, `paths_found`/`paths_kept`, `weights`, `best`, and `paths[]`,
each with `penalty`, `length`, `route`, `trigger_widget`, `reasons[]` (family / level / why / at)
and `path[]` (ordered nodes with original names when `--mapping` is given).

## Limitations (first version — read before trusting the output)

- **Composition-graph over-approximation.** The ui-graph is a *composition* graph; under R8 its
  app/lib classification is imperfect, so a target can appear reachable from more roots than is real. The ranking still floats the cheapest real path up, but the
  path count is an over-estimate. No ground-truth accuracy has been measured yet.
- **`--bridge` is experimental.** A plain function (e.g. `Navigator.toX`) is not a graph node. The bridge
  finds graph nodes that reach it by a bounded reverse BFS over call + lambda-creation edges
  (precision rules borrowed from ui-navigation-path: subtype-bounded interface resolution,
  instance-only creation, ≤ 3 creation sites, hub cutoff). It works, but the **appended DEX call
  tail after the trigger widget is approximate** — the shortest reverse path often threads through
  coroutine / Compose-runtime glue. Guard / external are therefore scored on the app composables of
  the UI path only, never on the tail. For precise leaf-function reachability, the right engine is
  [`../ui-navigation-path`](../ui-navigation-path)'s `reach.Backward`; wiring it in is future work.
- **Locator / guard / external detection is name- and anchor-based,** meant for ranking, not as
  ground truth. `testTag` detection accepts any const-string near the widget as a potential locator.
- **Entry** is only as good as the `--nav` input; without it, only self-evidently system entries are
  flagged.
