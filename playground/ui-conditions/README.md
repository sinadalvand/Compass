# ui-conditions

Given a **Compose APK**, its **ui-tree**, and a **target smali method** (a ViewModel method, a
repository call, an R8-merged lambda, …), this tool finds every **guard** that gates reaching the
target on the calling graph of that function, and names the **variable** and the **widget**
responsible for each guard — so the guard can be satisfied (bypassed) by the dynamic phase.

It is the GAPS-C method of
[`docs/conditions/GAPS-C Detecting Guards on Compose Callbacks (Debug and R8 Full).md`](../../docs/conditions/GAPS-C%20Detecting%20Guards%20on%20Compose%20Callbacks%20%28Debug%20and%20R8%20Full%29.md),
and it runs unchanged on debug / noR8 and on R8 full builds.

```
pip install -r requirements.txt       # androguard 4.1.4, loguru (Python 3.11+)
python ui_conditions.py <app.apk> <ui-tree.json> --target 'Lcls;->m(desc)ret' \
       [--mapping mapping.txt] [--app-prefix PKG ...] [--name SUBSTR] [--case ID ...] \
       [--route-json FILE] [--out-dir out]
# or:  ./run.sh <app.apk> '<target smali>' [mapping.txt] [extra args]
```

Output per target: `out/<stem>.<target>.conditions.json` and `.md`.

The only inputs are the **APK** and its **ui-tree** (built once with
`python ../ui-tree/ui_tree.py --keycat --out-dir input <app.apk>`). With `--mapping`, the variables
and widgets are relabelled with their original names (labels only — never used for detection).

## How it works

The tool is two layers stacked on [`../dex-graph-route`](../dex-graph-route) (vendored via
`sys.path`, nothing is copied):

1. **Routing (dex-graph-route).** For the target it finds how the app reaches it:
   `app start → screen → [tap widget] → handler lambda → … → target`. Each route gives the trigger
   **widget**, the **handler** lambda, the **registration composable**, the forward **widget_path**
   (composables from the screen down to the sink that receives the handler), and the backward
   **sequence** (handler → … → target). `ui_conditions.py` runs `dex_graph_route.py` for you, or you
   pass a pre-built `--route-json`.

2. **Guard analysis (this tool).** A CFG + post-dominator + reaching-definition engine
   (`Flow` / `Tracer` / `classify`) runs over that calling graph:

   | stage | where | guards found |
   |---|---|---|
   | **placement** (doc stages 5, 6) | each composable on the widget_path | the branches that control each emit — `if (x) Button(...)`, `when`, `?.let`, early `return`; a branch that controls *both* content lambdas of a layout switch is an **either/or** (the widget shows on every branch, so it does not block) |
   | **data-gate** (doc stage 4) | the hop where the widget is called | the boolean `enabled` / `readOnly` / null-handler argument — read directly, or, when it is built from a branch (`enabled = text.isNotEmpty()`), classified by that branch (Rule 3) |
   | **on-path** (doc stage 7) | the handler body, the target method, and any ViewModel / repository method between them | the branches inside the handler / target (`onClick = { if (valid) vm.submit() }`) |

   Every branch is sliced back to its operands (`Tracer`); Compose / R8 **bookkeeping** — `$changed`
   / `$default` masks, composer `skipping` / `rememberedValue`, trace checks, R8 class-id dispatch,
   `checkNotNull` / `require` throw-branches — is dropped. The survivors are classified
   (null-check, flag, **state property**, enum / `when`, emptiness, loop index, state read, captured
   value, …) and the operand is traced to the responsible **variable**.

### Route-free fallback

Apps that do not use Compose Destinations (custom `when(screen)` navigation) have no routes for
dex-graph-route to find. When routing yields nothing, the tool falls back to a **widget-anchored**
analysis: it searches the ui-tree for the interactive widget whose handler is (or forwards to) the
target, climbs the ui-tree call graph to the screen, and runs the same placement / data-gate /
on-path passes. The record's `screen` is then `(route-free: no navigation)`.

### Extending a shallow descent

When dgr's `widget_path` stops at an app composable that consumes the handler inside a content lambda
(common on noR8), the tool continues the descent through the **ui-tree call graph** down to the real
interactive-widget wrapper, so the `enabled` gate and visibility branches below that composable are
still found.

## The guard record

```jsonc
{ "apk": …, "target": "<target smali>",
  "routes": [ {
    "widget":  { "family":"click", "sink":"Button", "app_widget":"…<app button>",
                 "text":["<label>"], "screen":"<route>" },
    "handler": { "class":"<lambda class>", "class_id":<id>, … },
    "target_name": "<ViewModel>.<method>",
    "guards": [ {
       "stage":"data-gate", "category":"enabled-gate",
       "detail":"enabled/gate = <field> (= <UiState>.<property>) of parameter #0",
       "variable":"<field>", "variable_original":"<UiState>.<property>",
       "op":"gate", "shape":"data-gate", "required":"true",
       "where":"<method>", "where_name":"<composable>", "controls":"<method>",
       "sources":[["param-field","0","<field> Z"]] } ],
    "verdict":"GUARDED" } ] }
```

- **stage**: `placement` · `data-gate` · `on-path (handler)` · `on-path (target)`.
- **category**: `enabled-gate`, `state-property`, `flag`, `null-check`, `enum-compare`, `when`,
  `emptiness`, `captured`, `state`, `loop`, `parameter`, `call-result`, `field`, `other`.
- **variable** (+ `variable_original` with `--mapping`): the state / field / parameter to satisfy.
- **where** / **where_name**: the composable (or method) the guard sits in.
- **required**: `true`, `branch-taken`, `fall-through`, or `either (shown on all branches)`.
- **verdict**: `UNGUARDED` (no blocking guard) · `GUARDED` · `OPAQUE_GUARD` (a guard with no
  traceable variable).

## Limits

- **Routing comes from dex-graph-route.** Its limits apply: library-created lambdas over-approximate,
  back navigation and login/permission gates on the way are not modelled, and the backward graph from
  a bare ViewModel method may not climb a `vm::method` reference — target the **handler lambda** in
  that case (the screen's `…$lambda$N$0` rather than the ViewModel method). Apps without Compose
  Destinations fall back to the route-free widget analysis (no app-start path).
- **`enabled = false` (a genuinely disabled button) is not reported.** A constant-0 boolean argument
  is almost always a parameter default (`$default` mask), so reporting it as `ALWAYS_DISABLED` caused
  false positives; the tool is conservative and only reports a gate when the boolean is a real
  variable or a branch. This is a deliberate precision trade-off.
- **Operand resolution is one level.** A gate on a derived boolean captured during composition is
  reported on the value / state it came from, not always on the ultimate property; writer resolution
  (doc stage 8, "which code sets this state") is not implemented here — the variable identity is
  emitted for the existing prerequisite-path mechanism to take over.
- `try`/`catch` guards, purely visual hiding, and flow/DB/network operands are opaque (as in the doc).

## Files

| file | role |
|---|---|
| `ui_conditions.py` | the tool: `Flow` / `Tracer` / `classify` engine + route/guard layer + route-free fallback |
| `run.sh` | build the ui-tree if needed, then run |
| `input/` | cached keycat ui-trees (git-ignored) |
| `out/` | `*.conditions.{json,md}`; `out/routes/` holds the dex-graph-route output (git-ignored) |
