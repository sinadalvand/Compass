# ui-tree-check

Checks a `ui-tree.json` from [`../ui-tree`](../ui-tree) against the same build's R8 `mapping.txt`, R8 `usage.txt`
and Compose compiler reports. The question it answers: how many of the detected widgets really exist?

```
python3 check_r8.py <ui-tree.json> <mapping.txt> <usage.txt> <compose_compiler dir> <out.check.json>
```

## What is checked

| # | question | how |
|---|---|---|
| 1 | **Named widgets.** For each `emits[]` entry that ui-tree named (`named_by` keycat/yaml), is the callee really that widget? | Retrace the obfuscated `callee` through `mapping.txt` to its original method. The name must equal the original outer method name after removing Kotlin decorations: `Text-fLXpl1I` → `Text`, `animateTo$animation_core` → `animateTo`, `access$DialogLayout` → `DialogLayout`. |
| 2 | **Nodes.** Is each detected boundary method really a composable? | Retrace the node method. It counts as composable if one of its own frames (outer or inlined) takes `androidx.compose.runtime.Composer`. |
| 3 | **App composables.** For every composable in the compiler reports (lambdas excluded): does it exist in the APK, and did ui-tree find it? | **method**: it is an outer frame in `mapping.txt`, so it is a DEX method. **inlined_only**: it appears only as an inlined frame. **removed**: it is listed in `usage.txt`. **detected**: one of its DEX methods is a ui-tree node. |

R8 9.4 mapping details the retracer handles. Each one was seen in the builds checked and caused wrong numbers until it was handled:
- **Moved methods.** After class merging, methods are listed under another class with a qualified original name (`void dev.sina.toyapp.ShapesKt.Feed(...)`). The method's original class comes from that qualifier.
- **Residual signatures.** `residualsignature` is written once, after a method's first range, and applies to all its ranges.
- **Artificial outer frame.** R8 adds a frame after the real method, with package-less names and line 0, e.g. `ChangeList.<Name>(...,GapComposer,...):0`. It is dropped, and its residual signature moves to the real frame. Synthetic classes (`Foo$$ExternalSyntheticLambda3`) are also package-less but are real frames, so a frame is dropped only if it also repeats the name of the frame before it.
- **`ComposeStackTrace -> $$compose:`.** This is not code. It is a table of Compose group keys (`m$<key>`) to source frames, and it includes removed functions. It is ignored.
- **Unrecorded merges.** The `Composer` interface was merged into `GapComposer` / `ComposerImpl` without a `mergedClasses` record. Original types with no class line therefore match any class type in the descriptor.
- **Horizontal merging.** Several originals sit behind one DEX method (e.g. several `Destination.Content` methods in one DEX method), and only some carry a residual signature. Every matching stack is used.

## Results: ToyApp R8 full build (cell 4)

Inputs:
- ui-tree: `python ui_tree.py --keycat` on `temp/apks/<pkg>/release-R8full/*-4-release-R8full.apk`.
- Mapping and usage: the same folder.
- Reports: ToyApp's own `release-R8full/compose_compiler`.

### 1. Named widgets: are they the widget they claim to be?

| | ToyApp |
|---|---|
| named call sites | 167 |
| correct | **165 (98.8 %)** |
| wrong | 2: `contentColorFor`, but the callee is `material3.Surface` |
| unique (callee, name) pairs | 75, of which 74 correct |

### 2. Nodes: are the detected boundaries real composables?

| | ToyApp |
|---|---|
| nodes (RESTARTABLE / LAMBDA_BODY / NONRESTARTABLE) | 179 (119 / 52 / 8) |
| real composables | **178 (99.4 %)** |
| app nodes, real | 43 / 43 |
| library nodes, real | 135 / 136 |
| not composable | `ComposerImpl$CompositionContextImpl.dispose` |

### 3. App composables from the compiler reports: how many exist, and how many were found?

| | ToyApp |
|---|---|
| composables in the reports | 46 |
| removed by R8 (`usage.txt`) | 2 (`InlineFrame` and 1 preview) |
| only inlined into other methods | 2 (`NoRestart`, `computeTitle`) |
| **exist as a method in the APK** | **42** |
| detected by ui-tree | **42 / 42 (100 %)** |

ToyApp has no composables whose parameters R8 full mode reordered.

## Output

`output/<apk>.check.json` has `summary`, plus one verdict per named widget, per node and per report composable.
