# ui-tree

Builds the Compose UI tree of an Android APK from the APK alone: no source code, no compiler reports,
no R8 mapping, no other build of the same app. Standalone: nothing outside this folder is imported.

```
pip install -r requirements.txt            # androguard, loguru, PyYAML (Python 3.11+)
python ui_tree.py <app.apk> [...]          # -> output/<apk name>.ui-tree.json
python ui_tree.py --keycat <app.apk>       # also name library widgets on R8 builds (see below)
python ui_tree.py --cwdb <app.apk>         # name library widgets from ../compose-widget-db (replaces keycat)
python ui_tree.py --cwdb --cwdb-path other.sqlite <app.apk>
python ui_tree.py --out-dir /some/dir <app.apk>
```

## What it does

| stage | module | what |
|---|---|---|
| load | `uitree/loader.py` | all DEX files of the APK, one Androguard analysis |
| A | `uitree/composer.py`, `roles.py`, `dalvik.py` | finds the Composer type and its roles (startRestartGroup, changed, end, ...) by structure, not by name, so it works on obfuscated builds |
| B | `uitree/boundaries.py` | classifies methods into composable boundaries: RESTARTABLE, NONRESTARTABLE, LAMBDA_BODY, WEAK (+ auxiliary RESTART_LAMBDA, BRIDGE) |
| D | `uitree/widgets.py` | per boundary: what it emits (composable calls, inline layouts, `remember`, slots, handlers), and the edges between boundaries |

Names: `data/F5.yaml` names library widgets by their name in the DEX (debug / non-minified builds).
With `--keycat`, `data/keycat.json` also names them by their compiler group key, which R8 does not
change. The catalogue holds 2,480 `androidx` composables collected from 10 apps' non-minified builds
(`builds` in the file). Every catalogue entry seen in a build of the target's own package (or a
flavour of it, `.dev` / `.debug`) loses that build first, and the excluded builds are listed in the
output, so the target app never contributes to its own names. (Filtering is conservative: a key that
was dropped as conflicting only because of the excluded build stays dropped.)

## Output (`output/<apk name>.ui-tree.json`)

| field | meaning |
|---|---|
| `nodes` | one per scored boundary (`Lcls;->name(proto)` as spelled in the DEX): `cls`, `first_key` (group key), `emits` |
| `emits[]` | `kind`: `composable` (call to a composable), `call` (to another node), `named` (a known widget), `layout` (inline layout node), `remember`, `slot`, `wrapper`; `name` / `role` / `named_by` (`yaml` or `keycat`) when named; `args`, `content`, `handlers` |
| `edges` | `call` (node calls node), `content` (a widget's content lambda body), `builder` (list / nav builder bodies); `to_known` = target is a node |
| `routes`, `route_candidates` | navigation destinations: route string -> content body |
| `apk`, `package`, `composer`, `family`, `keycat`, `seconds` | run info (`composer` is null for a non-Compose APK: empty tree) |

Without `--keycat` the tree is the same as the thesis pipeline's `temp/widgets/<build>/ui_tree.json`
(checked on the toy app debug / R8 full and jerboa R8: nodes, edges and routes identical).

## Limits

- On R8 builds, app composables have obfuscated names; library widgets are named only with `--keycat`.
- Split installs: pass the base APK (the code is in it).
- Code copied from the thesis detector (`src/detector/`: loader, patterns, dalvik, roles, composer,
  boundaries, widgets) and pattern family `src/patterns/F5.yaml`; the catalogue was built with
  `src/detector/keycat.py` from the detector's own output of those 10 builds (no mapping, no GT).

## Composer parameter position (R8 full mode)
R8 full mode reorders parameters and removes unused ones, so a composable's Composer is not always `(…, Composer, $changed…)`. In an R8 full build, `Spacer` can be `(Composer, Modifier)V`, and `LaunchedEffect` `(Object, Composer, Object)V`. `uitree.dalvik.composer_param` therefore takes the single Composer-typed parameter wherever it is, and the int masks are only the ints right after it (possibly none).

## `--cwdb`
Names library widgets with `../compose-widget-db` (all androidx Compose releases from Google Maven). It is version-aware, using the APK's `META-INF/*.version`, and library lambda bodies are named `internal_lambda`. `named_by` is `cwdb`. The YAML table keeps priority, and `--keycat` is the fallback if both flags are given.

## Helpers
With the position-free Composer parameter, library helpers that take a Composer but render nothing also become boundaries: `Updater.set`, `LaunchedEffect`, `MaterialTheme.typography`, `animateFloat`, …. R8 full mode moved their Composer and dropped their `$changed` ints, which is why they were not boundaries before.

`widgets._helpers` finds them as a greatest fixpoint: keyless, never named, and every emit is a `remember`, an unnamed leaf call without content lambdas, or a call to another helper. Calls to them are emitted as `kind: composable, named_by: helper` instead of `call`, and their call edges are dropped. Downstream tools therefore keep them as leaves, as before. They are listed in the output as `helpers` (ToyApp R8-full: 35).

A wrapper (`rememberComposableLambda`) whose Composer R8 moved is a boundary too; its calls are still relabelled `wrapper`. Without that, ui-navigation lost ToyApp's 3 destinations.

With `--cwdb`, keyless boundaries whose body fingerprint matches library code (score ≥ 0.5) are marked `named_by: cwdb-library` without a name. That mark was right in 536 of 546 cases across 12 apps.
