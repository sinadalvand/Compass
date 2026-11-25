# compose-widget-db

A stand-alone replacement for `../ui-tree/data/keycat.json`. It builds a SQLite database of **official Compose composables**, harvested directly from the androidx AARs on Google Maven, and uses it to detect those widgets (with a basic type) in R8-full APKs.

keycat knew only the 2,480 keys that 10 sample apps happened to use. This database contains every composable of every harvested release, and no app has to supply its keys.

```
./run.sh plan                                   # list artifacts + versions into the DB, size estimate
./run.sh harvest [--tier 1|2|3] [--workers N]   # download -> d8 -> extract, in parallel, resumable
./run.sh harvest --only androidx.compose.material3:material3@1.4.0 ...   # specific versions
./run.sh stats
./run.sh detect <app.apk> [--out DIR]           # -> output/<apk>.widgets.json
./run.sh eval [--apps PKG ...] [--workers N]    # -> output/eval/<pkg>.eval.json + summary.md
```
`run.sh` = `unset VIRTUAL_ENV; uv run --no-project --python 3.12 --with androguard==4.1.4 --with loguru==0.7.3 --with PyYAML==6.0.3 python cwdb.py …`. It needs `d8` (the newest `~/Library/Android/sdk/build-tools/*/d8` is used).

## Scope
- **Core Compose groups:** `androidx.compose.{runtime, ui, foundation, animation, material, material3, material3.adaptive}`.
- **Compose integrations:** `activity-compose`, `navigation-compose`, `navigation-fragment-compose`, `navigation3-*`, `lifecycle-*-compose`, `paging-compose`, `hilt-*-compose`, `constraintlayout-compose`, `navigationevent-compose`.
- **Excluded:** lint, test, tooling, preview, samples, icon and BOM artifacts, and non-Android KMP platform variants.
- **Not harvested yet:** Wear, TV, Glance and XR.

For Kotlin Multiplatform artifacts (Compose ≥ 1.5/1.6), the code is in `<artifact>-android` and the root AAR is a stub, so the harvester tries `-android` first, then the root, then `.jar`.

## Version priority (tier 1 = stable)
Every published version is stored in the `version` table, so pre-releases and skipped patches can be added later without rebuilding.

| round | what | why |
|---|---|---|
| 0 | latest stable of every artifact | artifacts without composables (e.g. `ui-unit`) are dropped from later rounds |
| 1 | first and last patch of every stable `x.y` line | |
| 2 | patches in between, **only if** the first and last patch of their line differ | otherwise they are marked `inferred` with the shared snapshot (not downloaded) |
| `--tier 2` / `--tier 3` | release candidates / alpha, beta, dev | processed only when asked |

## Database (SQLite, `data/compose_widgets.sqlite`)
| table | content | dedup |
|---|---|---|
| `artifact` | group, name, `has_composables` | |
| `version` | every version: tier, status (`pending/done/dup/inferred/empty/skipped/failed`), archive URL, size, sha256 of the AAR and `classes.jar`, snapshot, seconds, error | `dup`: identical `classes.jar` → reuses the earlier snapshot, d8 is skipped |
| `function` | class, name, descriptor, base name, fq name, `basic_type` (+ source: `name` rule / `evidence`), library-side evidence flags | UNIQUE(cls, name, descriptor) |
| `keyfn` | group key → function; `kind` = `restart` / `replace` (the first group, = ui-tree `first_key`) or `marker` (`sourceInformationMarkerStart`, kept for later inline-layout work) | UNIQUE(key, function, kind) |
| `snapshot`, `snapshot_member` | the key set of one artifact version | versions with identical extraction share one snapshot and add no rows |
| `fp`, `snapshot_fp` | (schema 2) body fingerprint of every composable, also those without a group key, and which versions contain it | UNIQUE(function, hash); a snapshot = identical keys **and** fingerprints |

## How a key is extracted (must equal the APK side)
This mirrors ui-tree `boundaries._classify_one`:
- **P2r:** the first call on the Composer parameter (`uitree.dalvik.first_call_on`) is `startRestartGroup(const)`.
- **P2p:** otherwise, the first Composer call in the method is `startReplace(able)Group(const)`.

Library code is not obfuscated, so the Composer type is known by name, and ui-tree's Stage A (which needs the runtime in the same DEX) is not used.

## Keyless composables and fingerprints (schema 2)
Non-restartable composables such as `Surface`, `Spacer`, `LaunchedEffect`, `stringResource` and `rememberSaveable` have **no group key** in an R8 build. R8 also strips `sourceInformationMarkerStart`. A key lookup therefore cannot name them.

For every composable, the DB also stores a *fingerprint* (`cwdblib/fingerprint.py`): the tokens in its body that R8 cannot rename.
- `k:` large int constants passed to calls (lambda and inlined group keys)
- `c:` group keys of called composables
- `s:` strings
- `p:` android/java API references
- `t:` platform, `FunctionN` and non-int primitive parameter types

Example, `material3.Surface`: `k:421772006, t:F, t:J, t:Function2, t:->V`. `stringResource`: `p:android.content.res.Resources->getString`.

A keyless APK boundary is compared with all library fingerprints: an IDF-weighted Jaccard score, at least one rare token in common, and fingerprints from the APK's own version preferred. In the eval (`output/eval/summary.md`, 10 apps) these matches were only **83–86 % correct at every threshold** 0.3–0.9. Wrappers and the functions they wrap share tokens (`stringResource`/`getString`), and R8 merges lambdas into their parents. So by default they are reported as **`fp_candidates` (guesses), never as names**. `detect --fp-names T` / `eval --fp-threshold T` turn naming on.

## Detection
1. ui-tree finds the boundaries in the APK (`load_apk` → `resolve_composer` → `classify`).
2. Each `first_key` is looked up in the DB.
3. Candidates are ranked by the APK's own androidx versions (`META-INF/<group>_<artifact>.version`). If an APK has none (e.g. Breezy Weather), the `compose-bom` from the app's source in `temp/sources/<app>` is used, resolved through the BOM POM.
4. Each name gets a confidence: `exact_version`, `artifact_present` or `key_only`.
5. Call sites are calls into a named function from a method that is not itself a named library function.
6. Lambda bodies inside library composables are named **`internal_lambda`** (type `internal_lambda`, original in `lambda_of`); they are not widgets.
7. Keyless boundaries get their best fingerprint match in `fp_candidates` (see above).

The same naming is used by `../ui-tree/ui_tree.py --cwdb` (`cwdblib.detect.name_boundaries`).

## Basic types
`cwdblib/taxonomy.yaml` holds the name rules (text, text_input, button, toggle, chip, image, slider, progress, list, navigation, dialog, picker, container, layout, divider, animation, theme, effect, state, lambda). Functions that match no rule are typed from library-side evidence: calls to `BasicTextField`, `toggleable`, `Dialog`/`Popup`, `LazyLayout`, `clickable`, `Image`/`paint`, `BasicText`, …, propagated one call level.

## Evaluation
See `cwdblib/evaluate.py`. The ground truth comes from each build's own `mapping.txt`, retraced with `../ui-tree-check/check_r8.py`, and is never used for detection. The baseline is keycat on the same boundaries.

## Updating (`./update.sh`)
```
./update.sh             # find new artifacts/versions on Maven since the last run, harvest only those
./update.sh --check     # only list what is new (it is recorded as 'pending', nothing is downloaded)
WORKERS=6 ./update.sh   # parallel workers (default 10);  DB=path ./update.sh  for another DB file
```
How it works:
1. It re-runs `plan`, which inserts unknown artifacts and versions as `pending`. Existing rows are never changed.
2. If something new belongs to an artifact that has, or may have, composables, it runs `harvest --tier 1` and then `harvest --tier 3` (the pre-release bisection). Both process only `pending` rows: new artifacts go through round 0, new stable releases through the endpoint and intermediate rounds, and pre-releases through bisection. Versions without a real change are `inferred` and not downloaded.
3. It prints the status of each new version and the number of failed versions, checks that `scratch/` is empty, and checkpoints the WAL.

The exit code is 0 when the DB is up to date or the update succeeded, and 1 when a version failed. A lock dir (`data/.update.lock`) prevents two updates from running at once. Logs are written to `logs/update-<date>.log`. It can run from cron, e.g. weekly: `0 6 * * 1 /path/to/playground/compose-widget-db/update.sh`.
