# 5-sample-r8full-ingraph-no-compose

Random targets for **obfuscated R8 full-mode builds** (`release-R8full`), the same as [`4-sample-r8full-ingraph`](../4-sample-r8full-ingraph/README.md) but with **no Compose UI or Compose-related target**:
- every target is `IN_CALLGRAPH` and exclusive (one original owner);
- the 3-sample-inapp rules are applied to the original names;
- then every method that is Compose code, or is tied to Compose, is removed.

The seed file holds the APK's own residual (obfuscated) signatures, which are what GAPS hooks.

The final seeds are in `evaluation_data/compass_R8Full_no_compose_seeds/<pkg>.seed`.

```bash
./run.sh ../../../temp/apks --seeds-dir ../../../evaluation_data/compass_R8Full_no_compose_seeds   # all apps
./run.sh ../../../temp/apks/dev.sina.toyapp ../../../temp/apks/com.jerboa                          # some app folders
./run.sh apps.txt                     # list: apk | folder [<TAB>mapping [<TAB>noR8 apk]] per line
./run.sh x.apk --mapping x-mapping.txt --reference-apk x-noR8.apk                                     # explicit files
```

## Inputs per APK
| File | Found as | Explicit |
|---|---|---|
| R8 APK | `<app>/release-R8full/*.apk` when a folder is given (`--variant` to change) | path / list column 1 |
| `mapping.txt` (**required**) | `<apk-stem>-mapping.txt` or `mapping.txt` next to the APK | `--mapping`, list column 2 |
| noR8 reference APK (**recommended**) | `<app>/release-noR8/*.apk` (exactly one) | `--reference-apk`, list column 3; `--no-reference` |

The reference APK provides three things:
- the originals must exist in it;
- its `@Composable`s mark the Compose files;
- the **original, un-inlined body** of each method is checked for Compose use.

## How it works
Steps 1–4 are those of 4-sample-r8full-ingraph:
1. read the APK;
2. find the owner of each residual method (the outermost non-synthesized frame of `mapping.txt`);
3. apply `r8:shared` / `r8:split`;
4. apply the 3-sample-inapp rules on original names.

The new step 5 applies the Compose rules to what is left, on original names (first match wins; each excluded method and its evidence go to `<pkg>.compose-excluded.tsv`). **Compose library** means:
- `androidx/compose/*`, `androidx/glance/*`, `com/google/accompanist/*`;
- any library package with a segment starting with `compose` (`androidx/navigation/compose`, `androidx/activity/compose`, `coil/compose`, `com/ramcosta/composedestinations`, …);
- any library class holding a `@Composable`.

| Rule | Excludes |
|---|---|
| `compose:library`, `composable`, `lambda/callback`, `ComposableSingletons/LiveLiterals`, `stability-marker`, `extends-compose-type`, `compose-type-in-descriptor` | the 1-sample-non-compose rule (`samplelib.compose_rule`): `@Composable` functions (a `Composer` parameter), lambdas/callbacks of Compose code, Compose holders, classes extending a Compose type, methods taking or returning a Compose type (a Compose-library type or an app class from a Compose file) |
| `compose:in-compose-file` | any method of a Kotlin file or outer class that holds a `@Composable`, seen in `mapping.txt` (owners and inlined frames) or in the noR8 APK |
| `compose:theme` | original package has a `theme` segment |
| `compose:value-class-holder` | its class has a getter returning a Compose value class. Kotlin's fixed mangling: `-0d7_KjU` Color, `-D9Ej5fM` Dp, `-XSAIIZE` TextUnit, `-F1C5BW0` Offset, `-NH-jbRc` Size, `-nOcc-ac` IntOffset, `-YbymL2g` IntSize. Examples: `ActionColor(JJ)`, `PinButtonColors(JJJJ)` |
| `compose:inlined-compose-code` | R8 inlined a `@Composable` or a Compose-library method into it (an inline frame in `mapping.txt`), e.g. `MainActivity.onCreate` with `setContent` |
| `compose:ref-body-calls-compose` | the method's **noR8** body references Compose. A reference is an invoke, a field access (`iget`/`sget` …, by the field's class and type) or a type use (`new-instance`, `check-cast`, `const-class` …). It counts when it points to a Compose-library method, field or type, to a `@Composable`, to any member of a Compose file, or to something with a Compose type in its descriptor. A Compose type is a Compose-library type, or an app class from a Compose file such as jetnews' `NavigationState` or seal's `DarkThemePreference`. Example: `Dp.box-impl`, `asImageBitmap`, a Compose Destinations `navigate` |
| `compose:body-calls-compose` | the same check on the R8 bytecode, used **only without** a noR8 APK |
| `compose:inlined-compose-state`, `compose:ref-body-uses-compose-state`, `compose:body-uses-compose-state` | the only Compose link is runtime state (`mutableStateOf`, `SnapshotStateMap`, `State.getValue`, `androidx/compose/runtime/snapshots/*`), e.g. a controller that keeps Compose state. Excluded by default; `--keep-compose-state` keeps them |

Then the remaining candidates are checked against the noR8 APK (`ref:missing`), and up to `n` are sampled uniformly with `Random(f"{seed}:{package}")`.

The ideas come from the playground:
- `dex-graph-route/dgr/detect.py`: Compose code is recognised by what survives R8, such as the `Composer` parameter and `ComposableLambda` construction;
- `dex-sig-map`: owners and inline frames in `mapping.txt`;
- `dex-seed` / `1-sample-non-compose`: the Compose lambda and host rules.

### Why the R8 body is not used when a noR8 APK exists
R8 full mode merges classes horizontally: a ktor or Firebase lambda and a Compose lambda end up in one residual class whose `<init>` takes a `classId`. It also moves outlines and synthetics into unrelated classes. So the R8 bytecode can make ViewModels or API methods look like they call `androidx.compose.*` lambdas when their noR8 bodies do not. So, for each source:
- **noR8 body:** the authority;
- **R8 inline frames:** count only when they point into the Compose library or to a `@Composable`, and never through a merged class;
- **R8 callees:** used only without a reference, and only when unambiguous (not a merged class, one owner, or a method without code).

## Outputs (`out/0-sampling/5-sample-r8full-ingraph-no-compose/release-R8full/`)
| File | Content |
|---|---|
| `<pkg>.seed` | residual signatures, one per line; `--seeds-dir` writes a copy |
| `<pkg>.seeds.jsonl` | the `seeds_all.jsonl` keys (`source`, `class`, `method`, `descriptor`, `smali`, `status`=`IN_CALLGRAPH`), plus `id`, `original_smali`, `bucket`, `map_how` |
| `<pkg>.targets.tsv` | per-target metrics, as in 4-sample-r8full-ingraph |
| `<pkg>.compose-excluded.tsv` | every Compose exclusion: residual and original signature, rule, bucket, evidence (the Compose method, field or type that triggered it) |
| `<pkg>.log` | as in 4-sample, plus Compose files found, Compose exclusions per rule, buckets after the 3-sample-inapp rules / candidates / sampled |
| `summary.tsv`, `runs.log` | one row per APK (adds `after_inapp_rules`, `compose_hosts`, `compose_excluded`, `compose_state_excluded`), and one block per run |

## Limits
- **Static rules.** A method that only reaches Compose through a call chain, such as a ViewModel method whose result a composable reads, is not Compose code and is kept. That is the kind of target GAPS has to reach through the UI.
- **UI-layer model classes stay.** `*UiState` constructors, navigation route objects (`Screen$X.<init>`) and tab enums do not touch Compose.
- **Value classes.** Only the seven value-class suffixes above are known. A class holding only other Compose value classes passes, unless a method touches Compose.
- **Without a noR8 APK,** the body rule falls back to unambiguous R8 callees, so it detects less.
