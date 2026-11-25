# 0-sampling — target (seed) samplers

Seven standalone samplers. Each one writes one `<package>.seed` per APK, in the same format as
`legacy/evaluation_data/androtest_seeds/*.seed`: one smali signature `Lpkg/Cls;->name(Args)Ret` per line, unique, sorted.

| Folder | Candidate pool (uniform random, at most `-n` targets, default 50) |
|---|---|
| `0-sample-randome` | every method with code in the APK, **libraries included** |
| `0-sample-randome-libless` | every method with code in the app's own packages |
| `1-sample-non-compose` | app packages, minus Compose UI: `@Composable` functions and all Compose lambdas/callbacks |
| `2-sample-non-compose-inapp` | app packages, minus `EXCLUDE_CLASS` / `EXCLUDE_METHOD` (generated code and boilerplate), minus Compose UI. `--exclude-all-lambdas` also removes every non-Compose lambda |
| `3-sample-inapp` | app packages, minus `EXCLUDE_CLASS` / `EXCLUDE_METHOD`. **Compose functions and Compose lambdas are kept.** The lists still drop the `ComposableSingletons$*` / `LiveLiterals$*` holder classes and `getStable` / `$stable` |
| `4-sample-r8full-ingraph` | **Obfuscated R8full builds.** Residual methods that are IN_CALLGRAPH (the original method is still its own method, found through `mapping.txt`) and exclusive (exactly one original owner, so no R8 class merging), with the 3-sample-inapp rules applied to the original names. See [its README](4-sample-r8full-ingraph/README.md) |
| `5-sample-r8full-ingraph-no-compose` | **Obfuscated R8full builds, no Compose.** As `4-sample-r8full-ingraph`, then every Compose-related method is removed: composables and Compose lambdas, methods of Compose files, theme and Compose value holders, and methods whose noR8 body (or R8 inline frames) uses Compose APIs or Compose state. See [its README](5-sample-r8full-ingraph-no-compose/README.md) |

Each folder holds:
- `run.sh`: the wrapper;
- `sample.py`: the strategy;
- `samplelib.py`: an identical copy in every folder (DEX/AXML/mapping reader, classifier, parallel driver);
- `packages.json`: app-package overrides, taken from `playground/dex-seed`.

The samplers use only the Python 3.9+ standard library. Change `samplelib.py` in one folder, then copy it into the other six.

```bash
./1-sample-non-compose/run.sh ../../temp/apks --variant release-noR8   # a folder (recursive)
./2-sample-non-compose-inapp/run.sh -n 100 -j 8 -o out/ my_apks.txt     # a list of APK paths
./0-sample-randome/run.sh a.apk b.apk --layout flat                      # single APKs
```

**Output location.** The default is `<repo>/out/0-sampling/<strategy folder>/`, which mirrors the folder names under `src/`; for example `src/0-sampling/1-sample-non-compose` writes to `out/0-sampling/1-sample-non-compose/release-noR8/…`. `out/` is git-ignored. Use `-o DIR` to write somewhere else. A copied folder that is not inside a `src/` tree falls back to `./output`.

**Options:**
- `-n` sets the number of targets per APK;
- `-j` sets the number of workers (one APK each; default is the CPU count);
- `--rng-seed` defaults to `20261108`. Sampling uses `Random(f"{seed}:{package}")`, so the output is reproducible;
- `--variant` keeps only APKs whose parent folder has that name;
- `--layout parent|flat`;
- `--dump-candidates` also writes the whole candidate population;
- `--no-mapping`.

**App packages** are found in this order:
1. `packages.json`;
2. the applicationId;
3. the applicationId minus a build suffix (`.debug`, `.dev`, `.staging`);
4. the common package of the manifest components.

**R8 variants.** If `<apk-stem>-mapping.txt` (or `mapping.txt`) sits next to the APK, class and method names are de-obfuscated, but only for classification. The `.seed` always holds the APK's own (residual) signatures.

## How it works

The sampler scans the real APK file. Only the APK is required: it uses no output from dex-seed, no `targets.csv`, no androguard, apktool or aapt, and no device. The APK is opened as a zip and two entries are read:

| From the APK | Read by | Gives |
|---|---|---|
| `classes.dex`, `classes2.dex`, … | `samplelib.Dex` (stdlib DEX parser) | Every method as `Lpkg/Cls;->name(Args)Ret`, with access flags and its code_item (registers, ins/outs, tries, size). Also each class's superclass and source file |
| `AndroidManifest.xml` (binary AXML) | `samplelib.read_manifest` | Package name (the name of `<package>.seed`), version, min/target SDK, application class, launcher activity, components |

Optional extra inputs:

| File | Used for |
|---|---|
| `packages.json` (next to `sample.py`) | App code packages for apps whose code is not under the applicationId |
| `<apk-stem>-mapping.txt` or `mapping.txt` next to the APK (R8 builds only) | De-obfuscates class and method names (`LA1/e;` → original) for **classification only**. The `.seed` always holds the APK's real (residual) signatures, because those are what GAPS hooks. noR8 APKs have no mapping, so their `.log` shows `mapping : -`. Disable it with `--no-mapping` |

### Steps (one worker process per APK)

1. **Enumerate.** List every method in all `classes*.dex`. Methods without a code_item (abstract/native) can never be targets and are dropped. On LinkClear noR8 this gives the same 692 app methods with code as `playground/dex-seed`, whose enumeration was checked against androguard.
2. **App packages.** The first rule that applies is used:
   1. `packages.json`;
   2. the applicationId;
   3. the applicationId minus a build suffix (`.debug`, `.dev`, `.staging`);
   4. the common package of the manifest components.

   Everything outside these packages is `library`.
3. **Classify each method** by its name and descriptor, both de-obfuscated when a mapping exists:
   - **Compose function:** the descriptor contains `Landroidx/compose/runtime/Composer;`. Compose adds this parameter to every `@Composable`.
   - **Lambda / callback:**
     - a method named `*$lambda$*` / `lambda$*`;
     - a class `*$$ExternalSyntheticLambda*` / `*$$Lambda$*`;
     - a subclass of Kotlin `Lambda`, `SuspendLambda` or `FunctionReference`;
     - an anonymous `$N` class.
   - **Compose lambda:** a lambda whose descriptor has `Composer` or a Compose type, or whose top-level class (the Kotlin file) holds a `@Composable`, or which sits in `ComposableSingletons$*` / `LiveLiterals$*`.
   - **Bucket:** `library`, `composable`, `compose_lambda`, `compose_other`, `viewmodel`, `component`, `view_ui`, `data_repository`, `lambda` or `other`. It comes from the superclass chain and the package/class name, and is only used for statistics.
4. **Filter.** The folder's `sample.py` `rule()` returns an exclusion rule name or `None` for each method; every exclusion is counted per rule in the `.log`. What is left is the candidate **set** of unique signatures.
5. **Sample.** Sort the candidates, then draw `min(n, |candidates|)` uniformly with `random.Random(f"{rng_seed}:{package}")`. The same inputs always give the same seed file.
6. **Metrics.** One pass over the bytecode counts, for every method:
   - invokes, distinct callees and branches (`if-*`, switches);
   - for the sampled targets, `callers`: the distinct methods with an `invoke-*` of exactly that signature.

   This is static only: nothing is executed.
7. **Write** `<pkg>.seed`, `<pkg>.targets.tsv` and `<pkg>.log`, then update `summary.tsv` and `runs.log` in the main process.

### Limits
- **Detection uses names and signatures.** `@Composable` is recognised by the `Composer` parameter, not by reading annotations. A lambda is recognised by naming and class patterns.
- **`callers` undercounts.** Calls through an interface or a superclass reference, reflection and framework callbacks are not counted, so many entry points, overrides and callbacks show 0 callers.
- **R8 merging.** In R8 builds, a class merged by R8 is classified under the residual class's original name.

## Output (`out/0-sampling/<strategy>/<apk parent dir>/`)

| File | Content |
|---|---|
| `<pkg>.seed` | targets, one per line (for GAPS `-seed`) |
| `<pkg>.targets.tsv` | one row per target with metrics for later analysis: bucket, original (de-obfuscated) name, lambda kind, access flags, params, registers, ins/outs, tries, `insns_units` (code size), invokes, distinct callees, branches, **callers** (distinct methods that invoke exactly this signature), superclass, source file, dex |
| `<pkg>.log` | the scan log: APK sha256, manifest (version, sdk, launcher, components), app prefixes and how they were found, method population, **exclusions per rule**, buckets (all / candidates / sampled), metric distributions (candidates vs sampled), timings, and the target list |
| `<pkg>.candidates.tsv` | only with `--dump-candidates` |
| `summary.tsv` | one row per APK (upserted by (label, package, apk)): counts per stage and per bucket |
| `runs.log` | appended, one block per run: argv, ok/error/short counts, wall time |

`bucket` is descriptive only and never used to select targets. The buckets are `library`, `composable`, `compose_lambda`, `compose_other`, `viewmodel`, `component`, `view_ui`, `data_repository`, `lambda` and `other`.

## Notes
- **`EXCLUDE_METHOD` change.** `\$\d+ ?` became `\$\d+`. The original raises `re.PatternError: multiple repeat` on Python 3.14, and under `^…$` both forms match the same names.
- **`EXCLUDE_METHOD` and mangled names.** The regex is also applied to the base name of Kotlin inline-class mangled names (`copy-jXw82LU` → `copy`). These hits are logged as `(mangled)`.
- **The library alternative of `EXCLUDE_CLASS` is not applied to classes inside the app packages.** Otherwise an app under `com.google.samples.*` would lose all of its code.
- **APKs with fewer candidates than `-n`** keep every candidate and are flagged `SHORT` / `short=1`.
