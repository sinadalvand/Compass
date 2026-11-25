# dex-seed

`dex_seed.py` implements the **GAPS-C Seed Extraction Procedure** (2026-11-08). For every app it samples up to n stratified random target methods from the `release-noR8` build and freezes them. It then maps each seed into every R8 variant (`release-R8`, `release-R8full`, `release-R8full-noobf`) and checks the result against that variant's APK.

The script uses only the Python 3.9+ standard library. It has its own DEX reader and mapping parser, and it runs in parallel: one process per app for steps 1–4, then one process per (app, variant) for steps 5–6. Variant tasks start as soon as an app's seed list is frozen.

**Current output: n = 120** (RNG seed 20261108), drawn once for every variant. The procedure's n = 50 left only about 21 R8full survivors (`present` + `merged`) per app. With n = 120:
- the median is 45 per app;
- the mean is 48.5 per app;
- 23 of 56 apps have 50 or more.

The number of R8full survivors is never topped up afterwards, because that would mean selecting seeds by R8 survival.

```bash
cd playground/dex-seed
python3 -I dex_seed.py --n 120                            # all apps in ../../temp/apks, all R8 variants
python3 -I dex_seed.py --apps dev.sina.toyapp --variants release-R8full
python3 -I dex_seed.py -j 8 --n 50 --rng-seed 20261108   # defaults: -j = CPU count, n = 50, seed 20261108
python3 -I dex_seed.py --exclude-init                     # also exclude constructors (optional rule)
python3 -I dex_seed.py --resample                         # ignore the frozen seed lists (logs a new sample!)
```

Inputs are only read, from `--apks` (default `../../temp/apks`):
- `<app>/release-noR8/*.apk`;
- `<app>/<variant>/*.apk`, `*-mapping.txt` and `*-usage.txt`.

`superseded/` folders are ignored.

A full run over 56 apps and 150 variants takes about 30 s on 12 cores. When a seed list is reused, `app_meta.json` keeps the n and RNG seed it was drawn with.

## Steps and decisions

| Step | What the script does |
|---|---|
| 1 Enumerate | Reads every `classes*.dex` of `release-noR8` and lists each method that has a `code_item` as `Lpkg/C;->name(Args)Ret`. This matches androguard's `get_encoded_methods()` + `get_code()` exactly: 2,327/2,327 methods for `jetnews` |
| 2 Filter | Applies the package rule (`packages.json`, defaulting to the applicationId), then the exclusion list. Each candidate gets a bucket and a caller count. **Caller count** is the number of distinct methods anywhere in the APK whose code has an `invoke-*` of exactly this signature. Calls made through a subclass or interface reference are not counted |
| 3 Sample | Sorts the candidates, gives each bucket a proportional quota (at least 1 per non-empty bucket, largest remainder, total exactly n), and draws with `random.Random(f"{rng_seed}:{app}")`, one RNG per app. IDs are `<app>-000…`, in signature order |
| 4 Freeze | If `output/<app>/seed_list.tsv` exists, it is **reused**: the app is never sampled again unless you pass `--resample` |
| 5 Map | Builds a reverse index from `mapping.txt`: inline stacks (same `a:b:` + residual name), holder-qualified lines, `residualsignature` (collected globally, because R8 writes it only once per method), and class renames for every descriptor type |
| 6 Verify | Every mapped signature must exist in the variant APK. If R8 changed the descriptor and left no `residualsignature`, a unique class+name match in the APK is accepted. If a method has no member line, the original signature (classes renamed) is looked up in the APK directly |

**Buckets.** The first rule that matches wins:

| Bucket | Rule |
|---|---|
| `composable` | The descriptor has `Landroidx/compose/runtime/Composer;` and the method is not a lambda |
| `compose_lambda` | A lambda whose descriptor has `Composer`, or whose top-level class also contains a `@Composable` function. A lambda is a `*$lambda$*` or `lambda$*` method, or `invoke`/`invokeSuspend` in a `kotlin.jvm.internal.Lambda`/`SuspendLambda` subclass or an anonymous `$N` class |
| `viewmodel` | The top-level class ends in `ViewModel` or extends `androidx.lifecycle.ViewModel` |
| `component` | The top-level class extends `Activity`, `Service` or `BroadcastReceiver` |
| `data_repository` | A package segment is `data`, `repository`, `db`, `network`, `api`, `dao`, `dto`, `entity`, …, or the class name ends in `Repository`, `Dao`, `DataSource`, `Api`, `Dto`, `Entity`, `Store`, … |
| `other` | Everything else |

**Status per (seed, variant):**

| Status | Meaning | `.seed`? |
|---|---|---|
| `present` | The residual method is in the APK, with the same owner class (possibly renamed) | yes |
| `merged` | The residual method is in the APK, but under another owner. This shows up as a holder-qualified line, e.g. horizontal class merging; `detail` names the owner | yes |
| `inlined` | The seed appears only as an inline frame; `detail` lists the host methods. The **inline oracle** (below) gives each host and the dex pc of the seed's code inside it | no (hosts go in `.inlined-hosts.seed`) |
| `removed` | There is no mapping entry and no method in the APK, or there is a mapping entry but the method is not in the APK | no |

### Inline oracle (additional analysis)

An inlined seed has no method of its own, but its code still runs inside a host method. For each `inlined` seed, `<variant>.inlined.tsv` gives one row per host method that holds its code:

| Column | Meaning |
|---|---|
| `host_signature` | The host method in the variant APK (confirmed in the APK) |
| `host_original` | The host's original name |
| `positions` | The mapping ranges (`a:b:`) where the seed's code sits |
| `dex_pc` | Those ranges as executable bytecode offsets `[start, end)`, in 16-bit code units, with switch and array payloads excluded |
| `dex_pc_units` | The total size of `dex_pc` |
| `host_insns_size` | The size of the host's code |
| `pc_source` | `line_table` when the positions come from the dex debug line table. `native_pc` when the host has no line table; R8 with `min_api >= 26` drops debug info and the mapping positions *are* dex pcs, because ART reports the pc as the line |

The `native_pc` rule was checked on 254 hosts in 4 apps: all 1,187 ranges start on an instruction boundary when position = pc, against 367 when position = pc + 1, and every range ends inside the method. One manual check: wikireader positions 1032–1036 in `LA/w0;->a()` decode to pc `0x408`, which is `iget-object LG4/Y;.a:LG4/D0;`, i.e. the inlined `FeedApiTFA.getTitles()`.

How to use it:
- **Hooking a host proves only that the host ran.** That is an upper bound, which is what `<variant>.inlined-hosts.seed` is for.
- **Code in `dex_pc` proves the seed ran.** That takes a breakpoint, or coverage at those offsets.
- **Keep the results separate.** Report them next to the main success rate; never add them to its denominator.

### Dispatch oracle: merged methods (additional analysis)

A `present` or `merged` seed can share its variant method with other original methods. R8 **horizontal class merging** turns several small classes (lambdas, coroutine state machines, Koin factories) into one class. Each instance gets a synthesized `$r8$classId` field (`int`, or `byte`/`short`/`char`/`boolean`), and every merged method dispatches on it:

```
iget vA, vB, LX;.f:I           // this.$r8$classId
packed-switch v1, ...         // or sparse-switch, or if-eqz / if-nez for two classes
```

A hook on the variant method fires for **every** merged original, so it shows only that one of them ran. For each `present`/`merged` seed, `<variant>.dispatch.tsv` says how to tell the seed apart:

| `dispatch` | Meaning | What a hook must check |
|---|---|---|
| `exclusive` | The seed is the only outermost original frame of the method | Nothing: a hit is the seed |
| `classid` | The method dispatches on the classId field, and the branches in `classid_values` land in the seed's line ranges | `this.<classid_field>` is one of `classid_values`. `not 0,1,2` is the default branch, i.e. any value outside the listed cases |
| `classid_class` | The method has no dispatch of its own (typically the merged class's `<init>`, which takes the classId as an argument), but the class's other dispatching methods map the seed's original class to `classid_values` | `this.<classid_field>` after `<init>` returns |
| `classid_unresolved` | A classId dispatch exists, but no branch lands in the seed's line ranges | Unresolved; leave it out or check by hand |
| `shared` | Other originals are outermost frames too, and there is no classId dispatch | Hit is an upper bound only |
| `unknown` | The method has no line-range mapping lines | Not known |

How it works:
- `mapping.txt` gives the field (`int X.$r8$classId -> z`). `-dontobfuscate` builds do not list unrenamed fields, so the literal name `$r8$classId` is used.
- Each branch target pc becomes a line through the dex line table, or stays the pc in `native_pc` methods.
- That line is matched to the mapping range whose **outermost** frame is the original method. Two corrections apply:
  - A synthesized merge dispatcher frame (call-site line `:0`, with a same-named sibling one frame in) is skipped.
  - Mapping lines for other overloads that reuse the residual name are filtered out by descriptor.
- `<variant>.classid-cases.tsv` lists every branch: `classid`, `case_pc`, `line`, `case_original`, `is_seed`.

## Additions and deviations from the procedure

- **`packages.json`** sets the app package prefixes where the applicationId is not the code namespace:
  - zero classes under the applicationId: `composechallenge1`, `opencallshield`, `riggaroo.countdowntimer`, `minesweeper`;
  - the app's own modules live in a sibling package: `com.mhss.app.*`.
- **Library prefixes that contain the app package are skipped.** `Lcom/google/` would otherwise remove all of nowinandroid.
- **Two extra method rules**, shown in `excluded.tsv` as `extra:*`:
  - `$r8$lambda$*`: a D8 synthetic forwarder whose body is only `invoke-static` + `return`;
  - `*$annotations`: an empty synthetic.
- **Inline-class-mangled names** count as their base name: `component22-0d7_KjU` is treated as `componentN`, and `equals-impl0` as `equals`.
- **`ComposeStackTrace -> $$compose:`** in `mapping.txt` holds Compose group keys used for stack-trace retracing. It is not a dex class, so it is skipped.
- **`removed` rows can name a surviving same-name method** with another return type, typically the Kotlin bridge `invoke()Ljava/lang/Object;` that absorbed `invoke()V`. This is only a hint; the status stays `removed`.
- **Not using androguard:** the stdlib DEX reader is faster and has no dependencies. Its step-1 output was checked against androguard 4.1.3, as listed under Step 1 above.

## Output (`output/`)

**The final per-app seed file is `<app>/seed_manifest.tsv`.** Use it for the rest of the work. It covers **`release-R8full` only**, with one row per (seed, hook target), and joins `seed_list.tsv` with that variant's status, dispatch and inline TSVs. The other variants keep only their intermediate files:

| Column | Meaning |
|---|---|
| `app`, `variant`, `id`, `original_signature`, `bucket` | Which seed (`variant` is always `release-R8full`). Every seed id appears, so the denominator is the distinct `id`s |
| `status` | `present`, `merged`, `inlined` or `removed` |
| `target_kind` | `method` (hook the seed's own variant method), `inline_host` (one row per host the seed was inlined into), `none` (nothing to hook) |
| `hook_signature` | Smali signature to hook in that variant's APK |
| `dispatch`, `classid_field`, `classid_values`, `originals_in_method` | From the dispatch oracle: a hit only counts for this seed if `this.<classid_field>` is in `classid_values` (when set) |
| `dex_pc` | Inline hosts: the `[start-end)` code-unit ranges holding the seed's code |
| `evidence` | `exact`: a hit (plus the classId check) proves the seed ran. `upper_bound`: a hit proves only that the target ran (`shared`/`unresolved`/`unknown` dispatch, inline hosts). `not_hookable`: no target in the APK |
| `detail` | Mapping evidence, or the inline host's original name |

GAPS's `-seed` takes plain lists of signatures, one per line, so the `.seed` files stay. For release-R8full they are exactly the unique `hook_signature`s of the manifest's `method` rows (`release-R8full.seed`) and `inline_host` rows (`release-R8full.inlined-hosts.seed`). A seed that shares a hook signature with other seeds is one GAPS target but several manifest rows.

**Annotated repeats in `release-R8full.seed`** (and its copy `seeds/release-R8full/<app>.seed`): a signature that appears more than once (several seeds merged into one method) carries a tab and a `#` annotation telling the seeds apart for Frida:

```
LC0/j;->l(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;	# id=app.linkclear-002 lines=172-261 classid=LC0/j;->e:I=1 dispatch=classid
```

- `lines`: the method's own dex line numbers (what ART stack traces show) that hold this seed's code.
- `classid`: the field and value(s) from the dispatch oracle (`not_0,1` = any value outside 0 and 1).
- `lines=?`: the method has no line-range mapping lines.

Lines that are not repeated stay plain signatures. GAPS (`src/gaps/static/gaps.py`, `_init_testing_seeds`) reads only the first whitespace-separated token of each line, and skips lines starting with `#`.

Intermediate files:

| File | Content |
|---|---|
| `<app>/seed_list.tsv` | **Frozen seed list:** `id`, `signature` (release-noR8), `bucket`, `callers` |
| `<app>/release-noR8.seed` | Reference `.seed` in GAPS format: one smali signature per line |
| `<app>/<variant>.seed` | The variant's `present` + `merged` seeds, using the variant's (obfuscated) names. In release-R8full, repeated signatures carry a `\t# id=… lines=… classid=…` annotation (see above) |
| `<app>/<variant>.status.tsv` | `id`, `original_signature`, `variant_signature`, `status`, `bucket`, `detail` |
| `<app>/<variant>.inlined.tsv` | Inline oracle: one row per (inlined seed, host); columns as above |
| `<app>/<variant>.inlined-hosts.seed` | The distinct host methods of the inlined seeds (variant names). This is a separate target set; do not mix it into `<variant>.seed` |
| `<app>/<variant>.dispatch.tsv` | Dispatch oracle, one row per `present`/`merged` seed: `variant_signature`, `dispatch`, `classid_field`, `classid_values`, `branches`, `originals_in_method`, `seed_ranges` |
| `<app>/<variant>.classid-cases.tsv` | Every classId branch of the seeds' dispatching methods |
| `<app>/candidates.tsv`, `excluded.tsv` | All candidates (bucket, callers), and every excluded in-app method with the rule that excluded it, for checking by eye |
| `<app>/app_meta.json` | Package prefixes, counts per step and per exclusion rule, quota, whether the seed list was reused |
| `seeds/<variant>/<app>.seed` | The same `.seed` files arranged as `<app>.seed` per variant folder, the layout the GAPS stats scripts read (`--seeds_dir`) |
| `summary.tsv` | One row per app: candidates and seeds per bucket, and survival per variant (+ `inlined_with_dex_pc`, `dispatch_*` counts) |
| `survival_by_bucket.tsv` | variant × app × bucket × status counts (for the per-bucket table) |
| `run_meta.json` | RNG seed and n of the frozen lists, Python and script version, R8 versions seen, totals (including `inlined_with_dex_pc`), errors, runtime |

## Caveats

- The doc's `*Args` rule also excludes classes that are not Safe Args, such as `com.mhss.app.data.tools.CreateBookmarkArgs`.
- Sibling packages that are the author's own libraries are **not** included. Examples: `com.kylecorry.andromeda`, `it.vfsfitvnm.innertube`, `com.yogeshpaliyal.common`. Add them to `packages.json` if they should count as app code; this changes the candidates, so use `--resample` for that app and log it.
- Apps with `-keep class <app>.** { *; }` keep all 50 seeds `present` in every variant: `com.raival.compose.file.explorer`, `io.github.johnathan.minesweeper`.
