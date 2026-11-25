# 4-sample-r8full-ingraph

Random targets for **obfuscated R8 full-mode builds** (`release-R8full`). The seed file holds the APK's own residual (obfuscated) signatures, so GAPS can hook them directly. Every target is a method whose original code still exists as **its own method**, the `IN_CALLGRAPH` status of the old `seed_from_mapping.py` → `seeds.jsonl` pipeline. The candidate rules are those of `3-sample-inapp`, applied to the original names: app packages, minus `EXCLUDE_CLASS` / `EXCLUDE_METHOD`, with Compose kept.

The final seeds are in `evaluation_data/compass_R8Full_seeds/<pkg>.seed`.

```bash
./run.sh ../../../temp/apks --seeds-dir ../../../evaluation_data/compass_R8Full_seeds   # all apps
./run.sh ../../../temp/apks/dev.sina.toyapp                                               # one app folder
./run.sh apps.txt                     # list: apk | folder [<TAB>mapping [<TAB>noR8 apk]] per line
./run.sh x.apk --mapping x-mapping.txt --reference-apk x-noR8.apk                          # explicit files
```

## Inputs per APK
| File | Found as | Explicit |
|---|---|---|
| R8 APK | `<app>/release-R8full/*.apk` when a folder is given (`--variant` to change) | path / list column 1 |
| `mapping.txt` (**required**) | `<apk-stem>-mapping.txt` or `mapping.txt` next to the APK | `--mapping`, list column 2 |
| noR8 reference APK (optional) | `<app>/release-noR8/*.apk` (exactly one) | `--reference-apk`, list column 3; `--no-reference` |

APKs without a mapping are skipped and listed in `runs.log`. `usage.txt` and `configuration.txt` are not needed: a removed method has no residual method, so it can never be a candidate.

## How it works
1. **Read the R8 APK.** Every residual method with code, its metrics, the manifest and the superclass chains (shared `samplelib.py`).
2. **Parse `mapping.txt` into owners.** Lines sharing one `a:b` range and residual name form an inline stack. The **outermost non-synthesized frame** is the method's owner: the original method whose code this is. Inlined callee frames are never owners. Two kinds of frame are skipped as synthesized:
   - frames marked `com.android.tools.r8.synthesized`, or with a simple-name holder such as `DeviceRepositoryImpl.send(boolean,ContinuationImpl):0`;
   - R8 merge dispatchers: a `:0` frame over a frame with the same name.

   Holder-qualified owners (`com.x.Other.m`) are methods moved or merged from another class.
3. **Match each APK method to its owners**, by name and descriptor:
   - **`exact`:** the `residualsignature` comment, or the original descriptor with classes renamed, matches the method;
   - **`name-unique`:** the class has only one method of that name;
   - **`identity`:** the name has no member line (kept and unrenamed), so the original is the same name with the descriptor de-obfuscated.
4. **Status** (first match wins, counted per rule in the `.log`):
   - `r8:synthesized-class`, `r8:no-owner`, `r8:synthesized`;
   - `r8:shared`: more than one original owner (horizontal class merging; the `.log` lists owners per method);
   - `r8:split`: the original owns more than one residual method;
   - `library` / `class:*` / `method:*`: the 3-sample-inapp rules on the original class and name;
   - `ref:missing`: the original signature is not in the noR8 APK;
   - otherwise the method is a candidate.
5. **Sample** `min(n, |candidates|)` uniformly with `Random(f"{seed}:{package}")` from the sorted set. Residual and original signatures are both unique.
6. **Write the outputs** to `out/0-sampling/4-sample-r8full-ingraph/release-R8full/`:

   | File | Content |
   |---|---|
   | `<pkg>.seed` | residual signatures, one per line; `--seeds-dir` writes a copy |
   | `<pkg>.seeds.jsonl` | the same keys as the `IN_CALLGRAPH` rows of `temp/apks/<pkg>/seeds_all.jsonl` (`source`, `class`, `method`, `descriptor`, `smali`, `status`), plus `id`, `original_smali`, `bucket`, `map_how` |
   | `<pkg>.targets.tsv` | per-target metrics, as in the other samplers, plus `original_signature`, `source`, `map_how`, `in_reference` |
   | `<pkg>.log` | APK/mapping/reference info, population counts, exclusions per rule, owners-per-shared-method histogram, buckets, metric distributions, timings |
   | `summary.tsv`, `runs.log` | one row per APK, and one block per run |

## Limits
- **No dynamic dispatch.** The owner rule is static. A target's hook can still fire for code R8 inlined into it, since inlined callees are allowed. It never fires for another original, because shared methods are excluded.
- **`identity` matches** rely on R8 leaving unrenamed, unchanged methods without member lines. With a reference APK, `ref:missing` guards against wrong originals.
