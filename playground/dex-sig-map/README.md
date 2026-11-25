# dex-sig-map

`dex_sig_map.py` is a stand-alone tool (Python 3.9+, standard library only). It maps an original class, method or field to its **residual smali signature** in an R8 full-mode release build. It also tells you when the member no longer exists as its own method: inlined, tree-shaken or optimized away.

It applies the rules in [`docs/R8 Mappping/`](../../docs/R8%20Mappping/):

- **Inline stacks:** consecutive lines with the same `a:b:` range and residual name form one stack. The last line is the real dex method.
- **Holder-qualified lines:** these mean the code was inlined from, merged into or moved to another class.
- **`R8$$REMOVED$$CLASS$$N`:** a tombstone for a removed class.
- **`residualsignature`:** the actual dex descriptor.
- **`usage.txt`:** lists the members that were removed.

## Usage

```bash
# batch: every row of a targets.csv  ->  JSONL
python3 -I dex_sig_map.py --dir ../../temp/apks/<app>/release-R8full \
    --targets ../../temp/apks/<app>/targets.csv \
    -o output/<app>_release-R8full.jsonl

# single method (original JVM descriptor)
python3 -I dex_sig_map.py --dir <R8 dir> --class a.b.navigation.Navigator \
    --member toHome --desc '()V'

# single method from Kotlin source text (fallback when no descriptor is known)
python3 -I dex_sig_map.py --dir <R8 dir> --class a.b.FooViewModel --member onSave --params '(id: String, n: Int?)'

# class only / field
python3 -I dex_sig_map.py --dir <R8 dir> --class a.b.FooViewModel
python3 -I dex_sig_map.py --dir <R8 dir> --class a.b.FooViewModel --kind field --member analytics
```

`--dir` finds `*mapping.txt`, `*usage.txt`, `*seeds.txt` and `*.apk` automatically. You can also pass `--mapping`, `--usage`, `--seeds` and `--apk` yourself. When an APK is present, every reported signature is checked against the methods defined in its `classes*.dex`. The tool has its own small DEX reader for this. Use `--no-apk` to skip the check.

### targets.csv columns used
`id`, `class_fqn`, `member_name`, `kind`, `smali_signature` (the *original* JVM signature; preferred), `params_source` and `return_source` (Kotlin source text; used only when `smali_signature` is empty). If `class_fqn` and the class in `smali_signature` disagree, the smali class wins and the row gets a note.

## Output (one JSON object per line; line 1 is `_meta`)

| key | meaning |
|---|---|
| `fate` | `kept` / `renamed` / `moved` (residual method exists) · `inlined` / `tree_shaken` / `optimized_away` / `not_found` (no standalone method) |
| `removed` | `true` when there is no standalone method in the dex |
| `removed_reason` | Why `removed` is true, in words |
| `smali` | Residual smali signature `Lres;->name(desc)ret`, or `null` when removed |
| `residual[]` | Every residual hit: `smali`, `moved`, `signature_changed`, `descriptor_source`, `synthesized`, `in_dex`, `mapping_line` |
| `inlined_into[]` | For inlined code: the dex methods that now contain the body (`caller_smali`, `caller_original`, inline `depth`, `positions`, `in_dex`) |
| `variants[]` | Hits on `name$default` / `name$suspendImpl` |
| `class` | Original → residual class, `status` (`renamed`, `kept`, `removed_tombstone`, `merged_or_inlined`, `absent`), `in_dex` |
| `usage` | Matching `usage.txt` lines, and whether the whole class was removed |
| `flags` | `signature_changed`, `also_inlined`, `outlined_parts`, `synthesized`, `residual_has_strengthened_types`, `matched_from_kotlin_source`, … |
| `notes` | Anything unusual, e.g. a wrong `class_fqn` or a truncated `params_source` |

### Addressing an inlined function

An inlined function has no method of its own. You address it as **the method that now contains its code (`caller_smali`), plus where inside that method the code sits**. Each `inlined_into[]` entry carries:

| key | meaning |
|---|---|
| `chains[]` | Inline chain, innermost first: `[this function, intermediate inlined callers…, dex method]`. Outer frames end in `:<call-site line>` |
| `ranges[].pos` | Residual position range from `mapping.txt` (`a:b:`). In R8 output these are the line numbers stored in the dex line table |
| `ranges[].src_lines` | Original source line(s) of this function for that range |
| `ranges[].depth` | Inline levels between this function and the dex method |
| `ranges[].inner_frames` | `>0` means functions this one called were inlined here too, so `src_lines` is then the call-site line |
| `ranges[].chain` | Index into `chains` |
| `ranges[].dex_pc` | Executable bytecode ranges `[start, end)` in 16-bit code units, from the dex line table. Clipped to instruction boundaries, with switch/array payload data excluded. `[]` means the range covers payload data only |
| `dex_pc_all` / `dex_pc_units` | All of this function's code inside the caller, merged |
| `insns_size`, `line_table` | Size of the caller's code; whether a line table was found |

A breakpoint or coverage hit inside a function's `dex_pc` ranges of `caller_smali` means that function ran. Hooking the caller alone only shows that the caller ran.

The `dex_pc*` fields need the APK. With `--no-apk`, you still get `chains` and `ranges` (`pos`, `src_lines`).

`descriptor_source` tells you where the residual descriptor came from:

| value | source |
|---|---|
| `residualsignature` | R8's `residualsignature` metadata for this method |
| `renamed_original` | The original descriptor with each class renamed through the class lines |
| `block_residualsignature+dex` | For horizontally merged lambdas, which share one dex method; R8 writes the signature only under the first original. Picked from that block's signatures and confirmed in the dex |
| `dex_unique_name` | The only dex method with this class and name |

## R8 details the script handles

These were found during testing:

- **`residualsignature` is written once per residual method,** on its first range group only, so the script collects it across the whole file.
- **Merged lambda classes** host several original lambdas in one dex method, with a single `residualsignature`.
- **Synthesized lines use simple class names,** e.g. `Api.register(RequestDto,ContinuationImpl)` as the outer frame of the real method. The script treats it as that method's residual (`residual_has_strengthened_types`).
- **`usage.txt` can print a member with its already-optimized parameter list.** For example, `Navigator.toX()` can appear there for the original `toX(String)`. Same-name lines count as tree-shaken and get a note.
