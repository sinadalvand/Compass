# trueseeing seeding (`src/0-sampling/trueseeing`)

Scans target APKs with [trueseeing](https://github.com/alterakey/trueseeing) and turns the findings into Compass
seed files — one smali method signature per line, like the other `out/0-sampling/*/….seed`.

## Layout
- `tool/trueseeing/`: shallow clone of trueseeing (main @ `9cb342d`, 2026-10-24).
  Local patch: `trueseeing/core/android/tools.py` shell-quotes the bundled jar paths (apkeditor / apksigner /
  abe) with `shlex.quote`; upstream fails when the install path has spaces. The `.venv` and `.git` are **not**
  committed — recreate the venv with `cd tool/trueseeing && uv sync --locked` (needs a JRE; Python 3.13).
- `scripts/`:
  - `run_all.sh [-P N]` → scans `temp/target/*.apk` (the 40 store targets) into `out/0-sampling/trueseeing/results_all/<stem>/`.
  - `scan_gt.sh [-P N]` → scans both build variants (`noR8`, `R8full`) of every `temp/apks/<app>/` ground-truth app
    into `out/0-sampling/trueseeing/results_gt/<variant>/<stem>/`.
  - `scan_one.sh <apk> <results-dir>` → one scan (`trueseeing -eqc 'as;gj report.json'`) + `run.json` (rc, wall, max RSS, apk path).
  - `make_seeds.py [--mode inapp|fair|random] [--results DIR] [--out-base DIR] [-n 50] [-j 4]` → reads the reports in
    `--results` (default `results_all`), writes `<out-base>/<mode>/<package>.seed`, `progress.csv`,
    `seed_provenance/<package>.tsv`. The APK path per app comes from its `run.json`.
  - `run_trueseeing.sh`, `summarize.py`: earlier per-app helpers (HTML report + severity tables).

## Output (not in src/)
Everything generated lands under **`out/0-sampling/trueseeing/`**:
- `real/{inapp,fair}/` — seeds for the 40 store APKs in `temp/target` (see `out/.../real/README.md`).
- `groundtruth/{noR8,R8Full}/{inapp,fair}/` — seeds for the 53 self-built apps in `temp/apks`, two variants
  (see `out/.../groundtruth/README.md`).
- `results_all/`, `results_gt/<variant>/` — raw `report.json` + `run.json` per app (shared; feed the seeders).

`real/` and `groundtruth/` both hold seeds from actual scans. trueseeing's own cache is
`~/.trueseeing2/cache_all` (targets) and `~/.trueseeing2/cache_gt` (ground truth), override with `TS2_CACHEDIR`.

## Seed selection (`make_seeds.py`)
Candidates = finding locations that are a smali method with code (checked via Compass's own `cslib.dex.Dex`, so
Compass won't reject them), classified by class origin: **app** (app-package prefix), **unknown-origin**
(non-library, e.g. R8-repackaged root classes), **library** (known prefix). Within a tier, selection round-robins
over finding groups (severity High→Info) so one app's seeds span many finding types. Lines are sorted and unique.
- `--mode inapp`: app first, then unknown-origin; library never used.
- `--mode fair`: 50 % app / 25 % unknown-origin / 25 % library quota; a short tier gives its slots to the others
  (app > unknown > library).
- `--mode random`: uniform random over all candidates (app + unknown + library), seeded by package name (reproducible). The chance baseline.

## Rerun
```bash
cd src/0-sampling/trueseeing
(cd tool/trueseeing && uv sync --locked)             # once, recreate venv
scripts/run_all.sh -P 4                               # 40 store targets  -> results_all/
scripts/scan_gt.sh -P 6                               # 53 apps x 2 variants -> results_gt/
unset VIRTUAL_ENV
RUN='uv run --no-project --python 3.12 --with-requirements ../../1-compass-static/requirements.txt python scripts/make_seeds.py'
$RUN --mode inapp -n 50 -j 6                                                   # -> real/inapp
$RUN --mode fair  -n 50 -j 6                                                   # -> real/fair
GT=../../../out/0-sampling/trueseeing
$RUN --mode inapp --results $GT/results_gt/noR8   --out-base $GT/groundtruth/noR8   -n 50 -j 6
$RUN --mode fair  --results $GT/results_gt/noR8   --out-base $GT/groundtruth/noR8   -n 50 -j 6
$RUN --mode inapp --results $GT/results_gt/R8full --out-base $GT/groundtruth/R8Full -n 50 -j 6
$RUN --mode fair  --results $GT/results_gt/R8full --out-base $GT/groundtruth/R8Full -n 50 -j 6
```

## Caveats
- Seeds are scan *locations*, not vetted vulnerabilities (e.g. `crypto-xor 0x30` fires on Compose `$changed`
  flags). Provenance per seed is in `seed_provenance/`.
- `detect-reflection` is slightly non-deterministic (constant deduction resolves `mutex`/`c` vs `(unknown)`):
  habittracker gave 607/609/609 instances over 3 fresh-cache runs; all other signatures were identical.
