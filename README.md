# Compass

Compass finds and drives UI paths to target methods in **Jetpack Compose** Android apps. The work started
from GAPS (Graph-based Automated Path Synthesizer). Everything from that initial GAPS state now lives in
[`legacy/`](legacy/README.md).

## Layout

| Path | What it is |
|---|---|
| [`src/0-sampling/`](src/0-sampling/README.md) | Target (seed) samplers. Each one writes one `<package>.seed` per APK. |
| [`src/1-compass-static/`](src/1-compass-static/README.md) | Static UI path finder for Compose APKs. Writes one JSON of paths per APK. |
| `src/2-compass-dynamic/` | Dynamic executor: drives the static paths on a device and checks reachability with Frida. |
| `playground/` | Prototypes the `src/` tools were built from. |
| `scripts/` | Run, export and sanity scripts for the Compass versions (git-ignored). |
| `evaluation_data/` | Compass seeds and results, plus the GAPS, FlowDroid and DroidReach baseline runs on the Compose apps (git-ignored). |
| `demo/` | Drivers for the legacy-GAPS baseline runs on the Compose apps (`*_eval.py`, `run_*_eval.sh`, `*_analysis.py`). |
| `docs/` | Analyses (`docs/analysis/`), documentation and the progress reports (`docs/progress/`). |
| [`legacy/`](legacy/README.md) | The initial GAPS state: the `gaps` package, its scripts and demo, its paper evaluation data, and copies of the Init root files. |

## Legacy GAPS baseline

The legacy `gaps` package is still used as a baseline. It runs from the repository root with
`PYTHONPATH=legacy uv run --no-sync gaps …` (see `demo/run_compass_eval.sh`).
