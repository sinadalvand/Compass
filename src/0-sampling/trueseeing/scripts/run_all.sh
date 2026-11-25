#!/usr/bin/env bash
# run_all.sh [-P N] : scan every APK in temp/target with trueseeing, N in parallel (default 4).
# APKs:    <repo>/temp/target/*.apk
# Results: <repo>/out/0-sampling/trueseeing/results_all/<stem>/  (keeps src/ clean)
# Cache:   $TS2_CACHEDIR (default ~/.trueseeing2/cache_all, path must have no spaces)
set -u
P=4; [ "${1:-}" = "-P" ] && P="$2"
HERE="$(cd "$(dirname "$0")/.." && pwd)"                      # src/0-sampling/trueseeing
REPO="$(cd "$HERE/../../.." && pwd)"
TARGET="$REPO/temp/target"
RESULTS="$REPO/out/0-sampling/trueseeing/results_all"; mkdir -p "$RESULTS"
export TS2_CACHEDIR="${TS2_CACHEDIR:-$HOME/.trueseeing2/cache_all}"; mkdir -p "$TS2_CACHEDIR"
unset VIRTUAL_ENV
ls -S "$TARGET"/*.apk | tr '\n' '\0' | xargs -0 -P "$P" -I{} "$HERE/scripts/scan_one.sh" {} "$RESULTS"
