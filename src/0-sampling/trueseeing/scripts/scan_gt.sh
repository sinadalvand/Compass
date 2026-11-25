#!/usr/bin/env bash
# scan_gt.sh [-P N] : scan both build variants (noR8, R8full) of every ground-truth app in temp/apks
#                     with trueseeing, N scans in parallel (default 6).
# APKs:    <repo>/temp/apks/<app>/release-{noR8,R8full}/*.apk
# Results: <repo>/out/0-sampling/trueseeing/results_gt/<variant>/<stem>/   (variant = noR8 | R8full)
# Cache:   $TS2_CACHEDIR (default ~/.trueseeing2/cache_gt, path must have no spaces)
set -u
P=6; [ "${1:-}" = "-P" ] && P="$2"
HERE="$(cd "$(dirname "$0")/.." && pwd)"                      # src/0-sampling/trueseeing
REPO="$(cd "$HERE/../../.." && pwd)"
APKS="$REPO/temp/apks"
RESBASE="$REPO/out/0-sampling/trueseeing/results_gt"
export TS2_CACHEDIR="${TS2_CACHEDIR:-$HOME/.trueseeing2/cache_gt}"; mkdir -p "$TS2_CACHEDIR"
unset VIRTUAL_ENV
# emit (apk \0 results-dir \0) pairs for both variants, largest APK first, then scan in parallel
for v in noR8 R8full; do
  rd="$RESBASE/$v"; mkdir -p "$rd"
  for apk in "$APKS"/*/"release-$v"/*.apk; do
    [ -e "$apk" ] || continue
    printf '%s\0%s\0' "$apk" "$rd"
  done
done | xargs -0 -n2 -P "$P" "$HERE/scripts/scan_one.sh"
