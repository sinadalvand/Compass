#!/usr/bin/env bash
# Usage: run_trueseeing.sh <apk> [<apk> ...]
# Runs a full trueseeing scan per APK; writes results/<apk-stem>/{report.json,report.html,scan.log,time.txt}
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
unset VIRTUAL_ENV
APKS=(); for a in "$@"; do APKS+=("$(cd "$(dirname "$a")" && pwd)/$(basename "$a")"); done
for apk in "${APKS[@]}"; do
  stem="$(basename "$apk" .apk)"
  out="$HERE/results/$stem"; mkdir -p "$out"; cd "$out" || exit 1
  rm -f report.json report.html scan.log time.txt
  echo "[*] $stem"
  start=$(date +%s)
  uv run --project "$HERE/tool/trueseeing" trueseeing -eqc 'as;gj report.json;gh report.html' "$apk" > scan.log 2>&1
  rc=$?
  echo "exit=$rc wall_s=$(( $(date +%s) - start ))" > time.txt
  echo "    $(cat time.txt) $(grep -o 'found [0-9]* issues.*' scan.log | tail -1)"
done
