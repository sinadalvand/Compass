#!/usr/bin/env bash
# ui-conditions: detect the guards on the calling graph of a target function.
#   ./run.sh <app.apk> '<target smali>' [mapping.txt] [extra ui_conditions.py args]
# Builds the APK's keycat ui-tree into input/ if missing, then runs ui_conditions.py.
# With a mapping the result keeps original variable names; env APP_PREFIX / OUT_DIR override.
set -euo pipefail
cd "$(dirname "$0")"
unset VIRTUAL_ENV || true

APK="${1:?usage: run.sh <app.apk> '<target smali>' [mapping.txt] [args...]}"
TARGET="${2:?missing target smali signature}"
MAPPING="${3:-}"; [ $# -ge 3 ] && shift 3 || shift 2
OUT_DIR="${OUT_DIR:-out}"
APP_PREFIX="${APP_PREFIX:-com.ramcosta.composedestinations.generated}"
UV="uv run --no-project --python 3.12 --with androguard==4.1.4 --with loguru==0.7.3 python"

stem="$(basename "$APK" .apk)"
tree="input/${stem}.ui-tree.json"
if [ ! -f "$tree" ]; then
  echo "[run] building keycat ui-tree -> $tree"
  $UV ../ui-tree/ui_tree.py --keycat --out-dir input "$APK"
fi

args=(ui_conditions.py "$APK" "$tree" --target "$TARGET" --app-prefix "$APP_PREFIX" --out-dir "$OUT_DIR")
[ -n "$MAPPING" ] && args+=(--mapping "$MAPPING")
echo "[run] $UV ${args[*]} $*"
$UV "${args[@]}" "$@"
