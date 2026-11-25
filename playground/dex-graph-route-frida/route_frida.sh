#!/usr/bin/env bash
# Static route to a smali method + drive it on the emulator with Frida-injected ids.
#
# usage:  ./route_frida.sh <app.apk> '<smali signature>' [mapping.txt] [options]
# e.g.    ./route_frida.sh app.apk 'Lcls;->m()Ljava/lang/Object;' mapping.txt --name <function name>
#         ./route_frida.sh app.apk 'Lcls;->m()Ljava/lang/Object;' -
# no mapping
#
# options for the device run : --path path_N (default path_0)  --avd NAME  --wait SEC (2)
#                              --step-timeout SEC (40)  --repeat-ms MS (400)  --no-fresh  --input-text TXT
# any other option goes to the static search (dex_graph_route.py: --name, --case, --max-paths, ...)
# Env: APP_PREFIX=pkg.prefix (names), OUT_DIR=dir (static output, default ./output)
#
# Output: static  <out>[/no-mapping]/<apk>.<target>[.<filter>].{route-instr.json,summary.json,route.txt}
#         device  runs/<stamp>_<target>_<path>/{run.json, frida-instr.json, plan.json, step*.xml}
set -euo pipefail

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
[[ $# -ge 1 && ( "$1" == -h || "$1" == --help ) ]] && usage 0
[[ $# -lt 2 ]] && usage 1

abspath() { (cd "$(dirname "$1")" && echo "$(pwd)/$(basename "$1")"); }
APK="$1"; TARGET="$2"; shift 2
MAPPING=""
if [[ $# -gt 0 && "$1" != -* ]]; then MAPPING="$1"; shift; fi
[[ -f "$APK" && "$APK" == *.apk ]] || { echo "not an .apk file: $APK" >&2; exit 2; }
[[ "$TARGET" == L*";->"*"("*")"* ]] || { echo "not a smali method signature: $TARGET" >&2; exit 2; }
[[ -z "$MAPPING" || -f "$MAPPING" ]] || { echo "mapping not found: $MAPPING" >&2; exit 2; }
APK="$(abspath "$APK")"; [[ -n "$MAPPING" ]] && MAPPING="$(abspath "$MAPPING")"

# split options: device run vs static search
DRIVE=(); STATIC=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-fresh) DRIVE+=("$1"); shift ;;
    --path|--avd|--wait|--step-timeout|--repeat-ms|--input-text) DRIVE+=("$1" "$2"); shift 2 ;;
    *) STATIC+=("$1"); shift ;;
  esac
done

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${OUT_DIR:-$HERE/output}"; [[ -z "$MAPPING" ]] && OUT_DIR="$OUT_DIR/no-mapping"
PY=(uv run --no-project --python 3.12 --with-requirements "$HERE/requirements.txt")
unset VIRTUAL_ENV
cd "$HERE"
[[ -d node_modules/frida-java-bridge ]] || npm install --silent

# 1. ui-tree of this APK (once; rebuilt if the APK is newer)
TREE="$HERE/input/$(basename "$APK" .apk).ui-tree.json"
if [[ ! -f "$TREE" || "$APK" -nt "$TREE" ]]; then
  echo "[route_frida.sh] building ui-tree -> $TREE"
  uv run --no-project --python 3.12 --with-requirements "$HERE/../ui-tree/requirements.txt" \
      python "$HERE/../ui-tree/ui_tree.py" --keycat --out-dir "$HERE/input" "$APK"
fi

# 2. static route
ARGS=("$APK" "$TREE" --target "$TARGET" --out-dir "$OUT_DIR")
[[ -n "$MAPPING" ]] && ARGS+=(--mapping "$MAPPING")
[[ -n "${APP_PREFIX:-}" ]] && ARGS+=(--app-prefix "$APP_PREFIX")
LOG="$(mktemp)"; trap 'rm -f "$LOG"' EXIT
"${PY[@]}" python "$HERE/dex_graph_route.py" "${ARGS[@]}" ${STATIC[@]+"${STATIC[@]}"} | tee "$LOG"
BASE="$(tail -n 1 "$LOG" | sed -E 's/.*-> (.*)\.\{route-instr\.json.*/\1/')"
[[ -f "$BASE.route-instr.json" ]] || { echo "[route_frida.sh] static step wrote no route" >&2; exit 3; }
echo; echo "instr json: $BASE.route-instr.json"

# 3. device run (emulator, Frida ids, uiautomator, act by id)
"${PY[@]}" --with frida==17.24.3 python "$HERE/route_frida.py" "$APK" "$BASE.route-instr.json" "$BASE.summary.json" \
    ${DRIVE[@]+"${DRIVE[@]}"}
