#!/usr/bin/env bash
# Generate the GAPS-style -instr.json for one target smali method of an APK.
#
# usage:  ./route.sh <app.apk> '<smali signature>' [mapping.txt] [dex_graph_route.py options]
# e.g.    ./route.sh app.apk 'Lcls;->m()Ljava/lang/Object;'                     # no mapping
#         ./route.sh app.apk 'Lcls;->m()Ljava/lang/Object;' mapping.txt --name <function name>
#         ./route.sh app.apk 'Lcls;->m(Ljava/lang/String;)V' mapping.txt --case <class id>
#
# mapping.txt is optional and only adds original names. Without it the result goes to
# <out>/no-mapping/ and is labelled with routes, widget texts and obfuscated names.
# Env: APP_PREFIX=pkg.prefix (extra app package for names), OUT_DIR=dir (default ./output).
#
# Output: <out>[/no-mapping]/<apk name>.<target>[.<filter>].route-instr.json  (+ .summary.json, .route.txt)
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-1}"; }
[[ $# -ge 1 && ( "$1" == -h || "$1" == --help ) ]] && usage 0
[[ $# -lt 2 ]] && usage 1

abspath() { (cd "$(dirname "$1")" && echo "$(pwd)/$(basename "$1")"); }

APK="$1"; TARGET="$2"; shift 2
MAPPING=""
if [[ $# -gt 0 && "$1" != -* ]]; then          # optional 3rd positional: mapping.txt
  MAPPING="$1"; shift
fi

[[ -f "$APK" && "$APK" == *.apk ]] || { echo "not an .apk file: $APK" >&2; exit 2; }
[[ "$TARGET" == L*";->"*"("*")"* ]] || { echo "not a smali method signature: $TARGET" >&2; exit 2; }
[[ -z "$MAPPING" || -f "$MAPPING" ]] || { echo "mapping not found: $MAPPING" >&2; exit 2; }
APK="$(abspath "$APK")"
[[ -n "$MAPPING" ]] && MAPPING="$(abspath "$MAPPING")"

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${OUT_DIR:-$HERE/output}"
[[ -z "$MAPPING" ]] && OUT_DIR="$OUT_DIR/no-mapping"
PY=(uv run --no-project --python 3.12 --with-requirements)
unset VIRTUAL_ENV
cd "$HERE"

# 1. ui-tree of this APK (built once per APK, with ui-tree's own code; rebuilt if the APK is newer)
STEM="$(basename "$APK" .apk)"
TREE="$HERE/input/$STEM.ui-tree.json"
if [[ ! -f "$TREE" || "$APK" -nt "$TREE" ]]; then
  echo "[route.sh] building ui-tree -> $TREE"
  "${PY[@]}" "$HERE/../ui-tree/requirements.txt" python "$HERE/../ui-tree/ui_tree.py" \
      --keycat --out-dir "$HERE/input" "$APK"
fi

# 2. routes
ARGS=("$APK" "$TREE" --target "$TARGET" --out-dir "$OUT_DIR")
[[ -n "$MAPPING" ]] && ARGS+=(--mapping "$MAPPING")
[[ -n "${APP_PREFIX:-}" ]] && ARGS+=(--app-prefix "$APP_PREFIX")

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
"${PY[@]}" "$HERE/requirements.txt" python "$HERE/dex_graph_route.py" "${ARGS[@]}" "$@" | tee "$LOG"

# 3. where the -instr.json is
BASE="$(tail -n 1 "$LOG" | sed -E 's/.*-> (.*)\.\{route-instr\.json.*/\1/')"
if [[ -f "$BASE.route-instr.json" ]]; then
  echo
  echo "mapping:    ${MAPPING:-none (no-mapping)}"
  echo "instr json: $BASE.route-instr.json"
else
  echo "[route.sh] no output written" >&2
  exit 3
fi
