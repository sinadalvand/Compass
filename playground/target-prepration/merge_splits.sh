#!/usr/bin/env bash
# Merge Google Play split APKs into universal APKs and re-sign them.
#   ./merge_splits.sh path/to/split_dir            # -> temp/target (skip existing)
#   ./merge_splits.sh dir_of_split_dirs app.apks -o out/ --force
#   KS_PASS=.. KEY_PASS=.. ./merge_splits.sh --keystore my.jks --alias key0
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
unset VIRTUAL_ENV
export PYTHONDONTWRITEBYTECODE=1
BT="${ANDROID_HOME:-$HOME/Library/Android/sdk}/build-tools"
if [ -d "$BT" ]; then
  export PATH="$BT/$(ls "$BT" | sort -V | tail -1):$PATH"
fi
PY="$HERE/.venv/bin/python"; [ -x "$PY" ] || PY="$(command -v python3)"
exec "$PY" "$HERE/merge_splits.py" "$@"
