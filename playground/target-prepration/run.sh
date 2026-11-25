#!/usr/bin/env bash
# Download/refresh all APKs listed in targets.txt into <repo>/temp/target.
# Already-present <pkg>-*.apk files are skipped, so re-running after editing
# targets.txt only fetches the new links.
#   ./run.sh                    # default list + output
#   ./run.sh my_list.txt        # another list
#   ./run.sh targets.txt --force   # re-download everything
#   ./run.sh targets.txt --only fdroid
# Afterwards it regenerates temp/target/report/{REPORT.md,apps.csv,apps.json}.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
unset VIRTUAL_ENV
export PYTHONDONTWRITEBYTECODE=1

# Self-contained venv (gpapi needs protobuf<4 -> Python 3.10).
if [ ! -x .venv/bin/python ]; then
  uv venv --python 3.10 .venv
  uv pip install --python .venv/bin/python -r requirements.txt
fi

# aapt / apksigner from the newest Android SDK build-tools.
BT="${ANDROID_HOME:-$HOME/Library/Android/sdk}/build-tools"
if [ -d "$BT" ]; then
  LATEST="$(ls "$BT" | sort -V | tail -1)"
  export PATH="$BT/$LATEST:$PATH"
fi

LIST="${1:-targets.txt}"
[ $# -gt 0 ] && shift
rc=0
.venv/bin/python fetch_targets.py "$LIST" "$@" || rc=$?
# Refresh the inventory report (temp/target/report/) after every run
.venv/bin/python report_targets.py || echo "warning: report generation failed"
exit $rc
