#!/usr/bin/env bash
# 2-compass-dynamic: replay compass-static paths on rooted emulators (Frida tags + target hooks).
#   ./run.sh doctor                                   # devices, root, frida-server, spawn test
#   ./run.sh run-app --instr <...-instr.json> --serial emulator-5554
#   ./run.sh run-group --set groundtruth/R8Full --mode fair [--workers 3]
#   ./run.sh aggregate --set groundtruth/R8Full --mode fair
#   ./run.sh campaign --tag final --llm               # + LLM guide (Claude Sonnet 5.5, key from .env)
#                                                     #   -> out/2-compass-dynamic-llm/<CD_DYN_VERSION>/final/...
#                                                     #   v9: page sessions, --llm-per-page, --llm-no-page,
#                                                     #   --llm-notes (operator notes per APK, default app-notes/)
#   ./run.sh compare --tags final,llm:final           # without vs with the guide, per app
# Remote devices: an adb server on $CD_REMOTE (default 192.168.1.114:5037) is bridged to
# 127.0.0.1:5037 with socat, so adb AND Frida's adb backend both see the remote emulators.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
unset VIRTUAL_ENV
SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
export PATH="$SDK/platform-tools:$SDK/build-tools/36.1.0:$PATH"
REMOTE="${CD_REMOTE-192.168.1.114:5037}"
if [[ -n "$REMOTE" ]]; then
  host="${REMOTE%:*}"; port="${REMOTE#*:}"
  if ! pgrep -f "socat TCP-LISTEN:5037" >/dev/null; then
    adb kill-server >/dev/null 2>&1 || true
    nc -z -w 3 "$host" "$port" >/dev/null 2>&1 || { echo "remote adb $REMOTE unreachable (run enable_remote_adb.bat there)"; exit 2; }
    nohup socat TCP-LISTEN:5037,bind=127.0.0.1,reuseaddr,fork "TCP:$host:$port" >/dev/null 2>&1 &
    sleep 1
  fi
fi
[[ -d "$HERE/node_modules/frida-java-bridge" ]] || (cd "$HERE" && npm install --silent >/dev/null)
python3 "$HERE/patches/apply.py"
exec uv run --no-project --python 3.12 --with-requirements "$HERE/requirements.txt" \
    python "$HERE/compass_dynamic.py" "$@"
