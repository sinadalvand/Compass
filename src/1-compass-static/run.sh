#!/usr/bin/env bash
# 1-compass-static: static UI paths (target -> screen -> nav from app start) for Compose APKs.
#   ./run.sh --seed ../../evaluation_data/compass_noR8_seeds/dev.sina.toyapp.seed          # APK from temp/apks/<pkg>/release-noR8
#   ./run.sh --seed-dir ../../evaluation_data/compass_noR8_seeds --variant release-noR8 -j 12
#   ./run.sh --seed my.seed --apk app.apk -o /some/dir
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
unset VIRTUAL_ENV
exec uv run --no-project --python 3.12 --with-requirements "$HERE/requirements.txt" \
    python "$HERE/compass_static.py" "$@"
