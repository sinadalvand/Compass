#!/bin/sh
# usage: ./run.sh <cwdb.py subcommand> [...]   (uv, no project venv, pinned deps)
unset VIRTUAL_ENV
cd "$(dirname "$0")"
exec uv run --no-project --python 3.12 --with androguard==4.1.4 --with loguru==0.7.3 --with PyYAML==6.0.3 python cwdb.py "$@"
