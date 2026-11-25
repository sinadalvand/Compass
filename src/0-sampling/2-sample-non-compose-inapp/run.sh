#!/usr/bin/env bash
# 2-sample-non-compose-inapp — generate <package>.seed files (one smali target signature per line) + .targets.tsv + .log
#
# usage:  ./run.sh [options] <apk | folder | apk-list.txt> ...
#   folder        searched recursively for *.apk (symlinks followed, superseded/ skipped)
#   apk-list.txt  one APK path (or folder) per line, '#' starts a comment
# options (see ./run.sh --help):
#   -n N             max targets per APK (default 50)
#   -o DIR           output folder (default: <repo>/out/0-sampling/<this folder name>)
#   -j N             parallel workers, one APK each (default: CPU count)
#   --variant NAME   keep only APKs whose parent folder is NAME (comma list), e.g. release-noR8
#   --layout flat    write <out>/<pkg>.seed instead of <out>/<apk parent dir>/<pkg>.seed
#   --rng-seed S     reproducible sampling (default 20261108)
#   --dump-candidates  also write the whole candidate population with metrics
# examples:
#   ./run.sh ../../../temp/apks --variant release-noR8
#   ./run.sh -n 100 -o /tmp/seeds my_apks.txt
#   PYTHON=python3.12 ./run.sh app.apk
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ $# -eq 0 ]; then sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; fi
exec "${PYTHON:-python3}" -I "$HERE/sample.py" "$@"
