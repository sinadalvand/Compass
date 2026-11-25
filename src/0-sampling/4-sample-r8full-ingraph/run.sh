#!/usr/bin/env bash
# 4-sample-r8full-ingraph — <package>.seed for obfuscated R8full builds: random targets that are
# IN_CALLGRAPH (the original method still exists as its own method) and not shared (no R8 merging),
# chosen with the 3-sample-inapp rules applied to the original (de-obfuscated) names.
#
# usage:  ./run.sh [options] <apk | app folder | folder of apps | list.txt> ...
#   folders       searched recursively; only APKs in release-R8full/ are taken (--variant to change)
#   list.txt      one APK or folder per line; optional TAB-separated columns:  apk<TAB>mapping<TAB>noR8-apk
# required files per APK (found automatically next to it, or passed explicitly):
#   mapping       <apk-stem>-mapping.txt or mapping.txt in the APK folder     | --mapping FILE (single APK)
#   reference     <app>/release-noR8/*.apk (optional; originals must exist)   | --reference-apk FILE, --no-reference
# options:
#   -n N              max targets per APK (default 50)
#   -o DIR            output folder (default: <repo>/out/0-sampling/4-sample-r8full-ingraph)
#   --seeds-dir DIR   also write <pkg>.seed there, e.g. evaluation_data/compass_R8Full_seeds
#   -j N              parallel workers (default: CPU count)
#   --rng-seed S      reproducible sampling (default 20261108)
#   --variant NAME    parent folder name to take from folders (default release-R8full; 'any' = all)
#   --dump-candidates also write the whole candidate population
# examples:
#   ./run.sh ../../../temp/apks --seeds-dir ../../../evaluation_data/compass_R8Full_seeds
#   ./run.sh ../../../temp/apks/dev.sina.toyapp
#   ./run.sh x.apk --mapping x-mapping.txt --reference-apk x-noR8.apk
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ $# -eq 0 ]; then sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; fi
exec "${PYTHON:-python3}" -I "$HERE/sample.py" "$@"
