#!/bin/sh
# Re-run the whole playground pipeline on the R8-full build of ToyApp, in dependency order:
#   ui-tree (--cwdb: names from compose-widget-db) -> ui-tree-check -> ui-navigation (mapping / no-mapping)
#   -> ui-graph -> compose-widget-db eval (10 apps)
# Same inputs and flags as the progress reports that produced the existing outputs.
#   NAMING=--keycat ./rerun_all.sh     use the old key catalogue instead of compose-widget-db
set -eu
P="$(cd "$(dirname "$0")" && pwd)"
R="$(dirname "$P")"
A="$R/temp/apks"
T="$A/dev.sina.toyapp/release-R8full"
NAMING="${NAMING:---cwdb}"
unset VIRTUAL_ENV
step() { echo; echo "=== $*"; }

step "ui-tree $NAMING"
cd "$P/ui-tree"
uv run --no-project --python 3.12 --with-requirements requirements.txt python ui_tree.py $NAMING \
  "$T/ToyApp-4-release-R8full.apk"

step "ui-tree-check"
cd "$P/ui-tree-check"
python3 -I check_r8.py ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json "$T/ToyApp-4-release-R8full-mapping.txt" \
  "$T/ToyApp-4-release-R8full-usage.txt" "$T/compose_compiler" output/ToyApp-4-release-R8full.check.json

step "ui-navigation (with mapping -> output/, without -> output/no-mapping/)"
cd "$P/ui-navigation"
NAV="uv run --no-project --python 3.12 --with-requirements requirements.txt python ui_navigation.py"
$NAV "$T/ToyApp-4-release-R8full.apk" ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json \
  --mapping "$T/ToyApp-4-release-R8full-mapping.txt"
$NAV "$T/ToyApp-4-release-R8full.apk" ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json --out-dir output/no-mapping

step "ui-graph"
cd "$P/ui-graph"
GR="uv run --no-project --python 3.12 --with-requirements requirements.txt python ui_graph.py"
$GR ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json --mapping "$T/ToyApp-4-release-R8full-mapping.txt" --target-text go

step "compose-widget-db eval (10 R8-full apps)"
"$P/compose-widget-db/run.sh" eval --workers 4
echo; echo "all steps finished"
