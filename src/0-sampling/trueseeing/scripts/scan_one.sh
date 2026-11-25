#!/usr/bin/env bash
# scan_one.sh <apk> <results-dir> : one trueseeing scan (JSON report only) + run.json (rc, wall, max RSS, start/end)
set -u
apk="$1"; res="$2"; HERE="$(cd "$(dirname "$0")/.." && pwd)"
apk="$(cd "$(dirname "$apk")" && pwd)/$(basename "$apk")"   # absolutize (scan runs from $out)
stem="$(basename "$apk" .apk)"; out="$res/$stem"; mkdir -p "$out"; cd "$out" || exit 1
rm -f report.json scan.log run.json time.raw
start=$(date '+%Y-%m-%dT%H:%M:%S'); t0=$(python3 -c 'import time;print(time.time())')
/usr/bin/time -l -o time.raw uv run --project "$HERE/tool/trueseeing" trueseeing -eqc 'as;gj report.json' "$apk" > scan.log 2>&1
rc=$?
t1=$(python3 -c 'import time;print(time.time())'); end=$(date '+%Y-%m-%dT%H:%M:%S')
rss=$(awk '/maximum resident set size/{print $1}' time.raw)
python3 - "$rc" "$t0" "$t1" "$start" "$end" "${rss:-0}" "$apk" <<'PY'
import json,sys; rc,t0,t1,s,e,rss,apk=sys.argv[1:]
json.dump(dict(rc=int(rc),wall_s=round(float(t1)-float(t0),2),start=s,end=e,max_rss_mb=round(int(rss)/1048576,1),apk=apk),open('run.json','w'))
PY
echo "$(date '+%H:%M:%S') rc=$rc $(python3 -c "import json;print(json.load(open('run.json'))['wall_s'])")s $stem"
