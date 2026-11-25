#!/bin/sh
# Incremental update of data/compose_widgets.sqlite from Google Maven.
#
#   ./update.sh            check for new artifacts / versions since the last run; harvest only those
#   ./update.sh --check    only report what is new (the new versions are recorded as 'pending', nothing harvested)
#   WORKERS=6 ./update.sh  number of parallel workers (default 10)
#   DB=path ./update.sh    another database file
#
# How: `plan` re-reads the Maven group indexes and inserts unknown artifacts/versions as 'pending'
# (existing rows are never touched). If any new version belongs to an artifact that has (or may have)
# composables, the normal harvest runs: tier 1 rounds (new artifacts -> round 0, new stable endpoints,
# intermediates only if their line changed) and then the pre-release bisection (tier <= 3). Both only
# process 'pending' rows, so earlier results are reused and versions without real changes are inferred.
# Temporary files are removed per job (scratch/ must be empty at the end). Log: logs/update-<date>.log
set -eu
cd "$(dirname "$0")"
DB="${DB:-data/compose_widgets.sqlite}"
WORKERS="${WORKERS:-10}"
CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

command -v sqlite3 >/dev/null || { echo "sqlite3 not found"; exit 1; }
[ -f "$DB" ] || { echo "no $DB: build it first (./run.sh plan && ./run.sh harvest && ./run.sh harvest --tier 3)"; exit 1; }

LOCK="$(dirname "$DB")/.update.lock"
if ! mkdir "$LOCK" 2>/dev/null; then
  echo "another update is running ($LOCK exists; remove it if no update is running)"; exit 1
fi
trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT INT TERM

mkdir -p logs
LOG="logs/update-$(date '+%Y-%m-%d_%H%M').log"
q() { sqlite3 "$DB" "$1"; }
say() { echo "$*" | tee -a "$LOG"; }

say "== compose-widget-db update $(date '+%Y-%m-%d %H:%M %Z')"
LAST_VID=$(q "SELECT coalesce(max(id),0) FROM version;")
LAST_AID=$(q "SELECT coalesce(max(id),0) FROM artifact;")
BEFORE=$(q "SELECT count(*) FROM version WHERE status IN ('done','dup','inferred');")

./run.sh --db "$DB" plan >>"$LOG" 2>&1 || { say "plan failed, see $LOG"; exit 1; }

NEW_ART=$(q "SELECT count(*) FROM artifact WHERE id>$LAST_AID;")
NEW_VER=$(q "SELECT count(*) FROM version WHERE id>$LAST_VID;")
# new versions that matter: artifacts with composables or not yet known (has_composables NULL)
NEW_REL=$(q "SELECT count(*) FROM version v JOIN artifact a ON a.id=v.artifact_id
             WHERE v.id>$LAST_VID AND coalesce(a.has_composables,1)=1;")
say "new artifacts: $NEW_ART | new versions: $NEW_VER (relevant: $NEW_REL)"
if [ "$NEW_VER" -gt 0 ]; then
  q "SELECT '  + ' || a.grp || ':' || a.name || '@' || v.version || '  (tier ' || v.tier || ')'
     || CASE WHEN a.has_composables=0 THEN '  [artifact without composables: skipped]' ELSE '' END
     FROM version v JOIN artifact a ON a.id=v.artifact_id WHERE v.id>$LAST_VID
     ORDER BY a.grp, a.name, v.major, v.minor, v.patch, v.pre, v.pre_n;" >"$LOG.new"
  cat "$LOG.new" >>"$LOG"
  head -40 "$LOG.new"
  [ "$NEW_VER" -gt 40 ] && echo "  ... ($NEW_VER in total, full list in $LOG)"
  rm -f "$LOG.new"
fi

if [ "$NEW_REL" -eq 0 ]; then
  say "up to date: nothing to harvest"
  exit 0
fi
if [ "$CHECK_ONLY" -eq 1 ]; then
  say "--check: new versions recorded as pending; run ./update.sh to harvest them"
  exit 0
fi

./run.sh --db "$DB" harvest --tier 1 --workers "$WORKERS" >>"$LOG" 2>&1 || { say "tier-1 harvest failed, see $LOG"; exit 1; }
./run.sh --db "$DB" harvest --tier 3 --workers "$WORKERS" >>"$LOG" 2>&1 || { say "pre-release harvest failed, see $LOG"; exit 1; }
sqlite3 "$DB" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null

AFTER=$(q "SELECT count(*) FROM version WHERE status IN ('done','dup','inferred');")
say "results for the new versions:"
q "SELECT '  ' || v.status || ' ' || count(*) FROM version v WHERE v.id>$LAST_VID GROUP BY v.status;" | tee -a "$LOG"
FAILED=$(q "SELECT count(*) FROM version WHERE id>$LAST_VID AND status='failed';")
if [ "$FAILED" -gt 0 ]; then
  q "SELECT '  failed: ' || a.name || '@' || v.version || ': ' || coalesce(v.error,'')
     FROM version v JOIN artifact a ON a.id=v.artifact_id WHERE v.id>$LAST_VID AND v.status='failed';" | tee -a "$LOG"
fi
LEFT=$(find scratch -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')
say "versions covered: $BEFORE -> $AFTER | failed: $FAILED | scratch entries left: $LEFT"
say "db: $(du -h "$DB" | cut -f1)  log: $LOG"
[ "$FAILED" -eq 0 ]
