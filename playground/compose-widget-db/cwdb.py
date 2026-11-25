#!/usr/bin/env python3
"""compose-widget-db: official Compose widgets from Google Maven, and their detection in R8 APKs.

    cwdb.py plan     [--db DB]                         list artifacts/versions into the DB + size estimate
    cwdb.py harvest  [--db DB] [--tier 1|2|3] [--workers N] [--only GROUP:ARTIFACT@VERSION ...]
    cwdb.py stats    [--db DB]
    cwdb.py detect   <apk> [--db DB] [--out DIR]
    cwdb.py eval     [--db DB] [--apps PKG ...] [--workers N]

Harvest rounds (tier 1 = stable):
  0  latest stable of every artifact; artifacts with no composables are dropped from later rounds
  1  first and last patch of every stable x.y line
  2  patches in between, only for lines whose first and last patch differ ("real change");
     otherwise they are marked 'inferred' with the shared snapshot (no download)
Tier 2 (rc) and tier 3 (alpha/beta/dev) are listed as 'pending' and processed only with --tier.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import sys
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from cwdblib import db, maven  # noqa: E402

DEFAULT_DB = HERE / "data" / "compose_widgets.sqlite"
SCRATCH = HERE / "scratch"


def find_d8() -> str:
    cands = sorted(glob.glob(os.path.expanduser("~/Library/Android/sdk/build-tools/*/d8")))
    if not cands:
        sys.exit("d8 not found under ~/Library/Android/sdk/build-tools")
    return cands[-1]


# ------------------------------------------------------------------ plan
def cmd_plan(a) -> None:
    t0 = time.time()
    arts = maven.list_artifacts()
    con = db.connect(a.db)
    with con:
        for art in arts:
            aid = db.upsert_artifact(con, art.group, art.name)
            for v in art.versions:
                db.upsert_version(con, aid, v)
        db.set_meta(con, "artifacts_listed_at", time.strftime("%Y-%m-%d %H:%M"))
    # size estimate: HEAD of the latest stable archive per artifact
    latest = {}
    for art in arts:
        st = [v for v in art.versions if v.tier == 1] or art.versions
        if st:
            latest[(art.group, art.name)] = art.urls(st[-1].text)
    def size(urls):
        for u in urls:
            s = maven.head_size(u)
            if s:
                return s
        return None
    with ThreadPoolExecutor(16) as ex:
        sizes = dict(zip(latest, ex.map(size, latest.values())))
    rows = con.execute("SELECT a.grp, a.name, v.tier, count(*) FROM version v JOIN artifact a ON a.id=v.artifact_id "
                       "GROUP BY a.grp, a.name, v.tier").fetchall()
    per = defaultdict(lambda: [0, 0, 0])
    for g, n, t, c in rows:
        per[(g, n)][t - 1] = c
    print(f"{'artifact':62s} {'stable':>6s} {'rc':>4s} {'pre':>5s} {'latestMB':>8s}")
    tot = [0, 0, 0]
    for k in sorted(per):
        s = sizes.get(k)
        print(f"{k[0] + ':' + k[1]:62s} {per[k][0]:6d} {per[k][1]:4d} {per[k][2]:5d} "
              f"{(s or 0) / 1e6:8.2f}")
        for i in range(3):
            tot[i] += per[k][i]
    known = [s for s in sizes.values() if s]
    mean = sum(known) / len(known) if known else 0
    print(f"\n{len(per)} artifacts; versions: stable {tot[0]}, rc {tot[1]}, alpha/beta {tot[2]}")
    print(f"mean latest archive {mean / 1e6:.2f} MB -> transient download if every stable version were "
          f"fetched: ~{tot[0] * mean / 1e9:.1f} GB (rounds 0-2 fetch a subset)  [{time.time() - t0:.0f}s]")


# ------------------------------------------------------------------ harvest
def _artifacts_by_id(con) -> dict[int, maven.Artifact]:
    """Rebuild Artifact objects (for URL resolution) from Maven's group index (cheap, 15 requests)."""
    arts = {(x.group, x.name): x for x in maven.list_artifacts()}
    out = {}
    for aid, g, n in con.execute("SELECT id, grp, name FROM artifact"):
        if (g, n) in arts:
            out[aid] = arts[(g, n)]
    return out


def _run(con, arts, jobs: list[tuple[int, int, str]], a, label: str) -> None:
    """jobs: (version_id, artifact_id, version). Parallel workers, single writer here."""
    if not jobs:
        print(f"[{label}] nothing to do")
        return
    from cwdblib.extract import run_job
    SCRATCH.mkdir(exist_ok=True)
    known = {r[0] for r in con.execute("SELECT jar_sha256 FROM version WHERE status='done'")}
    d8 = find_d8()
    t0 = time.time()
    n = {"done": 0, "dup": 0, "empty": 0, "failed": 0, "skipped": 0}
    print(f"[{label}] {len(jobs)} versions, {a.workers} workers")
    with ProcessPoolExecutor(a.workers) as ex:
        futs = {ex.submit(run_job, {"version_id": vid, "urls": arts[aid].urls(v), "scratch": str(SCRATCH),
                                    "d8": d8, "known_jars": known}): (aid, v) for vid, aid, v in jobs}
        for i, f in enumerate(as_completed(futs), 1):
            r = f.result()
            db.store_result(con, r)
            if r["status"] == "done":
                known.add(r["jar_sha256"])
            n[r["status"]] = n.get(r["status"], 0) + 1
            aid, v = futs[f]
            if r["status"] == "failed" or i % 25 == 0 or i == len(jobs):
                el = time.time() - t0
                print(f"  [{label}] {i}/{len(jobs)} {el:.0f}s eta {el / i * (len(jobs) - i):.0f}s  {n}"
                      + (f"  FAILED {arts[aid].name}@{v}: {r.get('error')}" if r["status"] == "failed" else ""),
                      flush=True)
    left = list(SCRATCH.iterdir())
    print(f"[{label}] finished in {time.time() - t0:.0f}s; scratch entries left: {len(left)}")


def _pending(con, where: str, args=()) -> list[tuple[int, int, str]]:
    return con.execute(f"SELECT v.id, v.artifact_id, v.version FROM version v JOIN artifact a ON a.id=v.artifact_id "
                       f"WHERE v.status='pending' AND {where}", args).fetchall()


def cmd_harvest(a) -> None:
    con = db.connect(a.db)
    if not con.execute("SELECT 1 FROM version LIMIT 1").fetchone():
        sys.exit("empty DB: run `plan` first")
    arts = _artifacts_by_id(con)
    db.set_meta(con, "d8", find_d8())
    con.commit()
    if a.only:                                     # pilot: explicit GROUP:ARTIFACT@VERSION list
        jobs = []
        for spec in a.only:
            ga, v = spec.split("@")
            g, n = ga.split(":")
            row = con.execute("SELECT v.id, v.artifact_id, v.version FROM version v JOIN artifact a ON "
                              "a.id=v.artifact_id WHERE a.grp=? AND a.name=? AND v.version=?", (g, n, v)).fetchone()
            if row:
                jobs.append(row)
            else:
                print("unknown:", spec)
        _run(con, arts, jobs, a, "only")
        return
    if a.tier == 1:
        # round 0: latest stable per artifact whose composable status is unknown
        jobs = []
        for aid, in con.execute("SELECT id FROM artifact WHERE has_composables IS NULL"):
            row = con.execute("SELECT id, artifact_id, version, status FROM version WHERE artifact_id=? AND tier=1 "
                              "ORDER BY major DESC, minor DESC, patch DESC LIMIT 1", (aid,)).fetchone() or \
                  con.execute("SELECT id, artifact_id, version, status FROM version WHERE artifact_id=? "
                              "ORDER BY major DESC, minor DESC, patch DESC, pre DESC, pre_n DESC LIMIT 1",
                              (aid,)).fetchone()
            if row and row[3] == "pending":
                jobs.append(row[:3])
        _run(con, arts, jobs, a, "round0-latest")
        with con:
            for aid, in con.execute("SELECT id FROM artifact WHERE has_composables IS NULL").fetchall():
                st = {s for s, in con.execute("SELECT status FROM version WHERE artifact_id=? AND status NOT IN "
                                              "('pending')", (aid,))}
                if st & {"done", "dup"}:
                    con.execute("UPDATE artifact SET has_composables=1 WHERE id=?", (aid,))
                elif st & {"empty", "skipped"}:
                    con.execute("UPDATE artifact SET has_composables=0 WHERE id=?", (aid,))
        # round 1: endpoints of every stable x.y line
        lines = defaultdict(list)
        for vid, aid, ver, mj, mn, pt, status in con.execute(
                "SELECT v.id, v.artifact_id, v.version, v.major, v.minor, v.patch, v.status FROM version v "
                "JOIN artifact a ON a.id=v.artifact_id WHERE a.has_composables=1 AND v.tier=1"):
            lines[(aid, mj, mn)].append((pt, vid, ver, status))
        jobs = []
        for (aid, _, _), vs in lines.items():
            vs.sort()
            for e in {vs[0], vs[-1]}:
                if e[3] == "pending":
                    jobs.append((e[1], aid, e[2]))
        _run(con, arts, jobs, a, "round1-endpoints")
        # round 2: intermediates where endpoints differ, else inferred
        jobs, inferred = [], 0
        with con:
            for vs in lines.values():
                vs.sort()
                mids = vs[1:-1]
                if not mids:
                    continue
                s0, s1 = (con.execute("SELECT snapshot_id FROM version WHERE id=?", (x[1],)).fetchone()[0]
                          for x in (vs[0], vs[-1]))
                for pt, vid, ver, status in mids:
                    if status != "pending":
                        continue
                    if s0 is not None and s0 == s1:
                        con.execute("UPDATE version SET status='inferred', snapshot_id=?, error=? WHERE id=?",
                                    (s0, f"same snapshot as {vs[0][2]} and {vs[-1][2]}", vid))
                        inferred += 1
                    else:
                        jobs.append((vid, _aid(con, vid), ver))
        print(f"[round2] {inferred} intermediate patches inferred (no real change), {len(jobs)} to process")
        _run(con, arts, jobs, a, "round2-intermediate")
    else:
        _bisect_tier(con, arts, a)
    cmd_stats(a)


def _bisect_tier(con, arts, a) -> None:
    """Pre-release tiers, without downloading versions that change nothing.

    Per line (artifact, x.y.z): the ordered versions of that line up to tier `a.tier` (+ its stable release
    as an anchor). Process the endpoints; for every gap between two processed versions: same snapshot ->
    infer all versions inside, different -> process the midpoint. Repeat until no gap is open."""
    lines = defaultdict(list)
    for vid, aid, ver, mj, mn, pt, pre, pn, tier, status in con.execute(
            "SELECT v.id, v.artifact_id, v.version, v.major, v.minor, v.patch, v.pre, v.pre_n, v.tier, v.status "
            "FROM version v JOIN artifact a ON a.id=v.artifact_id WHERE a.has_composables=1 AND v.tier<=?",
            (a.tier,)):
        lines[(aid, mj, mn, pt)].append((maven.PRE_RANK[pre], pn, vid, ver, status))
    for vs in lines.values():
        vs.sort()
    snap = lambda vid: con.execute("SELECT snapshot_id, status FROM version WHERE id=?", (vid,)).fetchone()  # noqa: E731
    rnd = 0
    while True:
        jobs, inferred = [], 0
        with con:
            for (aid, *_), vs in lines.items():
                pend = [i for i, v in enumerate(vs) if snap(v[2])[1] == "pending"]
                if not pend:
                    continue
                if rnd == 0:
                    for i in {0, len(vs) - 1}:
                        if snap(vs[i][2])[1] == "pending":
                            jobs.append((vs[i][2], aid, vs[i][3]))
                    continue
                done = [i for i, v in enumerate(vs) if snap(v[2])[1] != "pending"]
                for lo, hi in zip(done, done[1:]):
                    if hi - lo < 2:
                        continue
                    s_lo, s_hi = snap(vs[lo][2])[0], snap(vs[hi][2])[0]
                    if s_lo is not None and s_lo == s_hi:
                        for i in range(lo + 1, hi):
                            con.execute("UPDATE version SET status='inferred', snapshot_id=?, error=? WHERE id=?",
                                        (s_lo, f"same snapshot as {vs[lo][3]} and {vs[hi][3]}", vs[i][2]))
                            inferred += 1
                    else:
                        mid = (lo + hi) // 2
                        jobs.append((vs[mid][2], aid, vs[mid][3]))
        print(f"[tier{a.tier} bisect {rnd}] inferred {inferred}, to process {len(jobs)}", flush=True)
        if not jobs and rnd > 0:
            break
        _run(con, arts, jobs, a, f"tier{a.tier}-bisect{rnd}")
        rnd += 1


def _aid(con, vid: int) -> int:
    return con.execute("SELECT artifact_id FROM version WHERE id=?", (vid,)).fetchone()[0]


# ------------------------------------------------------------------ stats
def cmd_stats(a) -> None:
    con = db.connect(a.db)
    q = lambda s, *p: con.execute(s, p).fetchall()  # noqa: E731
    print("versions by tier/status:")
    for t, s, c in q("SELECT tier, status, count(*) FROM version GROUP BY tier, status ORDER BY tier, status"):
        print(f"  tier{t} {s:9s} {c}")
    print("artifacts: with composables", q("SELECT count(*) FROM artifact WHERE has_composables=1")[0][0],
          "| none", q("SELECT count(*) FROM artifact WHERE has_composables=0")[0][0],
          "| unknown", q("SELECT count(*) FROM artifact WHERE has_composables IS NULL")[0][0])
    nf, nk, ns, nm = (q(f"SELECT count(*) FROM {t}")[0][0] for t in ("function", "keyfn", "snapshot", "snapshot_member"))
    print(f"functions {nf}  keyfn {nk}  snapshots {ns}  snapshot_members {nm}")
    if q("SELECT name FROM sqlite_master WHERE name='fp'"):
        nfp, nsf = (q(f"SELECT count(*) FROM {t}")[0][0] for t in ("fp", "snapshot_fp"))
        nkl = q("SELECT count(*) FROM function f WHERE NOT EXISTS (SELECT 1 FROM keyfn k WHERE k.function_id=f.id "
                "AND k.kind IN ('restart','replace'))")[0][0]
        print(f"fingerprints {nfp}  snapshot_fp {nsf}  functions without a first-group key {nkl}")
    nv = q("SELECT count(*) FROM version WHERE status IN ('done','dup','inferred')")[0][0]
    print(f"versions covered {nv} by {ns} distinct snapshots"
          + (f" (dedup ratio {nv / ns:.1f}x)" if ns else ""))
    print("keys:", q("SELECT count(DISTINCT key) FROM keyfn WHERE kind IN ('restart','replace')")[0][0],
          "distinct first-group keys;",
          q("SELECT count(*) FROM (SELECT key FROM keyfn WHERE kind IN ('restart','replace') GROUP BY key "
            "HAVING count(DISTINCT function_id) > 1)")[0][0], "keys shared by >1 function (overloads/collisions)")
    print("basic types:", dict(q("SELECT coalesce(basic_type,'-'), count(*) FROM function GROUP BY 1 ORDER BY 2 DESC")))
    dup = q("SELECT count(*) FROM (SELECT artifact_id, fingerprint FROM snapshot GROUP BY 1,2 HAVING count(*)>1)")[0][0]
    print("duplicate snapshots:", dup, "| scratch entries:", len(list(SCRATCH.iterdir())) if SCRATCH.exists() else 0)
    print(f"db size {Path(a.db).stat().st_size / 1e6:.1f} MB "
          f"(+wal {Path(str(a.db) + '-wal').stat().st_size / 1e6 if Path(str(a.db) + '-wal').exists() else 0:.1f} MB)")
    for vid, art, v, e in q("SELECT v.id, a.name, v.version, v.error FROM version v JOIN artifact a ON "
                            "a.id=v.artifact_id WHERE v.status='failed' LIMIT 10"):
        print("  failed:", art, v, e)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=str(DEFAULT_DB))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    h = sub.add_parser("harvest")
    h.add_argument("--tier", type=int, default=1, choices=[1, 2, 3])
    h.add_argument("--workers", type=int, default=min(8, (os.cpu_count() or 2) - 1))
    h.add_argument("--only", nargs="+")
    sub.add_parser("stats")
    d = sub.add_parser("detect")
    d.add_argument("apk")
    d.add_argument("--out", default=str(HERE / "output"))
    d.add_argument("--fp-names", type=float, default=None, metavar="T",
                   help="also NAME keyless boundaries whose fingerprint score >= T (default: candidates only)")
    e = sub.add_parser("eval")
    e.add_argument("--apps", nargs="+")
    e.add_argument("--workers", type=int, default=4)
    e.add_argument("--out", default=str(HERE / "output" / "eval"))
    e.add_argument("--fp-threshold", type=float, default=None, help="also name keyless boundaries by fingerprint score >= T (default: candidates only)")
    a = ap.parse_args()
    Path(a.db).parent.mkdir(parents=True, exist_ok=True)
    if a.cmd == "plan":
        cmd_plan(a)
    elif a.cmd == "harvest":
        cmd_harvest(a)
    elif a.cmd == "stats":
        cmd_stats(a)
    elif a.cmd == "detect":
        from cwdblib.detect import cmd_detect
        cmd_detect(a)
    elif a.cmd == "eval":
        from cwdblib.evaluate import cmd_eval
        cmd_eval(a)


if __name__ == "__main__":
    main()
