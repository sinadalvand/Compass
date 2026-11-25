"""SQLite store. One writer (the main process); workers return plain tuples.

Dedup levels:
  function  UNIQUE(cls, name, descriptor)       a function is stored once across all versions
  keyfn     UNIQUE(key, function_id, kind)      a (key -> function) fact is stored once
  snapshot  UNIQUE(artifact_id, fingerprint)    versions whose extraction is identical share one snapshot,
                                                so a version without a real change adds no member rows
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path

SCHEMA_VERSION = "2"   # 2: keyless composables + body fingerprints (fp, snapshot_fp)
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS artifact (
  id INTEGER PRIMARY KEY, grp TEXT NOT NULL, name TEXT NOT NULL,
  has_composables INTEGER,                 -- NULL unknown, 0 none in latest stable, 1 yes
  UNIQUE(grp, name));
CREATE TABLE IF NOT EXISTS version (
  id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL REFERENCES artifact(id),
  version TEXT NOT NULL, major INT, minor INT, patch INT, pre TEXT, pre_n INT, tier INT,
  status TEXT NOT NULL DEFAULT 'pending',  -- pending|done|inferred|dup|empty|skipped|failed
  url TEXT, size INT, aar_sha256 TEXT, jar_sha256 TEXT,
  snapshot_id INTEGER REFERENCES snapshot(id), n_functions INT,
  seconds REAL, error TEXT, processed_at TEXT,
  UNIQUE(artifact_id, version));
CREATE INDEX IF NOT EXISTS version_jar ON version(jar_sha256);
CREATE TABLE IF NOT EXISTS function (
  id INTEGER PRIMARY KEY, cls TEXT NOT NULL, name TEXT NOT NULL, descriptor TEXT NOT NULL,
  base_name TEXT NOT NULL, fq TEXT NOT NULL,          -- 'androidx.compose.material3.TextKt.Text'
  is_lambda INT NOT NULL DEFAULT 0, basic_type TEXT, type_source TEXT, evidence TEXT,
  UNIQUE(cls, name, descriptor));
CREATE INDEX IF NOT EXISTS function_base ON function(base_name);
CREATE TABLE IF NOT EXISTS keyfn (
  id INTEGER PRIMARY KEY, key INTEGER NOT NULL, function_id INTEGER NOT NULL REFERENCES function(id),
  kind TEXT NOT NULL,                      -- restart|replace (first group, = ui-tree first_key) | marker
  UNIQUE(key, function_id, kind));
CREATE INDEX IF NOT EXISTS keyfn_key ON keyfn(key);
CREATE TABLE IF NOT EXISTS snapshot (
  id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL REFERENCES artifact(id),
  fingerprint TEXT NOT NULL, n INT NOT NULL, UNIQUE(artifact_id, fingerprint));
CREATE TABLE IF NOT EXISTS snapshot_member (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id), keyfn_id INTEGER NOT NULL REFERENCES keyfn(id),
  PRIMARY KEY(snapshot_id, keyfn_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS member_keyfn ON snapshot_member(keyfn_id);
CREATE TABLE IF NOT EXISTS fp (
  id INTEGER PRIMARY KEY, function_id INTEGER NOT NULL REFERENCES function(id),
  hash TEXT NOT NULL, tokens TEXT NOT NULL,   -- JSON list (cwdblib.fingerprint: k: s: p: t:)
  callees TEXT NOT NULL,                      -- JSON list of androidx callee refs (-> c:<key> at index time)
  UNIQUE(function_id, hash));
CREATE TABLE IF NOT EXISTS snapshot_fp (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id), fp_id INTEGER NOT NULL REFERENCES fp(id),
  PRIMARY KEY(snapshot_id, fp_id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS snapshot_fp_fp ON snapshot_fp(fp_id);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=60)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.executescript(SCHEMA)
    con.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
    return con


def set_meta(con, k: str, v) -> None:
    con.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (k, v if isinstance(v, str) else json.dumps(v)))


def upsert_artifact(con, grp: str, name: str) -> int:
    con.execute("INSERT OR IGNORE INTO artifact(grp, name) VALUES (?, ?)", (grp, name))
    return con.execute("SELECT id FROM artifact WHERE grp=? AND name=?", (grp, name)).fetchone()[0]


def upsert_version(con, artifact_id: int, v) -> None:
    con.execute("INSERT OR IGNORE INTO version(artifact_id, version, major, minor, patch, pre, pre_n, tier) "
                "VALUES (?,?,?,?,?,?,?,?)", (artifact_id, v.text, v.major, v.minor, v.patch, v.pre, v.pre_n, v.tier))


def _function_id(con, f: dict, cache: dict) -> int:
    k = (f["cls"], f["name"], f["descriptor"])
    if k in cache:
        return cache[k]
    con.execute("INSERT OR IGNORE INTO function(cls, name, descriptor, base_name, fq, is_lambda, basic_type, "
                "type_source, evidence) VALUES (?,?,?,?,?,?,?,?,?)",
                (*k, f["base_name"], f["fq"], int(f["is_lambda"]), f["basic_type"], f["type_source"],
                 json.dumps(sorted(f["evidence"])) if f["evidence"] else None))
    fid = con.execute("SELECT id FROM function WHERE cls=? AND name=? AND descriptor=?", k).fetchone()[0]
    cache[k] = fid
    return fid


def store_result(con, r: dict) -> None:
    """Write one worker result (one artifact version) in a single transaction."""
    vid = r["version_id"]
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    with con:
        if r["status"] not in ("done",):
            snap = None
            if r["status"] == "dup":                   # identical classes.jar seen before: reuse its snapshot
                row = con.execute("SELECT snapshot_id, n_functions FROM version WHERE jar_sha256=? AND "
                                  "status='done' LIMIT 1", (r["jar_sha256"],)).fetchone()
                snap = row
            con.execute("UPDATE version SET status=?, url=?, size=?, aar_sha256=?, jar_sha256=?, seconds=?, "
                        "error=?, processed_at=?, snapshot_id=?, n_functions=? WHERE id=?",
                        (r["status"], r.get("url"), r.get("size"), r.get("aar_sha256"), r.get("jar_sha256"),
                         r.get("seconds"), r.get("error"), now, snap[0] if snap else None,
                         snap[1] if snap else (0 if r["status"] == "empty" else None), vid))
            return
        aid = con.execute("SELECT artifact_id FROM version WHERE id=?", (vid,)).fetchone()[0]
        cache: dict = {}
        kf_ids, fp_ids = set(), set()
        for f in r["functions"]:
            fid = _function_id(con, f, cache)
            for kind, key in f["keys"]:
                con.execute("INSERT OR IGNORE INTO keyfn(key, function_id, kind) VALUES (?,?,?)", (key, fid, kind))
                kf_ids.add(con.execute("SELECT id FROM keyfn WHERE key=? AND function_id=? AND kind=?",
                                       (key, fid, kind)).fetchone()[0])
            body = json.dumps([f.get("tokens", []), f.get("callees", [])])
            h = hashlib.sha1(body.encode()).hexdigest()
            con.execute("INSERT OR IGNORE INTO fp(function_id, hash, tokens, callees) VALUES (?,?,?,?)",
                        (fid, h, json.dumps(f.get("tokens", [])), json.dumps(f.get("callees", []))))
            fp_ids.add(con.execute("SELECT id FROM fp WHERE function_id=? AND hash=?", (fid, h)).fetchone()[0])
        fp = hashlib.sha256((",".join(map(str, sorted(kf_ids))) + "|" +
                             ",".join(map(str, sorted(fp_ids)))).encode()).hexdigest()
        row = con.execute("SELECT id FROM snapshot WHERE artifact_id=? AND fingerprint=?", (aid, fp)).fetchone()
        if row:
            sid = row[0]
        else:
            sid = con.execute("INSERT INTO snapshot(artifact_id, fingerprint, n) VALUES (?,?,?)",
                              (aid, fp, len(kf_ids))).lastrowid
            con.executemany("INSERT INTO snapshot_member VALUES (?,?)", [(sid, k) for k in kf_ids])
            con.executemany("INSERT INTO snapshot_fp VALUES (?,?)", [(sid, k) for k in fp_ids])
        con.execute("UPDATE version SET status='done', url=?, size=?, aar_sha256=?, jar_sha256=?, seconds=?, "
                    "error=NULL, processed_at=?, snapshot_id=?, n_functions=? WHERE id=?",
                    (r["url"], r["size"], r["aar_sha256"], r["jar_sha256"], r["seconds"], now, sid,
                     len(r["functions"]), vid))
