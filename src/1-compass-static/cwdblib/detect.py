"""Detect official Compose widgets in an APK: ui-tree boundaries + first_key -> DB, version-aware.

APK side reuses playground/ui-tree (load_apk, resolve_composer, classify): every composable boundary
with a `first_key` (P2r restart key / P2p replace key) is looked up in the DB. Candidates are ranked
by the APK's own androidx versions (META-INF/<group>_<artifact>.version, or a compose-bom from the
app's source as fallback). Call sites = calls into a named boundary from a method that is not itself
a named library function.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import sys
import time
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # 1-compass-static: the vendored uitree/ next to this package

from uitree.boundaries import classify, method_id  # noqa: E402
from uitree.composer import resolve_composer  # noqa: E402
from uitree.loader import load_apk  # noqa: E402
from uitree.patterns import load_family  # noqa: E402

from . import maven  # noqa: E402
from .fingerprint import body_tokens  # noqa: E402

GOOD = ("done", "dup", "inferred")
INTERNAL_LAMBDA = "internal_lambda"


def apk_versions(apk: str) -> dict[str, str]:
    """{'androidx.compose.foundation:foundation': '1.11.2', ...} from META-INF/*.version."""
    out = {}
    with zipfile.ZipFile(apk) as z:
        for n in z.namelist():
            m = re.match(r"META-INF/(androidx\.[\w.]+)_([\w.-]+)\.version$", n)
            if m:
                out[f"{m[1]}:{m[2]}"] = z.read(n).decode().strip()
    return out


def source_bom_versions(source_dir: Path) -> dict[str, str]:
    """Fallback: compose-bom version from the app's gradle files -> artifact versions from the BOM POM."""
    for f in list(source_dir.glob("gradle/*.toml")) + list(source_dir.glob("**/build.gradle*"))[:50]:
        try:
            t = f.read_text(errors="replace")
        except OSError:
            continue
        m = re.search(r'compose[-_]?bom\s*=\s*"(\d{4}\.\d{2}\.\d{2}[\w-]*)"', t) or \
            re.search(r'compose-bom:(\d{4}\.\d{2}\.\d{2}[\w-]*)', t)
        if m:
            try:
                return maven.bom_versions(m[1])
            except Exception:  # noqa: BLE001
                return {}
    return {}


def vkey(v: str):
    p = maven.parse_version(v)
    return p.order if p else (0,)


class KeyIndex:
    """key -> candidates [{function..., artifact, versions:set}] (first-group keys only)."""

    def __init__(self, db_path: str):
        con = sqlite3.connect(db_path)
        cand: dict[tuple[int, str, int], dict] = {}
        q = ("SELECT k.key, k.kind, f.id, f.cls, f.name, f.base_name, f.fq, f.basic_type, f.type_source, "
             "a.grp, a.name, v.version FROM keyfn k JOIN function f ON f.id=k.function_id "
             "JOIN snapshot_member sm ON sm.keyfn_id=k.id JOIN version v ON v.snapshot_id=sm.snapshot_id "
             "JOIN artifact a ON a.id=v.artifact_id WHERE k.kind!='marker' AND v.status IN ('done','dup','inferred')")
        for key, kind, fid, cls, name, base, fq, bt, ts, grp, art, ver in con.execute(q):
            c = cand.get((key, kind, fid))
            if c is None:
                c = cand[(key, kind, fid)] = {"key": key, "kind": kind, "function_id": fid, "cls": cls, "name": name,
                                              "base_name": base, "fq": fq, "basic_type": bt, "type_source": ts,
                                              "artifact": f"{grp}:{art}", "versions": set()}
            c["versions"].add(ver)
        self.by_key: dict[int, list[dict]] = defaultdict(list)
        for (key, _, _), c in cand.items():
            self.by_key[key].append(c)
        self.harvested = defaultdict(set)              # artifact -> versions covered
        for grp, art, ver in con.execute("SELECT a.grp, a.name, v.version FROM version v JOIN artifact a ON "
                                         "a.id=v.artifact_id WHERE v.status IN ('done','dup','inferred')"):
            self.harvested[f"{grp}:{art}"].add(ver)

    def resolve(self, key: int, kind: str | None, versions: dict[str, str]) -> dict | None:
        cands = self.by_key.get(key)
        if not cands:
            return None
        same_kind = [c for c in cands if c["kind"] == kind] or cands
        def score(c):
            av = versions.get(c["artifact"])
            if av is not None and av in c["versions"]:
                return (3, 0)
            if av is not None:          # artifact present in the APK, other version: prefer the nearest
                near = min(abs(_vnum(av) - _vnum(v)) for v in c["versions"])
                return (2, -near)
            return (1, 0)
        ranked = sorted(same_kind, key=score, reverse=True)
        best = ranked[0]
        top = [c for c in ranked if score(c)[0] == score(best)[0]]
        names = {c["base_name"] for c in top}
        conf = {3: "exact_version", 2: "artifact_present", 1: "key_only"}[score(best)[0]]
        out = {**{k: best[k] for k in ("cls", "name", "base_name", "fq", "basic_type", "type_source", "artifact")},
               "kind": best["kind"], "confidence": conf, "ambiguous": len(names) > 1,
               "alternatives": sorted(names - {best["base_name"]}),
               "apk_version": versions.get(best["artifact"])}
        # a lambda body inside a library composable (e.g. TextFieldCursorKt.cursor$lambda$0) is not a widget,
        # and R8 often inlines it into the lambda class's invoke(): name it for what it is
        return _lambda_rename(out)


FP_THRESHOLD = None     # fingerprint matches are candidates only by default: on the dev apps
                        # they were 65-76 % correct at every threshold 0.3-0.9 (report #35); --fp-names T enables
STRONG_DF = 20          # a token shared by at most this many library functions is "rare" (needed for a match)


def _lambda_rename(out: dict) -> dict:
    if out.get("basic_type") == "lambda":
        out.update(base_name=INTERNAL_LAMBDA, basic_type=INTERNAL_LAMBDA, lambda_of=out["fq"])
    return out


class FingerprintIndex:
    """Body fingerprints of library composables (cwdblib.fingerprint) for boundaries without a group key."""

    def __init__(self, db_path: str):
        self.con = sqlite3.connect(db_path)
        con = self.con
        if not con.execute("SELECT name FROM sqlite_master WHERE name='fp'").fetchone():
            self.fps = {}
            return
        keys_of: dict[str, set[int]] = defaultdict(set)      # "Lcls;->name(desc)" -> first-group keys
        for cls, name, desc, key in con.execute(
                "SELECT f.cls, f.name, f.descriptor, k.key FROM keyfn k JOIN function f ON f.id=k.function_id "
                "WHERE k.kind IN ('restart','replace')"):
            keys_of[f"{cls}->{name}{desc}"].add(key)
        art_of = dict(con.execute("SELECT sf.fp_id, a.grp || ':' || a.name FROM snapshot_fp sf JOIN snapshot s ON "
                                  "s.id=sf.snapshot_id JOIN artifact a ON a.id=s.artifact_id GROUP BY sf.fp_id"))
        self.fps: dict[int, dict] = {}
        fn_tokens: dict[int, set[str]] = defaultdict(set)
        for fid, func_id, toks, callees, cls, name, base, fq, bt, ts in con.execute(
                "SELECT fp.id, fp.function_id, fp.tokens, fp.callees, f.cls, f.name, f.base_name, f.fq, f.basic_type, "
                "f.type_source FROM fp JOIN function f ON f.id=fp.function_id"):
            t = set(json.loads(toks)) | {f"c:{k}" for c in json.loads(callees) for k in keys_of.get(c, ())}
            self.fps[fid] = {"tokens": t, "function_id": func_id, "cls": cls, "name": name, "base_name": base,
                             "fq": fq, "basic_type": bt, "type_source": ts, "artifact": art_of.get(fid)}
            fn_tokens[func_id] |= t
        df = Counter(t for ts_ in fn_tokens.values() for t in ts_)
        n = max(len(fn_tokens), 1)
        self.idf = {t: math.log(n / c) + 0.1 for t, c in df.items()}
        self.df = df
        self.inv: dict[str, list[int]] = defaultdict(list)
        for fid, f in self.fps.items():
            for t in f["tokens"]:
                if self._strong(t):
                    self.inv[t].append(fid)
        self._allowed_cache: dict[tuple, set[int]] = {}

    def _strong(self, t: str) -> bool:
        return t[0] in "kcsp" and self.df.get(t, 0) <= STRONG_DF

    def allowed(self, versions: dict[str, str]) -> dict[str, set[int]]:
        """artifact -> fp ids present in the APK's version of that artifact."""
        key = tuple(sorted(versions.items()))
        if key not in self._allowed_cache:
            out: dict[str, set[int]] = defaultdict(set)
            for art, ver in versions.items():
                g, _, a = art.partition(":")
                for (fp_id,) in self.con.execute(
                        "SELECT sf.fp_id FROM version v JOIN artifact x ON x.id=v.artifact_id JOIN snapshot_fp sf "
                        "ON sf.snapshot_id=v.snapshot_id WHERE x.grp=? AND x.name=? AND v.version=?", (g, a, ver)):
                    out[art].add(fp_id)
            self._allowed_cache[key] = out
        return self._allowed_cache[key]

    def match(self, tokens: set[str], versions: dict[str, str]) -> dict | None:
        if not self.fps:
            return None
        cands = {fid for t in tokens if t in self.inv for fid in self.inv[t]}
        if not cands:
            return None
        allowed = self.allowed(versions)
        best: list[tuple[float, int]] = []
        for fid in cands:
            f = self.fps[fid]
            common = tokens & f["tokens"]
            if not any(self._strong(t) for t in common):
                continue
            w = lambda ts: sum(self.idf.get(t, 1.0) for t in ts)  # noqa: E731
            s = w(common) / w(tokens | f["tokens"])
            art = f["artifact"]
            if art in versions:
                s *= 1.0 if fid in allowed.get(art, ()) else 0.9   # prefer the APK's own version
            best.append((s, fid))
        if not best:
            return None
        best.sort(reverse=True)
        s, fid = best[0]
        f = self.fps[fid]
        runner = next((x for x in best[1:] if self.fps[x[1]]["base_name"] != f["base_name"]), None)
        return {**{k: f[k] for k in ("cls", "name", "base_name", "fq", "basic_type", "type_source", "artifact")},
                "score": round(s, 3), "margin": round(s - (runner[0] if runner else 0.0), 3),
                "runner_up": self.fps[runner[1]]["base_name"] if runner else None,
                "common_strong": sorted(t for t in tokens & f["tokens"] if self._strong(t))[:6]}


def _vnum(v: str) -> float:
    p = maven.parse_version(v)
    return p.major * 10000 + p.minor * 100 + p.patch + (p.pre_n / 1000 if p.pre else 0.999) if p else 0


def name_boundaries(dx, bnds, versions: dict[str, str], idx: KeyIndex, fpi: FingerprintIndex | None = None,
                    fp_threshold: float | None = FP_THRESHOLD) -> tuple[dict[str, dict], list[dict]]:
    """{boundary method: name record} by group key, then by body fingerprint for boundaries without a key.
    Shared by `cwdb.py detect/eval` and `ui-tree/ui_tree.py --cwdb`. Returns (named, fingerprint candidates)."""
    named: dict[str, dict] = {}
    for b in bnds:
        if b.first_key is None:
            continue
        ev = " ".join(b.evidence)
        kind = "restart" if "P2r" in ev else "replace" if "P2p" in ev else None
        r = idx.resolve(b.first_key, kind, versions)
        if r:
            named[b.method] = {"method": b.method, "boundary": b.cls, "key": b.first_key, "named_by": "key", **r}
    # boundaries without a group key (non-restartable: Surface, rememberSaveable, ...): body fingerprint
    fp_scored = []
    if fpi is not None and fpi.fps:
        ems = {method_id(m): m.get_method() for m in dx.get_methods() if not m.is_external()}
        key_of = {b.method: b.first_key for b in bnds if b.first_key is not None}
        for b in bnds:
            if b.first_key is not None or b.method in named or b.method not in ems:
                continue
            toks, called = body_tokens(ems[b.method])
            toks |= {f"c:{key_of[c]}" for c in called if c in key_of}
            m = fpi.match(toks, versions)
            if m is None:
                continue
            fp_scored.append({"method": b.method, **m})
            if fp_threshold is not None and m["score"] >= fp_threshold:
                named[b.method] = _lambda_rename({"method": b.method, "boundary": b.cls, "key": None,
                                                  "named_by": "fingerprint", "kind": "fingerprint",
                                                  "confidence": "fingerprint", "ambiguous": m["margin"] < 0.05,
                                                  "alternatives": [m["runner_up"]] if m["runner_up"] else [],
                                                  "apk_version": versions.get(m["artifact"]),
                                                  **{k: m[k] for k in ("cls", "name", "base_name", "fq", "basic_type",
                                                                       "type_source", "artifact", "score",
                                                                       "common_strong")}})
    return named, fp_scored


def detect(apk: str, idx: KeyIndex, versions_override: dict[str, str] | None = None,
           fpi: FingerprintIndex | None = None, fp_threshold: float | None = FP_THRESHOLD) -> tuple[dict, dict]:
    """Returns (result json, context for evaluation: dx, boundaries, named, fp_scored)."""
    t0 = time.time()
    loaded = load_apk(apk)
    fam = load_family("F5")
    res = resolve_composer(loaded.dx, fam)
    bnds = classify(loaded.dx, res, fam)
    versions = apk_versions(apk)
    vsrc = "META-INF"
    if not any(k.startswith("androidx.compose") for k in versions) and versions_override:
        versions = {**versions, **versions_override}
        vsrc = "compose-bom (source)"
    named, fp_scored = name_boundaries(loaded.dx, bnds, versions, idx, fpi, fp_threshold)
    # call sites into named functions from methods that are not themselves named library functions
    sites = []
    for m in loaded.dx.get_methods():
        if m.is_external():
            continue
        caller = method_id(m)
        if caller in named:
            continue
        for _, t, off in m.get_xref_to():
            if t.is_external():
                continue
            tid = method_id(t)
            if tid in named:
                n = named[tid]
                sites.append({"caller": caller, "offset": off, "callee": tid, "name": n["base_name"],
                              "fq": n["fq"], "basic_type": n["basic_type"], "confidence": n["confidence"]})
    out = {
        "apk": Path(apk).name, "package": loaded.package, "versions_source": vsrc,
        "compose_versions": {k: v for k, v in sorted(versions.items()) if "compose" in k},
        "boundaries": len(bnds), "boundaries_with_key": sum(b.first_key is not None for b in bnds),
        "named_functions": len(named), "call_sites": len(sites),
        "named_by": dict(Counter(n["named_by"] for n in named.values())),
        "by_confidence": dict(Counter(n["confidence"] for n in named.values())),
        "ambiguous": sum(n["ambiguous"] for n in named.values()),
        "call_sites_by_type": dict(Counter(s["basic_type"] or "-" for s in sites).most_common()),
        "seconds": round(time.time() - t0, 1),
        "fp_threshold": fp_threshold,
        "fp_candidates_count": len(fp_scored),
        "named": sorted(named.values(), key=lambda n: n["method"]),
        "fp_candidates": fp_scored,   # keyless boundaries: best fingerprint match (a guess, not a name)
        "sites": sites,
    }
    return out, {"dx": loaded.dx, "boundaries": bnds, "named": named, "versions": versions, "package": loaded.package,
                 "composer_types": set(res.types or ()), "fp_scored": fp_scored}


def cmd_detect(a) -> None:
    idx = KeyIndex(a.db)
    out, _ = detect(a.apk, idx, fpi=FingerprintIndex(a.db), fp_threshold=getattr(a, "fp_names", None))
    od = Path(a.out)
    od.mkdir(parents=True, exist_ok=True)
    p = od / (Path(a.apk).stem + ".widgets.json")
    p.write_text(json.dumps(out, indent=1, default=sorted))
    print(json.dumps({k: v for k, v in out.items() if k not in ("named", "sites", "fp_candidates")}, indent=1))
    print("->", p)
