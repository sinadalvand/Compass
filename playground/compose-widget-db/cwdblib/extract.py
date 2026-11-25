"""One harvest job, run in a worker process: AAR -> classes.jar -> d8 -> DEX -> composables + group keys.

The key taken per function must be the one ui-tree's Stage B calls `first_key` on the APK side
(playground/ui-tree/uitree/boundaries.py _classify_one), otherwise lookups miss:
  P2r  the first call on the Composer parameter (uitree.dalvik.first_call_on) is startRestartGroup(const)
  P2p  otherwise, the first call on a Composer type in the method is startReplace(able)Group(const)
Library code is not obfuscated, so the Composer is known by name (no Stage A needed).
Also stored: the sourceInformationMarkerStart key (kind 'marker'), for later inline-layout work.
Everything is done inside a private temp dir that is deleted before returning.
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "ui-tree"))

from loguru import logger  # noqa: E402

logger.remove()

from androguard.core.dex import DEX  # noqa: E402

from uitree.dalvik import composer_param, first_call_on, method_ref, registers  # noqa: E402

from .fingerprint import body_tokens  # noqa: E402
from .types import base_name, basic_type, evidence_of  # noqa: E402

COMPOSER = "Landroidx/compose/runtime/Composer;"
TYPES = {COMPOSER, "Landroidx/compose/runtime/ComposerImpl;"}
REPLACE = {"startReplaceableGroup", "startReplaceGroup"}
MARKER = "sourceInformationMarkerStart"
UA = {"User-Agent": "compose-widget-db/0.1"}
MIN_JAR = 2048          # KMP root artifacts publish a stub AAR with an (almost) empty classes.jar


def _literal(ins):
    for op in ins.get_operands():
        if getattr(op[0], "name", None) == "LITERAL":
            return op[1]
    return None


def _const_before(ins: list, idx: int, reg: int):
    """Value of `reg` at instruction idx, tracked like uitree.roles.collect_call_sites does."""
    consts: dict[int, int] = {}
    for x in ins[:idx]:
        op = x.get_name()
        regs = registers(x)
        if op.startswith("invoke") or not regs or op.startswith(
                ("if-", "iput", "sput", "aput", "return", "throw", "fill-", "monitor")):
            continue
        dst = regs[0]
        consts.pop(dst, None)
        if op.startswith("const") and not op.startswith(("const-string", "const-class", "const-wide")):
            lit = _literal(x)
            if lit is not None:
                consts[dst] = lit
        elif op.startswith("move") and len(regs) > 1 and regs[1] in consts:
            consts[dst] = consts[regs[1]]
    return consts.get(reg)


def _to_int32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= 1 << 31 else v


def method_keys(em) -> list[tuple[str, int]]:
    """[(kind, key)] for one method with a Composer parameter."""
    cp = composer_param(em, TYPES)
    if cp is None:
        return []
    ins = list(em.get_instructions())
    out = []
    fc = first_call_on(em, cp[1])
    first = None
    if fc and fc.ref.name == "startRestartGroup" and fc.const_int_arg:
        v = _const_before(ins, fc.index, registers(ins[fc.index])[1])
        if v is not None:
            first = ("restart", _to_int32(v))
    if first is None:
        for i, x in enumerate(ins):                     # first call on a Composer type, any receiver
            if not x.get_name().startswith("invoke"):
                continue
            ref = method_ref(x)
            if ref is None or ref.cls not in TYPES:
                continue
            if ref.name in REPLACE and ref.proto.startswith("(I)V"):
                regs = registers(x)
                args = regs[1:] if not x.get_name().startswith("invoke-static") else regs
                v = _const_before(ins, i, args[0]) if len(args) == 1 else None
                if v is not None:
                    first = ("replace", _to_int32(v))
            break
    if first:
        out.append(first)
    for i, x in enumerate(ins):                         # sourceInformationMarkerStart(Composer, I, String)
        if x.get_name().startswith("invoke-static"):
            ref = method_ref(x)
            if ref and ref.name == MARKER:
                v = _const_before(ins, i, registers(x)[1]) if len(registers(x)) > 1 else None
                if v is not None:
                    out.append(("marker", _to_int32(v)))
                break
    return out


def extract_dex(dex_bytes: list[bytes]) -> list[dict]:
    """All composables (Composer parameter), with their group keys (may be none: non-restartable) and their
    R8-proof body fingerprint (cwdblib.fingerprint), typed. Evidence is propagated one call level."""
    found: dict[str, dict] = {}
    callees: dict[str, set[str]] = {}
    for b in dex_bytes:
        d = DEX(b)
        for c in d.get_classes():
            cls = c.get_name()
            if not cls.startswith("Landroidx/"):
                continue
            for em in c.get_methods():
                if em.get_code() is None or composer_param(em, TYPES) is None:
                    continue
                keys = method_keys(em)
                toks, called = body_tokens(em, own_keys={k for _, k in keys})
                desc = em.get_descriptor().replace(" ", "")
                full = f"{cls}->{em.get_name()}{desc}"
                calls = set()
                for x in em.get_instructions():
                    if x.get_name().startswith("invoke"):
                        r = method_ref(x)
                        if r:
                            calls.add(r.full)
                callees[full] = calls
                dotted = cls[1:-1].replace("/", ".")
                found[full] = {"cls": cls, "name": em.get_name(), "descriptor": desc,
                               "base_name": base_name(em.get_name()), "fq": f"{dotted}.{em.get_name()}",
                               "keys": keys, "dotted": dotted, "tokens": sorted(toks),
                               "callees": sorted({r for r in called if r.startswith("Landroidx/") and r != full})}
    own = {k: evidence_of(v) for k, v in callees.items()}
    out = []
    for full, f in found.items():
        ev = set(own[full])
        for c in callees[full]:
            ev |= own.get(c, set())
        t, src = basic_type(f.pop("dotted"), f["base_name"], ev)
        f.update(evidence=ev, basic_type=t, type_source=src, is_lambda=t == "lambda")
        out.append(f)
    return out


def _download(url: str, dst: Path) -> tuple[int, str] | None:
    h = hashlib.sha256()
    n = 0
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r, open(dst, "wb") as f:
            while chunk := r.read(1 << 20):
                h.update(chunk)
                f.write(chunk)
                n += len(chunk)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    return n, h.hexdigest()


def _jars(archive: Path, url: str) -> list[bytes]:
    if url.endswith(".jar"):
        return [archive.read_bytes()]
    with zipfile.ZipFile(archive) as z:
        return [z.read(n) for n in z.namelist() if n == "classes.jar" or (n.startswith("libs/") and n.endswith(".jar"))]


def _has_classes(jar: bytes) -> bool:
    with zipfile.ZipFile(io.BytesIO(jar)) as z:
        return any(n.endswith(".class") for n in z.namelist())


def run_job(job: dict) -> dict:
    """job: version_id, urls, scratch, d8, known_jars (set of sha256). Returns a result dict for db.store_result."""
    t0 = time.time()
    res = {"version_id": job["version_id"], "status": "failed", "functions": []}
    work = Path(tempfile.mkdtemp(prefix=f"v{job['version_id']}-", dir=job["scratch"]))
    try:
        for url in job["urls"]:
            arc = work / Path(url).name
            got = _download(url, arc)
            if got is None:
                continue
            jars = [j for j in _jars(arc, url) if len(j) >= MIN_JAR and _has_classes(j)]
            arc.unlink()
            if not jars:
                continue
            res.update(url=url, size=got[0], aar_sha256=got[1],
                       jar_sha256=hashlib.sha256(b"".join(jars)).hexdigest())
            if res["jar_sha256"] in job["known_jars"]:
                res["status"] = "dup"
                return res
            inputs = []
            for i, j in enumerate(jars):
                p = work / f"in{i}.jar"
                p.write_bytes(j)
                inputs.append(str(p))
            out = work / "dex"
            out.mkdir()
            p = subprocess.run([job["d8"], "--release", "--no-desugaring", "--min-api", "26",
                                "--output", str(out), *inputs], capture_output=True, text=True, timeout=600)
            if p.returncode != 0:
                res["error"] = ("d8: " + (p.stderr or p.stdout)[-400:]).strip()
                return res
            dex = [f.read_bytes() for f in sorted(out.glob("*.dex"))]
            res["functions"] = extract_dex(dex)
            res["status"] = "done" if res["functions"] else "empty"
            return res
        res["status"] = "skipped"
        res["error"] = "no archive with classes"
        return res
    except Exception as e:  # noqa: BLE001  (recorded per version, run continues)
        res["error"] = f"{type(e).__name__}: {e}"[:400]
        return res
    finally:
        shutil.rmtree(work, ignore_errors=True)
        res["seconds"] = round(time.time() - t0, 2)
