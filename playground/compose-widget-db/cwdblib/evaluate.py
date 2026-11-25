"""Accuracy on R8-full builds, ground truth from the same build's mapping.txt (never used to detect).

Per app:
  GT       every DEX method whose retraced outer frame is an androidx composable (frame takes a Composer)
           in the harvested packages. `GT main` drops lambda bodies (`$lambda`, inner classes).
  precision  named DEX method -> retraced outer (class, base name) == DB (class, base name)  [strict]
             or base name only [name]
  recall     GT main methods named correctly; misses split by cause
  call sites app method -> GT main method; found if the callee is named correctly
  baseline   keycat.json on the same boundaries (target app's own builds excluded, as ui-tree does)
"""
from __future__ import annotations

import csv
import glob
import importlib.util
import json
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]                                   # repo root
APKS = ROOT / "temp" / "apks"
SOURCES = ROOT / "temp" / "sources"

DEFAULT_APPS = ["dev.sina.toyapp", "com.ivy.wallet", "com.vishal2376.snaptick",
                "com.kaajjo.libresudoku", "com.google.samples.apps.nowinandroid",
                "com.mhss.app.mybrain", "com.jerboa", "com.example.jetnews", "com.xinto.mauth", "org.breezyweather"]
SCOPE = ("androidx.compose.", "androidx.activity.compose.", "androidx.navigation.compose.",
         "androidx.navigation.fragment.compose.", "androidx.navigation3.", "androidx.lifecycle.compose.",
         "androidx.lifecycle.viewmodel.compose.", "androidx.paging.compose.", "androidx.hilt.navigation.compose.",
         "androidx.hilt.lifecycle.viewmodel.compose.", "androidx.constraintlayout.compose.",
         "androidx.navigationevent.compose.")
NOT_APP = ("androidx.", "android.", "kotlin.", "kotlinx.", "java.", "javax.", "com.google.", "dalvik.", "okhttp3.",
           "okio.", "coil", "io.ktor.", "org.jetbrains.", "org.intellij.", "dagger.", "hilt_aggregated_deps.")


def _mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _source_dir(pkg: str) -> Path | None:
    with open(APKS / "index.csv") as f:
        for row in csv.DictReader(f):
            if row["package_folder"] == pkg and row["variant"] == "release-R8full":
                d = SOURCES / row["app"]
                return d if d.exists() else None
    return None


def _is_main(cls: str, name: str) -> bool:
    return "$" not in cls and "$lambda" not in name and not name.startswith("lambda")


def eval_app(pkg: str, db_path: str, fp_threshold: float | None = None) -> dict:
    t0 = time.time()
    sys.path.insert(0, str(HERE.parent))
    from cwdblib.detect import FP_THRESHOLD, FingerprintIndex, KeyIndex, apk_versions, detect, source_bom_versions
    fp_threshold = FP_THRESHOLD if fp_threshold is None else fp_threshold
    from cwdblib.types import base_name, basic_type
    from uitree.boundaries import method_id
    ck = _mod(ROOT / "playground" / "ui-tree-check" / "check_r8.py", "check_r8")
    ut = _mod(ROOT / "playground" / "ui-tree" / "ui_tree.py", "ui_tree_mod")

    base = APKS / pkg / "release-R8full"
    apk = glob.glob(str(base / "*-release-R8full.apk"))[0]
    mapping = glob.glob(str(base / "*-mapping.txt"))[0]
    override = None
    vfiles = apk_versions(apk)
    if not any(k.startswith("androidx.compose") for k in vfiles):
        src = _source_dir(pkg)
        override = source_bom_versions(src) if src else None
    idx = KeyIndex(db_path)
    out, ctx = detect(apk, idx, override, fpi=FingerprintIndex(db_path), fp_threshold=fp_threshold)
    dx, bnds, named, versions = ctx["dx"], ctx["boundaries"], ctx["named"], ctx["versions"]
    t_detect = time.time() - t0
    mp = ck.Mapping(mapping)

    # ---- retrace every DEX method once
    outer_of: dict[str, set[tuple[str, str]]] = {}
    gt: dict[str, set[tuple[str, str]]] = {}
    app_methods = set()
    internal = []
    for m in dx.get_methods():
        if m.is_external():
            continue
        mid = method_id(m)
        internal.append(m)
        stacks = mp.retrace(mid)
        outers = {(st[-1]["cls"], base_name(st[-1]["name"])) for st in stacks}
        outer_of[mid] = outers
        if outers and all(not c.startswith(NOT_APP) for c, _ in outers):
            app_methods.add(mid)
        lib = {(st[-1]["cls"], base_name(st[-1]["name"])) for st in stacks
               if st[-1]["cls"].startswith(SCOPE) and any(ck.COMPOSER in p for p in st[-1]["params"])}
        if lib:
            gt[mid] = lib
    gt_main = {mid: o for mid, o in gt.items() if any(_is_main(c, n) for c, n in o)}

    # ---- precision
    def verdict(mid: str, cls_dotted: str, base: str) -> str:
        outers = outer_of.get(mid) or set()
        if not outers:
            return "unresolved"
        if (cls_dotted, base) in outers:
            return "correct"
        if base in {b for _, b in outers}:
            return "correct_name"
        frames = ck.frames_of(mp.retrace(mid))
        if base in {base_name(f["name"]) for f in frames}:
            return "inlined"
        if all(not c.startswith("androidx.") for c, _ in outers):
            return "wrong_app_code"
        return "wrong"
    def lambda_verdict(mid: str, n: dict) -> str:
        """`internal_lambda` claims: this method is a lambda body inside an androidx library."""
        outers = outer_of.get(mid) or set()
        if not outers:
            return "unresolved"
        if all(c.startswith("androidx.") and ("$" in c or "$lambda" in b or b == "invoke" or b.startswith("lambda"))
               for c, b in outers):
            return "correct_internal_lambda"
        orig = base_name(n["lambda_of"].rsplit(".", 1)[1])
        if orig in {base_name(f["name"]) for f in ck.frames_of(mp.retrace(mid))}:
            return "correct_internal_lambda"
        return "wrong_app_code" if all(not c.startswith("androidx.") for c, _ in outers) else "wrong"

    prec = Counter()
    prec_by = defaultdict(Counter)
    wrong_examples = []
    not_correct = []                                   # every named method that is not correct_*
    for mid, n in named.items():
        v = (lambda_verdict(mid, n) if n["base_name"] == "internal_lambda"
             else verdict(mid, n["cls"][1:-1].replace("/", "."), n["base_name"]))
        prec[v] += 1
        prec_by[n.get("named_by", "key")][v] += 1
        if v.startswith("wrong") and len(wrong_examples) < 15:
            wrong_examples.append({"method": mid, "named": n["fq"], "key": n["key"], "confidence": n["confidence"],
                                   "truth": sorted(f"{c}.{b}" for c, b in outer_of[mid])[:3]})
        if not v.startswith("correct"):
            frames = ck.frames_of(mp.retrace(mid))
            not_correct.append({"verdict": v, "method": mid, "boundary": n["boundary"], "kind": n["kind"],
                                "named": n["fq"], "named_base": n["base_name"], "named_type": n["basic_type"],
                                "confidence": n["confidence"],
                                "truth_outer": sorted(f"{c}.{b}" for c, b in outer_of[mid])[:3],
                                "truth_frames": [f"{f['cls']}.{base_name(f['name'])}" for f in frames][:8]})

    # every fingerprint candidate (named or below the threshold) with its verdict: for threshold tuning
    fp_scored = []
    for e in ctx["fp_scored"]:
        n = dict(e)
        if e.get("basic_type") == "lambda":
            n.update(base_name="internal_lambda", lambda_of=e["fq"])
        v = (lambda_verdict(e["method"], n) if n["base_name"] == "internal_lambda"
             else verdict(e["method"], e["cls"][1:-1].replace("/", "."), n["base_name"]))
        fp_scored.append({"method": e["method"], "name": n["base_name"], "fq": e["fq"], "score": e["score"],
                          "margin": e["margin"], "verdict": v, "in_gt_main": e["method"] in gt_main,
                          "truth": sorted(f"{c}.{b}" for c, b in outer_of.get(e["method"], ()))[:2]})

    # ---- recall with miss causes
    bmap = {b.method: b for b in bnds}
    cls_artifact = {}
    for cands in idx.by_key.values():
        for c in cands:
            cls_artifact.setdefault(c["cls"][1:-1].replace("/", "."), c["artifact"])

    def miss_cause(mid: str, outers) -> str:
        b = bmap.get(mid)
        if b is None:
            return "not_a_boundary"
        if b.first_key is None:
            return "boundary_without_key"
        if b.first_key not in idx.by_key:
            art = next((cls_artifact[c] for c, _ in outers if c in cls_artifact), None)
            if art is None:
                return "key_not_in_db (class unknown to db)"
            av = versions.get(art)
            if av is None:
                return "key_not_in_db (apk version unknown)"
            if av not in idx.harvested.get(art, set()):
                return "key_not_in_db (apk version not harvested)"
            return "key_not_in_db (apk version harvested)"
        return "named_wrong"
    from uitree.dalvik import composer_param, parse_params
    ctypes = ctx["composer_types"]
    ems = {method_id(m): m.get_method() for m in internal}

    def shape(mid: str) -> str:
        """Why ui-tree did not see a boundary: Composer parameter missing / moved by R8 / standard."""
        em = ems.get(mid)
        if em is None or em.get_code() is None:
            return "no code"
        ps = parse_params(em.get_descriptor())
        if not any(p in ctypes for p in ps):
            return "no Composer parameter"
        if composer_param(em, ctypes) is None:
            return "Composer parameter moved (R8 reordered/removed $changed)"
        return "standard Composer parameter"
    rec = Counter()
    by_type = defaultdict(Counter)
    misses = []
    for mid, outers in gt_main.items():
        n = named.get(mid)
        ok = n is not None and n["base_name"] in {b for _, b in outers}
        c, b0 = sorted(outers)[0]
        t = basic_type(c, b0, set())[0] or "-"
        by_type[t]["gt"] += 1
        if ok:
            rec["found"] += 1
            by_type[t]["found"] += 1
        else:
            cause = miss_cause(mid, outers)
            rec[cause] += 1
            b = bmap.get(mid)
            misses.append({"method": mid, "truth": [f"{x}.{y}" for x, y in sorted(outers)][:3],
                           "truth_base": b0, "type": t, "cause": cause,
                           "detail": shape(mid) if cause == "not_a_boundary" else (b.cls if b else None),
                           "evidence": (b.evidence[:4] if b else None)})

    # ---- call sites (app code -> library composable)
    cs = Counter()
    for m in internal:
        caller = method_id(m)
        if caller not in app_methods:
            continue
        for _, t, _ in m.get_xref_to():
            if t.is_external():
                continue
            tid = method_id(t)
            if tid not in gt_main:
                continue
            cs["gt"] += 1
            n = named.get(tid)
            if n is not None and n["base_name"] in {b for _, b in gt_main[tid]}:
                cs["found"] += 1

    # ---- keycat baseline on the same boundaries
    kc, kinfo = ut.catalogue(ctx["package"])
    kc_named = {}
    for b in bnds:
        if b.first_key is not None and str(b.first_key) in kc:
            e = kc[str(b.first_key)]
            kc_named[b.method] = (e["cls"][1:-1].replace("/", "."), e["name"])
    kprec = Counter(verdict(mid, c, n) for mid, (c, n) in kc_named.items())
    krec = sum(1 for mid, o in gt_main.items() if mid in kc_named and kc_named[mid][1] in {b for _, b in o})

    res = {
        "package": pkg, "apk": Path(apk).name, "versions_source": out["versions_source"],
        "compose_versions": {k: v for k, v in out["compose_versions"].items()
                             if k.split(":")[1] in ("foundation", "ui", "material3", "material", "runtime")},
        "boundaries": out["boundaries"], "boundaries_with_key": out["boundaries_with_key"],
        "named": len(named), "by_confidence": out["by_confidence"], "ambiguous": out["ambiguous"],
        "precision": dict(prec), "precision_by_source": {k: dict(v) for k, v in prec_by.items()},
        "fp_threshold": fp_threshold, "fp_scored": fp_scored, "gt_library_composables": len(gt), "gt_main": len(gt_main),
        "recall": dict(rec), "recall_by_type": {t: dict(c) for t, c in sorted(by_type.items())},
        "call_sites": dict(cs), "call_sites_by_type": out["call_sites_by_type"],
        "keycat": {"named": len(kc_named), "precision": dict(kprec), "recall_found": krec,
                   "excluded_same_app": kinfo["excluded_same_app"]},
        "wrong_examples": wrong_examples,
        "not_correct": not_correct,
        "misses": misses,
        "seconds": {"detect": round(t_detect, 1), "total": round(time.time() - t0, 1)},
    }
    return res


def _pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f} %" if b else "–"


def cmd_eval(a) -> None:
    apps = a.apps or DEFAULT_APPS
    od = Path(a.out)
    od.mkdir(parents=True, exist_ok=True)
    results = []
    with ProcessPoolExecutor(a.workers) as ex:
        futs = {ex.submit(eval_app, p, a.db, getattr(a, "fp_threshold", None)): p for p in apps}
        for f in as_completed(futs):
            p = futs[f]
            try:
                r = f.result()
            except Exception as e:  # noqa: BLE001
                print(f"FAILED {p}: {type(e).__name__}: {e}", flush=True)
                results.append({"package": p, "error": f"{type(e).__name__}: {e}"})
                continue
            (od / f"{p}.eval.json").write_text(json.dumps(r, indent=1))
            pr = r["precision"]
            print(f"{p}: named {r['named']}, correct {pr.get('correct', 0) + pr.get('correct_name', 0)}, "
                  f"recall {r['recall'].get('found', 0)}/{r['gt_main']}  [{r['seconds']['total']}s]", flush=True)
            results.append(r)
    write_summary(results, od / "summary.md")
    print("->", od / "summary.md")


def write_summary(results: list[dict], path: Path) -> None:
    ok = [r for r in sorted(results, key=lambda r: r["package"]) if "error" not in r]
    L = ["# compose-widget-db: accuracy on R8-full builds", "",
         "Ground truth: each build's own `mapping.txt` (retraced outer frame = androidx composable taking a "
         "Composer, in the harvested packages). `main` = without lambda bodies. Precision counts a name as correct "
         "when class and base name match (`strict`) or the base name matches (`name`). keycat = the old "
         "catalogue on the same ui-tree boundaries.", "",
         "`DB recall` = recall over GT main methods that ui-tree found as a boundary with a key (isolates the "
         "database from APK-side boundary detection).", "",
         "| app | versions (foundation / m3) | named | precision strict | precision name | GT main | recall | "
         "DB recall | call-site recall | keycat named | keycat precision | keycat recall |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    T = Counter()
    for r in ok:
        p = r["precision"]
        cv = r["compose_versions"]
        fv = cv.get("androidx.compose.foundation:foundation", "?")
        mv = cv.get("androidx.compose.material3:material3", "–")
        corr_s = p.get("correct", 0) + p.get("correct_internal_lambda", 0)
        corr_n = sum(v for k, v in p.items() if k.startswith("correct"))
        found = r["recall"].get("found", 0)
        kp = r["keycat"]["precision"]
        kcorr = kp.get("correct", 0) + kp.get("correct_name", 0)
        keyed = r["gt_main"] - r["recall"].get("not_a_boundary", 0) - r["recall"].get("boundary_without_key", 0)
        T["keyed"] += keyed
        L.append(f"| {r['package']} | {fv} / {mv} ({r['versions_source']}) | {r['named']} | "
                 f"{_pct(corr_s, r['named'])} | {_pct(corr_n, r['named'])} | {r['gt_main']} | "
                 f"{found} ({_pct(found, r['gt_main'])}) | {found}/{keyed} ({_pct(found, keyed)}) | "
                 f"{r['call_sites'].get('found', 0)}/{r['call_sites'].get('gt', 0)} "
                 f"({_pct(r['call_sites'].get('found', 0), r['call_sites'].get('gt', 0))}) | {r['keycat']['named']} | "
                 f"{_pct(kcorr, r['keycat']['named'])} | {r['keycat']['recall_found']} "
                 f"({_pct(r['keycat']['recall_found'], r['gt_main'])}) |")
        for k, v in (("named", r["named"]), ("corr_s", corr_s), ("corr_n", corr_n), ("gt", r["gt_main"]),
                     ("found", found), ("cs_gt", r["call_sites"].get("gt", 0)),
                     ("cs_found", r["call_sites"].get("found", 0)), ("k_named", r["keycat"]["named"]),
                     ("k_corr", kcorr), ("k_found", r["keycat"]["recall_found"])):
            T[k] += v
    L.append(f"| **total ({len(ok)} apps)** | | {T['named']} | {_pct(T['corr_s'], T['named'])} | "
             f"{_pct(T['corr_n'], T['named'])} | {T['gt']} | {T['found']} ({_pct(T['found'], T['gt'])}) | "
             f"{T['found']}/{T['keyed']} ({_pct(T['found'], T['keyed'])}) | {T['cs_found']}/{T['cs_gt']} ({_pct(T['cs_found'], T['cs_gt'])}) | {T['k_named']} | "
             f"{_pct(T['k_corr'], T['k_named'])} | {T['k_found']} ({_pct(T['k_found'], T['gt'])}) |")
    miss = Counter()
    prec = Counter()
    types = defaultdict(Counter)
    conf = Counter()
    for r in ok:
        miss.update({k: v for k, v in r["recall"].items() if k != "found"})
        prec.update(r["precision"])
        conf.update(r["by_confidence"])
        for t, c in r["recall_by_type"].items():
            types[t].update(c)
    L += ["", "## Precision verdicts (all apps)", "", "| verdict | count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in prec.most_common()]
    by_src = defaultdict(Counter)
    for r in ok:
        for src, c in r.get("precision_by_source", {}).items():
            by_src[src].update(c)
    L += ["", "## Precision by naming source", "", "| source | named | correct | precision |", "|---|---|---|---|"]
    for src, c in sorted(by_src.items()):
        tot, cor = sum(c.values()), sum(v for k, v in c.items() if k.startswith("correct"))
        L.append(f"| {src} | {tot} | {cor} | {_pct(cor, tot)} |")
    fps = [x for r in ok for x in r.get("fp_scored", [])]
    if fps:
        L += ["", "## Fingerprint candidates (keyless boundaries; not used as names unless --fp-threshold)", "",
              "| score >= | candidates | correct | precision |", "|---|---|---|---|"]
        for th in (0.3, 0.5, 0.7, 0.9):
            sel = [x for x in fps if x["score"] >= th]
            cor = sum(x["verdict"].startswith("correct") for x in sel)
            L.append(f"| {th} | {len(sel)} | {cor} | {_pct(cor, len(sel))} |")
    L += ["", "## Name confidence (version match)", "", "| confidence | count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in conf.most_common()]
    L += ["", "## Recall misses by cause (GT main, all apps)", "", "| cause | count |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in miss.most_common()]
    L += ["", "## Recall by basic type (GT main, all apps)", "", "| type | GT | found | recall |", "|---|---|---|---|"]
    for t, c in sorted(types.items(), key=lambda x: -x[1]["gt"]):
        L.append(f"| {t} | {c['gt']} | {c['found']} | {_pct(c['found'], c['gt'])} |")
    bad = [r for r in results if "error" in r]
    if bad:
        L += ["", "## Failed apps", ""] + [f"- {r['package']}: {r['error']}" for r in bad]
    path.write_text("\n".join(L) + "\n")
