#!/usr/bin/env python3
"""
fetch_targets.py — download a list of target APKs from Google Play and F-Droid.

Reads a text file, extracts every Google Play
(https://play.google.com/store/apps/details?id=<pkg>) and F-Droid
(https://f-droid.org/packages/<pkg>/) link, and downloads each app into the
output folder as:

    <packageName>-<versionName>-<versionCode>.apk

* Google Play: uses the bundled ./downloader (gplay-apk-downloader) for
  anonymous auth + the details/purchase/delivery protobuf API. Split APKs
  (App Bundles) are merged into one universal APK by merge_splits.py
  (APKEditor merge -> zipalign -> apksigner sign + verify). Only the merged APK
  is kept; the downloaded base/split APKs are discarded.
* F-Droid: uses https://f-droid.org/api/v1/packages/<pkg> to pick the
  suggested version, then downloads https://f-droid.org/repo/<pkg>_<vc>.apk
  (original F-Droid signature).

Packages that already have a matching <pkg>-*.apk in the output folder are
skipped (use --force to re-download). After each download the real
package/versionName/versionCode are read back with `aapt dump badging` and
used for the file name. A results CSV + Markdown summary are written.
"""

import sys
sys.dont_write_bytecode = True  # never write __pycache__ into downloader/

import argparse
import csv
import datetime as dt
import importlib.util
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import merge_splits  # noqa: E402

# Signing settings for merged Play APKs (same defaults/env vars as merge_splits.py)
merge_args = argparse.Namespace(
    force=True,
    keystore=os.environ.get("KEYSTORE", str(Path.home() / ".android" / "debug.keystore")),
    ks_pass=os.environ.get("KS_PASS", "android"),
    key_pass=os.environ.get("KEY_PASS", "android"),
    alias=os.environ.get("KS_ALIAS"),
)

HERE = Path(__file__).resolve().parent
DOWNLOADER_DIR = HERE / "downloader"
DEFAULT_LIST = HERE / "targets.txt"
DEFAULT_OUT = (HERE / ".." / ".." / "temp" / "target").resolve()
DEFAULT_RESULTS = HERE / "results"

# Same fallback the Thesis helper (helpers/apk_downloader.py) uses; can be
# overridden with the DISPENSER_URL env var.
FALLBACK_DISPENSER_URL = os.environ.get("DISPENSER_URL", "").strip() or "https://auroraoss.com/api/auth"

FDROID_API = "https://f-droid.org/api/v1/packages/{pkg}"
FDROID_REPO = "https://f-droid.org/repo/{pkg}_{vc}.apk"

PLAY_RE = re.compile(r"https?://play\.google\.com/store/apps/details\?(?:[^\s#]*&)?id=([A-Za-z0-9_.]+)")
FDROID_RE = re.compile(r"https?://(?:www\.)?f-droid\.org/(?:[a-z]{2}(?:_[A-Za-z]+)?/)?packages/([A-Za-z0-9_.]+)")

UA = "Mozilla/5.0 (target-prepration fetcher)"


# --------------------------------------------------------------------------- utils

def log(msg=""):
    print(msg, flush=True)


def safe(part):
    """Make a versionName safe for a file name."""
    part = str(part).strip()
    part = re.sub(r"[\s/\\:*?\"<>|]+", "_", part)
    return part or "unknown"


def apk_name(pkg, vname, vcode):
    return f"{pkg}-{safe(vname)}-{vcode}.apk"


def badging(apk):
    """Return dict(package, versionName, versionCode, abis) via aapt2/aapt, or {}."""
    try:
        return merge_splits.badging(apk)
    except Exception:
        return {}


def stream_to(url, dest, headers=None, timeout=120):
    tmp = Path(str(dest) + ".part")
    with requests.get(url, headers=headers or {}, stream=True, timeout=timeout) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 16):
                if chunk:
                    f.write(chunk)
    os.replace(tmp, dest)
    return dest


def parse_links(text):
    """Return ordered unique list of (source, package, url, label)."""
    items, seen, label = [], set(), ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        found = False
        for src, rx in (("play", PLAY_RE), ("fdroid", FDROID_RE)):
            for m in rx.finditer(line):
                found = True
                # "Name: <url>" on one line -> inline label; else the previous line
                inline = line[:m.start()].strip().rstrip(":-–|").strip()
                key = (src, m.group(1))
                if key not in seen:
                    seen.add(key)
                    items.append({"source": src, "package": m.group(1), "url": m.group(0),
                                  "label": inline or label})
        label = "" if found else line
    return items


def existing_for(out_dir, pkg):
    """Existing <pkg>-<vname>-<vcode>.apk files (exact package match)."""
    hits = []
    for p in out_dir.glob(f"{pkg}-*.apk"):
        m = re.match(rf"^{re.escape(pkg)}-(.+)-(\d+)\.apk$", p.name)
        if m:
            hits.append(p)
    return sorted(hits)


# --------------------------------------------------------------------------- F-Droid

def fetch_fdroid(pkg, out_dir, session):
    r = session.get(FDROID_API.format(pkg=pkg), timeout=30)
    if r.status_code == 404:
        raise RuntimeError("not found on F-Droid (API 404)")
    r.raise_for_status()
    data = r.json()
    vc = data.get("suggestedVersionCode")
    versions = data.get("packages") or []
    if vc is None and versions:
        vc = versions[0]["versionCode"]
    if vc is None:
        raise RuntimeError("F-Droid API returned no versions")
    vname = next((v["versionName"] for v in versions if v["versionCode"] == vc), str(vc))

    with tempfile.TemporaryDirectory(dir=out_dir, prefix=".dl_") as td:
        tmp = Path(td) / "app.apk"
        stream_to(FDROID_REPO.format(pkg=pkg, vc=vc), tmp, headers={"User-Agent": UA})
        b = badging(tmp)
        final = out_dir / apk_name(b.get("package", pkg), b.get("versionName", vname), b.get("versionCode", vc))
        os.replace(tmp, final)
    return {"file": final, "versionName": b.get("versionName", vname),
            "versionCode": b.get("versionCode", vc), "abis": b.get("abis", ""),
            "note": "original F-Droid signature"}


# --------------------------------------------------------------------------- Google Play

class Play:
    def __init__(self):
        spec = importlib.util.spec_from_file_location("gplaydl", DOWNLOADER_DIR / "gplay-downloader.py")
        m = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(DOWNLOADER_DIR))
        spec.loader.exec_module(m)
        from gpapi import googleplay_pb2  # noqa: F401  (fail early if missing)
        self.m = m
        self.pb = googleplay_pb2
        self.auth = m.load_auth() if m.AUTH_FILE.exists() else None

    def refresh(self):
        log(f"    re-authenticating via {FALLBACK_DISPENSER_URL} ...")
        data = self.m.get_dispenser_auth(FALLBACK_DISPENSER_URL)
        if not data:
            raise RuntimeError("Google Play authentication failed")
        self.m.save_auth(data)
        self.auth = data

    def _headers(self, proto=True):
        h = self.m.get_auth_headers(self.auth)
        if proto:
            h["Content-Type"] = "application/x-protobuf"
            h["Accept"] = "application/x-protobuf"
        return h

    def _get(self, url):
        """GET with one automatic re-auth on 401."""
        for attempt in range(2):
            if not self.auth:
                self.refresh()
            r = requests.get(url, headers=self._headers(), timeout=30)
            if r.status_code == 401 and attempt == 0:
                self.auth = None
                continue
            return r
        return r

    def fetch(self, pkg, out_dir):
        r = self._get(f"{self.m.DETAILS_URL}?doc={pkg}")
        if r.status_code == 404:
            raise RuntimeError("not found on Google Play (details 404)")
        if r.status_code != 200:
            raise RuntimeError(f"details HTTP {r.status_code} (region/device profile?)")
        w = self.pb.ResponseWrapper()
        w.ParseFromString(r.content)
        doc = w.payload.detailsResponse.docV2
        if not doc.docid:
            raise RuntimeError("app not found / not available for this profile")
        for offer in doc.offer:
            if offer.offerType == 1 and offer.micros > 0:
                raise RuntimeError(f"paid app ({offer.formattedAmount})")
        vc = doc.details.appDetails.versionCode
        vname = doc.details.appDetails.versionString

        ph = self._headers(proto=False)
        ph["Content-Type"] = "application/x-www-form-urlencoded"
        requests.post(self.m.PURCHASE_URL, headers=ph, data=f"doc={pkg}&ot=1&vc={vc}", timeout=30)

        r = self._get(f"{self.m.DELIVERY_URL}?doc={pkg}&ot=1&vc={vc}")
        if r.status_code != 200:
            raise RuntimeError(f"delivery HTTP {r.status_code}")
        w = self.pb.ResponseWrapper()
        w.ParseFromString(r.content)
        dd = w.payload.deliveryResponse.appDeliveryData
        if not dd.downloadUrl:
            raise RuntimeError("no download URL (incompatible with device profile / restricted)")

        cookies = "; ".join(f"{c.name}={c.value}" for c in dd.downloadAuthCookie)
        work = Path(tempfile.mkdtemp(dir=out_dir, prefix=".dl_"))
        try:
            base = work / "base.apk"
            stream_to(dd.downloadUrl, base, headers={"Cookie": cookies} if cookies else None)
            splits = []
            for i, s in enumerate(dd.split):
                if s.downloadUrl:
                    sp = work / f"split_{safe(s.name or i)}.apk"
                    stream_to(s.downloadUrl, sp)
                    splits.append(sp)

            name = apk_name(pkg, vname, vc)
            final = out_dir / name
            if splits:
                # merge -> check standalone -> zipalign -> sign -> verify (merge_splits.py)
                status, merged_path, b = merge_splits.merge_one(work, out_dir, merge_args)
                final = merged_path
                note = f"merged base+{len(splits)} splits, re-signed ({Path(merge_args.keystore).name}); splits discarded"
            else:
                b = badging(base)
                final = out_dir / apk_name(b.get("package", pkg), b.get("versionName", vname), b.get("versionCode", vc))
                os.replace(base, final)
                note = "single APK, original Play signature"
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return {"file": final, "versionName": b.get("versionName", vname),
                "versionCode": b.get("versionCode", vc), "abis": b.get("abis", ""), "note": note}


# --------------------------------------------------------------------------- main

def write_results(rows, results_dir, list_file, out_dir):
    results_dir.mkdir(parents=True, exist_ok=True)
    fields = ["label", "source", "package", "status", "file", "versionName", "versionCode",
              "size_mb", "abis", "note", "url"]
    with open(results_dir / "results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})

    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = ["# Target APK download results", "",
             f"- Run: {now}",
             f"- List: `{list_file}`",
             f"- Output: `{out_dir}`",
             f"- Links: {len(rows)} (" + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) + ")", "",
             "| # | App | Source | Package | Status | File | Size MB | Note |",
             "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(rows, 1):
        lines.append(f"| {i} | {r.get('label','')} | {r['source']} | `{r['package']}` | {r['status']} | "
                     f"{('`'+r['file']+'`') if r.get('file') else ''} | {r.get('size_mb','')} | "
                     f"{str(r.get('note','')).replace('|','/')} |")
    (results_dir / "results.md").write_text("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("list", nargs="?", default=str(DEFAULT_LIST), help="text file with Play/F-Droid links")
    ap.add_argument("-o", "--out", default=str(DEFAULT_OUT), help="output folder (default: <repo>/temp/target)")
    ap.add_argument("-r", "--results", default=str(DEFAULT_RESULTS), help="where results.csv/.md go")
    ap.add_argument("--force", action="store_true", help="re-download even if a <pkg>-*.apk exists")
    ap.add_argument("--only", choices=["play", "fdroid"], help="only one source")
    args = ap.parse_args()

    list_file = Path(args.list).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    items = parse_links(list_file.read_text(encoding="utf-8"))
    if args.only:
        items = [i for i in items if i["source"] == args.only]
    log(f"{len(items)} links in {list_file.name} "
        f"(play: {sum(i['source']=='play' for i in items)}, fdroid: {sum(i['source']=='fdroid' for i in items)})")
    log(f"output: {out_dir}   aapt2: {merge_splits.AAPT2 or 'missing'}   apksigner: {merge_splits.APKSIGNER or 'missing'}   keystore: {merge_args.keystore}\n")

    session = requests.Session()
    session.headers["User-Agent"] = UA
    play = None
    play_err = None
    rows = []

    for n, it in enumerate(items, 1):
        pkg, src = it["package"], it["source"]
        row = dict(it)
        tag = f"[{n:>3}/{len(items)}] {src:6} {pkg}"
        have = existing_for(out_dir, pkg)
        if have and not args.force:
            b = badging(have[-1])
            row.update(status="exists", file=have[-1].name, versionName=b.get("versionName", ""),
                       versionCode=b.get("versionCode", ""), abis=b.get("abis", ""),
                       size_mb=f"{have[-1].stat().st_size/1e6:.1f}",
                       note="already present, skipped")
            log(f"{tag}  -> exists ({have[-1].name})")
            rows.append(row)
            continue
        log(f"{tag}  downloading ...")
        try:
            if src == "fdroid":
                res = fetch_fdroid(pkg, out_dir, session)
            else:
                if play is None and play_err is None:
                    try:
                        play = Play()
                    except Exception as e:
                        play_err = f"Play downloader unavailable: {e}"
                if play_err:
                    raise RuntimeError(play_err)
                res = play.fetch(pkg, out_dir)
                time.sleep(1)
            if args.force:
                for old in have:
                    if old.resolve() != res["file"].resolve():
                        old.unlink()
            f = res["file"]
            row.update(status="downloaded", file=f.name, versionName=res["versionName"],
                       versionCode=res["versionCode"], abis=res["abis"], note=res["note"],
                       size_mb=f"{f.stat().st_size/1e6:.1f}")
            log(f"{tag}  -> {f.name} ({row['size_mb']} MB)")
        except Exception as e:
            row.update(status="failed", note=str(e).splitlines()[0][:200] if str(e) else type(e).__name__)
            log(f"{tag}  -> FAILED: {row['note']}")
        rows.append(row)

    write_results(rows, Path(args.results).resolve(), list_file, out_dir)
    c = {s: sum(r["status"] == s for r in rows) for s in ("downloaded", "exists", "failed")}
    log(f"\ndone: downloaded {c['downloaded']}, already present {c['exists']}, failed {c['failed']}")
    log(f"results: {Path(args.results).resolve() / 'results.md'}")
    return 1 if c["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
