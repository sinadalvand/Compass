#!/usr/bin/env python3
"""
merge_splits.py — merge Google Play split APKs into one universal APK and re-sign it.

Takes a base.apk plus its split_*.apk files and produces a single installable
<packageName>-<versionName>-<versionCode>.apk:

  1. merge      java -jar downloader/APKEditor.jar m -i <dir> -o <tmp> -clean-meta -validate-modules
  2. asset packs  patch com.android.dynamic.apk.fused.modules when Play Asset
                  Delivery splits are present (downloader/axml_patcher.py)
  3. check      the merged manifest no longer needs splits (no requiredSplitTypes /
                isSplitRequired / split=)
  4. zipalign   zipalign -f -p 4
  5. sign       apksigner sign with a v1+v2+v3 signature (default ~/.android/debug.keystore)
  6. verify     apksigner verify + aapt dump badging, and name the file from the result

The files in downloader/ are only imported or run. This script never modifies them.

Inputs (any mix):
  * a directory containing base.apk (or *base*.apk) + split APKs
  * a directory of such directories (every subfolder with a base APK is merged)
  * an .apks / .xapk / .apkm / .zip bundle file

The default output is <repo>/temp/target. Existing outputs are skipped unless
--force is given. Inputs are never modified or deleted. fetch_targets.py calls
merge_one() on its temporary download folder and then throws the splits away.

Note: Google Play delivers only the config splits for the device profile used
at download time (one ABI, one density, the profile's languages). The merged APK
is "universal" for those splits only. It does not contain other ABIs or densities.
"""

import sys
sys.dont_write_bytecode = True  # never write __pycache__ into downloader/

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DOWNLOADER_DIR = HERE / "downloader"
APKEDITOR = DOWNLOADER_DIR / "APKEditor.jar"
REPO = HERE.parent.parent
DEFAULT_OUT = REPO / "temp" / "target"
BUNDLE_EXT = {".apks", ".xapk", ".apkm", ".zip"}


def find_tool(name):
    p = shutil.which(name)
    if p:
        return p
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or str(Path.home() / "Library/Android/sdk")
    bt = Path(sdk) / "build-tools"
    if bt.is_dir():
        def key(d):
            return [int(x) if x.isdigit() else -1 for x in re.split(r"[.-]", d.name)]
        for d in sorted(bt.iterdir(), key=key, reverse=True):
            if (d / name).exists():
                return str(d / name)
    return None


AAPT = find_tool("aapt")
AAPT2 = find_tool("aapt2")
ZIPALIGN = find_tool("zipalign")
APKSIGNER = find_tool("apksigner")
JAVA = shutil.which("java")


class MergeError(RuntimeError):
    pass


def run(cmd, timeout=600):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise MergeError(f"{Path(str(cmd[0])).name} failed: {msg[-1] if msg else r.returncode}")
    return r.stdout


def badging(apk):
    """Identity via aapt2 (legacy aapt cannot read some APKEditor-written
    resource tables, e.g. Feeder 2.25.0), falling back to aapt."""
    out = None
    for tool in (AAPT2, AAPT):
        if not tool:
            continue
        try:
            out = run([tool, "dump", "badging", apk], timeout=120)
            break
        except MergeError:
            continue
    if out is None:
        raise MergeError("aapt2/aapt could not read package info")
    m = re.search(r"package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", out)
    if not m:
        raise MergeError("aapt could not read package info")
    abis = re.search(r"native-code: (.*)", out)
    return {"package": m.group(1), "versionCode": m.group(2), "versionName": m.group(3),
            "abis": " ".join(x.strip("'") for x in abis.group(1).split()) if abis else ""}


def manifest_identity(apk):
    """package/versionCode/versionName read from the raw manifest tree.
    Unlike `badging`, it works for a base.apk whose resources live in splits."""
    xml = run([AAPT, "dump", "xmltree", apk, "AndroidManifest.xml"], timeout=120)
    def attr(name):
        m = re.search(rf'A: (?:android:)?{name}\([^)]*\)=(?:\(type 0x10\)0x([0-9a-f]+)|"([^"]*)")', xml)
        if not m:
            m = re.search(rf'A: (?:android:)?{name}=(?:\(type 0x10\)0x([0-9a-f]+)|"([^"]*)")', xml)
        if not m:
            return ""
        return str(int(m.group(1), 16)) if m.group(1) else m.group(2)
    return {"package": attr("package"), "versionCode": attr("versionCode"),
            "versionName": attr("versionName"), "abis": ""}


def safe(part):
    return re.sub(r"[\s/\\:*?\"<>|]+", "_", str(part).strip()) or "unknown"


def apk_name(info):
    return f"{info['package']}-{safe(info['versionName'])}-{info['versionCode']}.apk"


def split_set(folder):
    """Return (base, [splits]) for a folder, or None if there's no base APK."""
    apks = sorted(p for p in Path(folder).glob("*.apk") if p.is_file())
    bases = [p for p in apks if p.name == "base.apk"] or [p for p in apks if "base" in p.stem.lower()]
    if not bases:
        return None
    base = bases[0]
    return base, [p for p in apks if p != base]


def check_standalone(apk):
    """The merged manifest must not require splits any more."""
    xml = run([AAPT, "dump", "xmltree", apk, "AndroidManifest.xml"], timeout=120)
    patterns = (
        r'android:requiredSplitTypes\([^)]*\)="[^"]+"',      # non-empty required split types
        r"android:isSplitRequired\([^)]*\)=\(type 0x12\)0xffffffff",  # isSplitRequired=true
        r'"com\.android\.vending\.splits\.required"',          # Play's "splits required" meta-data
        r'^\s*A: split\(',                                     # manifest of a split itself
    )
    bad = [l.strip() for l in xml.splitlines() if any(re.search(p, l) for p in patterns)]
    if bad:
        raise MergeError(f"merged manifest still references splits: {bad[0][:120]}")


def sign(apk_in, apk_out, ks, ks_pass, key_pass, alias):
    cmd = [APKSIGNER, "sign", "--ks", ks, "--ks-pass", f"pass:{ks_pass}",
           "--key-pass", f"pass:{key_pass}", "--v1-signing-enabled", "true",
           "--v2-signing-enabled", "true", "--v3-signing-enabled", "true",
           "--out", apk_out]
    if alias:
        cmd += ["--ks-key-alias", alias]
    run(cmd + [apk_in], timeout=300)
    Path(str(apk_out) + ".idsig").unlink(missing_ok=True)
    run([APKSIGNER, "verify", apk_out], timeout=300)


def merge_one(src, out_dir, args):
    """Merge one split set (folder or bundle file). Returns (status, path, info|message)."""
    src = Path(src)
    with tempfile.TemporaryDirectory(prefix="merge_") as td:
        td = Path(td)
        if src.is_file():
            with zipfile.ZipFile(src) as z:
                members = [n for n in z.namelist() if n.lower().endswith(".apk")]
                if not members:
                    raise MergeError("bundle contains no .apk files")
                for n in members:
                    (td / "in").mkdir(exist_ok=True)
                    (td / "in" / Path(n).name).write_bytes(z.read(n))
            folder = td / "in"
        else:
            folder = src
        ss = split_set(folder)
        if not ss:
            raise MergeError("no base APK found")
        base, splits = ss
        info0 = manifest_identity(base)

        if not splits:
            # Nothing to merge: re-sign the base APK on its own
            merged = td / "merged.apk"
            shutil.copy(base, merged)
        else:
            work = td / "work"
            work.mkdir()
            shutil.copy(base, work / "base.apk")
            for s in splits:
                shutil.copy(s, work / s.name)
            merged = td / "merged.apk"
            run([JAVA, "-jar", APKEDITOR, "m", "-i", work, "-o", merged, "-clean-meta",
                 "-validate-modules", "-f"], timeout=900)

            sys.path.insert(0, str(DOWNLOADER_DIR))
            try:
                from axml_patcher import get_asset_pack_split_names, patch_apk_fused_modules
                names = [re.sub(r"^split_", "", s.stem) for s in splits]
                packs = get_asset_pack_split_names(names)
                if packs:
                    patch_apk_fused_modules(str(merged), ",".join(packs))
            except ImportError:
                pass

        check_standalone(merged)
        info = badging(merged)
        if info["package"] != info0["package"] or info["versionCode"] != info0["versionCode"]:
            raise MergeError(f"merged identity {info['package']}/{info['versionCode']} "
                             f"!= base {info0['package']}/{info0['versionCode']}")

        final = out_dir / apk_name(info)
        if final.exists() and not args.force:
            return "exists", final, info

        aligned = td / "aligned.apk"
        run([ZIPALIGN, "-f", "-p", "4", merged, aligned], timeout=300)
        signed = td / "signed.apk"
        sign(aligned, signed, args.keystore, args.ks_pass, args.key_pass, args.alias)
        badging(signed)  # still parseable after signing
        tmp_final = final.with_suffix(".apk.part")
        shutil.move(str(signed), tmp_final)
        os.replace(tmp_final, final)
        info["splits"] = len(splits)
        return "merged", final, info


def collect_inputs(paths):
    items = []
    for p in map(Path, paths):
        if p.is_file() and p.suffix.lower() in BUNDLE_EXT:
            items.append(p)
        elif p.is_dir():
            if split_set(p):
                items.append(p)
            else:
                for sub in sorted(p.iterdir()):
                    if (sub.is_dir() and split_set(sub)) or (sub.is_file() and sub.suffix.lower() in BUNDLE_EXT):
                        items.append(sub)
        else:
            print(f"skip (not a split folder/bundle): {p}", file=sys.stderr)
    return items


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+", help="split folder(s), folder(s) of split folders, or .apks/.xapk/.apkm/.zip bundles")
    ap.add_argument("-o", "--out", default=str(DEFAULT_OUT), help="output folder (default: temp/target)")
    ap.add_argument("--force", action="store_true", help="overwrite an existing output APK")
    ap.add_argument("--keystore", default=str(Path.home() / ".android" / "debug.keystore"))
    ap.add_argument("--ks-pass", default=os.environ.get("KS_PASS", "android"))
    ap.add_argument("--key-pass", default=os.environ.get("KEY_PASS", "android"))
    ap.add_argument("--alias", default=os.environ.get("KS_ALIAS"), help="key alias (default: first key in keystore)")
    args = ap.parse_args()

    missing = [n for n, t in (("java", JAVA), ("aapt", AAPT), ("zipalign", ZIPALIGN), ("apksigner", APKSIGNER)) if not t]
    if missing or not APKEDITOR.exists():
        sys.exit(f"missing tools: {', '.join(missing + ([] if APKEDITOR.exists() else [str(APKEDITOR)]))}")
    if not Path(args.keystore).exists():
        sys.exit(f"keystore not found: {args.keystore}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    items = collect_inputs(args.inputs)
    print(f"{len(items)} split set(s) -> {out_dir}   (keystore: {args.keystore})", flush=True)

    counts = {"merged": 0, "exists": 0, "failed": 0}
    for i, src in enumerate(items, 1):
        tag = f"[{i:>3}/{len(items)}] {src.name}"
        try:
            status, path, info = merge_one(src, out_dir, args)
            counts[status] += 1
            extra = f"base+{info['splits']} splits, abis: {info['abis'] or '-'}" if status == "merged" else "already present, skipped"
            print(f"{tag}  -> {status}: {path.name}  ({extra})", flush=True)
        except Exception as e:
            counts["failed"] += 1
            print(f"{tag}  -> FAILED: {e}", flush=True)
    print(f"\ndone: merged {counts['merged']}, already present {counts['exists']}, failed {counts['failed']}")
    return 1 if counts["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
