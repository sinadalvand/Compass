#!/usr/bin/env python3
"""
report_targets.py — inventory report of every APK in the target folder.

For each <pkg>-<versionName>-<versionCode>.apk it extracts:
  identity      label, package, versionName/Code, source (Play / F-Droid from results.csv), store URL
  size          file size, dex / native / resources / assets bytes, SHA-256
  SDK           minSdk, targetSdk, compileSdk (+ Android version names)
  manifest      activities / services / receivers / providers (+ exported), Application class,
                launcher activity, debuggable, allowBackup, usesCleartextTraffic,
                networkSecurityConfig, testOnly, extractNativeLibs
  permissions   all uses-permission, dangerous (runtime) ones flagged
  code          dex files, classes, method refs, app-package classes, R8 obfuscation
                estimate, Kotlin, Jetpack Compose (+ versions), detected libraries
  native        ABIs, .so count
  resources     locales, densities, layout XML count
  signing       schemes, signer DN, cert SHA-256

Tools: aapt2 (badging + xmltree) and apksigner from the newest build-tools,
plus a small built-in dex header/type-table reader. Nothing is decompiled.

Writes <target>/report/REPORT.md, apps.csv and apps.json (override with --report-dir).
"""

import sys
sys.dont_write_bytecode = True

import argparse
import csv
import datetime as dt
import hashlib
import json
import re
import struct
import subprocess
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from merge_splits import find_tool  # noqa: E402

DEFAULT_TARGET = HERE.parent.parent / "temp" / "target"
DEFAULT_RESULTS = HERE / "results" / "results.csv"
AAPT2 = find_tool("aapt2")
APKSIGNER = find_tool("apksigner")

ANDROID = {
    21: "5.0", 22: "5.1", 23: "6", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9",
    29: "10", 30: "11", 31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17",
}
for _l in range(1, 21):
    ANDROID.setdefault(_l, "<5")

DANGEROUS = {
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS", "READ_CALL_LOG",
    "WRITE_CALL_LOG", "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS", "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND", "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "ACCESS_MEDIA_LOCATION", "ACTIVITY_RECOGNITION",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_MEDIA_VISUAL_USER_SELECTED",
    "POST_NOTIFICATIONS", "NEARBY_WIFI_DEVICES", "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT",
    "BLUETOOTH_ADVERTISE", "UWB_RANGING",
}
# Special-access permissions worth flagging (not runtime, but user-granted in Settings)
SPECIAL = {"SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS",
           "BIND_ACCESSIBILITY_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE", "REQUEST_INSTALL_PACKAGES",
           "SCHEDULE_EXACT_ALARM", "USE_EXACT_ALARM", "BIND_DEVICE_ADMIN", "WRITE_SETTINGS",
           "BIND_INPUT_METHOD", "BIND_WALLPAPER", "BIND_VPN_SERVICE", "MANAGE_MEDIA",
           "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "BIND_APPWIDGET", "READ_LOGS"}

# Library detection by dex class-descriptor prefix
LIBS = {
    "Hilt": "Ldagger/hilt/", "Dagger": "Ldagger/", "Koin": "Lorg/koin/",
    "Room": "Landroidx/room/", "SQLDelight": "Lapp/cash/sqldelight/", "DataStore": "Landroidx/datastore/",
    "Realm": "Lio/realm/", "Retrofit": "Lretrofit2/", "OkHttp": "Lokhttp3/", "Ktor": "Lio/ktor/",
    "Apollo GraphQL": "Lcom/apollographql/", "kotlinx.serialization": "Lkotlinx/serialization/",
    "Moshi": "Lcom/squareup/moshi/", "Gson": "Lcom/google/gson/", "Coroutines": "Lkotlinx/coroutines/",
    "RxJava": "Lio/reactivex/", "Coil": "Lcoil", "Glide": "Lcom/bumptech/glide/",
    "Landscapist": "Lcom/skydoves/landscapist/", "Navigation": "Landroidx/navigation/",
    "Voyager": "Lcafe/adriel/voyager/", "Decompose": "Lcom/arkivanov/decompose/",
    "Compose Destinations": "Lcom/ramcosta/composedestinations/", "WorkManager": "Landroidx/work/",
    "Paging": "Landroidx/paging/", "Media3/ExoPlayer": "Landroidx/media3/", "ExoPlayer (legacy)": "Lcom/google/android/exoplayer2/",
    "CameraX": "Landroidx/camera/", "ML Kit": "Lcom/google/mlkit/", "Firebase": "Lcom/google/firebase/",
    "Play Services": "Lcom/google/android/gms/", "Play Billing": "Lcom/android/billingclient/",
    "Play Core / Review": "Lcom/google/android/play/core/", "AdMob": "Lcom/google/android/gms/ads/",
    "Glance (widgets)": "Landroidx/glance/", "Wear Compose": "Landroidx/wear/compose/",
    "Accompanist": "Lcom/google/accompanist/", "Lottie": "Lcom/airbnb/lottie/",
    "Timber": "Ltimber/log/", "Sentry": "Lio/sentry/", "Compose Multiplatform (resources)": "Lorg/jetbrains/compose/",
    "Biometric": "Landroidx/biometric/", "Material Components (Views)": "Lcom/google/android/material/",
    "AppCompat": "Landroidx/appcompat/", "Fragment": "Landroidx/fragment/app/Fragment;",
    "RecyclerView": "Landroidx/recyclerview/", "ConstraintLayout": "Landroidx/constraintlayout/",
    "Tesseract": "Lcom/googlecode/tesseract/", "Jsoup": "Lorg/jsoup/",
}


# --------------------------------------------------------------------------- helpers

def sh(cmd, timeout=300):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout, r.returncode


def uleb128(buf, off):
    val = shift = 0
    while True:
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, off
        shift += 7


def dex_classes(data):
    """Return (class descriptors, method_ids_size) from a dex file."""
    if data[:3] != b"dex":
        return [], 0
    (string_ids_size, string_ids_off, type_ids_size, type_ids_off) = struct.unpack_from("<IIII", data, 0x38)
    method_ids_size = struct.unpack_from("<I", data, 0x58)[0]
    class_defs_size, class_defs_off = struct.unpack_from("<II", data, 0x60)
    out = []
    for i in range(class_defs_size):
        class_idx = struct.unpack_from("<I", data, class_defs_off + 32 * i)[0]
        desc_idx = struct.unpack_from("<I", data, type_ids_off + 4 * class_idx)[0]
        str_off = struct.unpack_from("<I", data, string_ids_off + 4 * desc_idx)[0]
        _, p = uleb128(data, str_off)
        end = data.index(b"\x00", p)
        out.append(data[p:end].decode("utf-8", "replace"))
    return out, method_ids_size


# Strings that survive R8 renaming (error messages / reflective names)
MARKERS = (b"AndroidComposeView", b"Compose Runtime", b"kotlin.jvm.internal")
OBF_RE = re.compile(r"[a-zA-Z]{1,2}|[a-z]{1,3}\d{0,3}|zz[a-z]{1,4}")


def is_obf(desc):
    return bool(OBF_RE.fullmatch(short_name(desc)))


def short_name(desc):
    simple = desc[1:].rstrip(";").rsplit("/", 1)[-1]  # drop the "L" of the descriptor
    return simple.split("$", 1)[0]


def mb(n):
    return round(n / 1e6, 2)


def manifest_info(apk):
    xml, _ = sh([AAPT2, "dump", "xmltree", "--file", "AndroidManifest.xml", apk])
    info = Counter()
    app_attrs = {}
    cur = None          # (tag, depth)
    cur_attrs = {}
    comps = []

    def close():
        if cur and cur[0] in ("activity", "activity-alias", "service", "receiver", "provider"):
            comps.append((cur[0], cur_attrs.copy()))

    for line in xml.splitlines():
        m = re.match(r"^(\s*)E: ([\w-]+)", line)
        if m:
            close()
            depth, tag = len(m.group(1)), m.group(2)
            cur, cur_attrs = (tag, depth), {}
            continue
        a = re.match(r'^\s*A: (?:http://schemas.android.com/apk/res/android:)?([\w]+)\([^)]*\)=(.*)$', line) \
            or re.match(r'^\s*A: (?:http://schemas.android.com/apk/res/android:)?([\w]+)=(.*)$', line)
        if a and cur:
            k, v = a.group(1), a.group(2).strip()
            v = re.sub(r'\s*\(Raw: .*\)$', "", v).strip('"')
            if cur[0] == "application":
                app_attrs[k] = v
            else:
                cur_attrs[k] = v
    close()

    # exported: explicit android:exported=true only (required for intent-filter components since targetSdk 31)
    for tag, attrs in comps:
        key = "activity" if tag == "activity-alias" else tag
        info[key] += 1
        if attrs.get("exported", "").endswith("0xffffffff") or attrs.get("exported") == "true":
            info[key + "_exported"] += 1

    def flag(name):
        v = app_attrs.get(name)
        if v is None:
            return ""
        return "true" if v.endswith("0xffffffff") or v == "true" else ("false" if v.endswith("0x0") or v == "false" else v)

    return {
        "activities": info["activity"], "activities_exported": info["activity_exported"],
        "services": info["service"], "services_exported": info["service_exported"],
        "receivers": info["receiver"], "receivers_exported": info["receiver_exported"],
        "providers": info["provider"], "providers_exported": info["provider_exported"],
        "application_class": app_attrs.get("name", ""),
        "debuggable": flag("debuggable"), "allowBackup": flag("allowBackup"),
        "usesCleartextTraffic": flag("usesCleartextTraffic"), "testOnly": flag("testOnly"),
        "extractNativeLibs": flag("extractNativeLibs"),
        "networkSecurityConfig": "yes" if "networkSecurityConfig" in app_attrs else "",
        "largeHeap": flag("largeHeap"),
    }


def signing_info(apk):
    out, rc = sh([APKSIGNER, "verify", "-v", "--print-certs", apk])
    schemes = [s for s in ("v1", "v2", "v3", "v3.1", "v4")
               if re.search(rf"Verified using {re.escape(s)} scheme[^:]*: true", out)]
    dn = re.search(r"certificate DN: (.*)", out)
    sha = re.search(r"certificate SHA-256 digest: ([0-9a-f]+)", out)
    return {"sig_verifies": "yes" if rc == 0 and "Verifies" in out else "NO",
            "sig_schemes": "+".join(schemes), "signer_dn": dn.group(1).strip() if dn else "",
            "signer_sha256": sha.group(1) if sha else ""}


def analyze(apk, meta):
    row = {"file": apk.name, "file_mb": mb(apk.stat().st_size)}
    row["sha256"] = hashlib.sha256(apk.read_bytes()).hexdigest()

    bd, _ = sh([AAPT2, "dump", "badging", apk])
    m = re.search(r"package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", bd)
    row.update(package=m.group(1) if m else "", versionCode=m.group(2) if m else "",
               versionName=m.group(3) if m else "")
    g = lambda rx: (re.search(rx, bd).group(1) if re.search(rx, bd) else "")  # noqa: E731
    row["label"] = g(r"(?m)^application-label:'(.*)'$") or meta.get("label", "")
    row["minSdk"] = g(r"minSdkVersion:'(\d+)'")
    row["targetSdk"] = g(r"targetSdkVersion:'(\d+)'")
    row["compileSdk"] = g(r"compileSdkVersion='(\d+)'")
    for k in ("minSdk", "targetSdk", "compileSdk"):
        v = row[k]
        row[k + "_android"] = ANDROID.get(int(v), "?") if v.isdigit() else ""
    row["launcher_activity"] = g(r"launchable-activity: name='([^']*)'")
    perms = re.findall(r"uses-permission(?:-sdk-23)?: name='([^']*)'", bd)
    row["permissions_count"] = len(perms)
    short = [p.rsplit(".", 1)[-1] for p in perms if p.startswith("android.permission.")]
    row["dangerous_permissions"] = " ".join(sorted(p for p in short if p in DANGEROUS))
    row["special_permissions"] = " ".join(sorted(p for p in short if p in SPECIAL))
    row["permissions"] = " ".join(perms)
    locales = re.search(r"locales: (.*)", bd)
    row["locales"] = len([x for x in locales.group(1).split() if x != "'--_--'"]) if locales else 0
    dens = re.search(r"densities: (.*)", bd)
    row["densities"] = " ".join(x.strip("'") for x in dens.group(1).split()) if dens else ""
    abis = re.search(r"native-code: (.*)", bd)
    row["abis"] = " ".join(x.strip("'") for x in abis.group(1).split()) if abis else "none"
    row["features"] = " ".join(sorted(set(re.findall(r"^\s*uses-feature(?:-not-required)?: name='([^']*)'", bd, re.M))
                                     - {"android.hardware.faketouch"}))
    row["widgets"] = "yes" if "provides-component:'app-widget'" in bd else ""
    row["ime"] = "yes" if "provides-component:'ime'" in bd else ""
    row["launcher_app"] = "yes" if "provides-component:'launcher'" in bd else ""

    row.update(manifest_info(apk))

    dex_bytes = so_bytes = res_bytes = asset_bytes = 0
    so_count = layouts = 0
    classes, methods, dex_n = [], 0, 0
    versions = {}
    kotlin_module = False
    markers = set()
    with zipfile.ZipFile(apk) as z:
        for zi in z.infolist():
            n = zi.filename
            if re.match(r"^classes\d*\.dex$", n):
                dex_n += 1
                dex_bytes += zi.file_size
                raw = z.read(zi)
                for mk in MARKERS:
                    if mk in raw:
                        markers.add(mk)
                c, mcount = dex_classes(raw)
                classes += c
                methods += mcount
            elif n.startswith("lib/") and n.endswith(".so"):
                so_count += 1
                so_bytes += zi.file_size
            elif n.startswith("res/") or n == "resources.arsc":
                res_bytes += zi.file_size
                if re.match(r"^res/layout[^/]*/.*\.xml$", n):
                    layouts += 1
            elif n.startswith("assets/"):
                asset_bytes += zi.file_size
            if n.startswith("META-INF/") and n.endswith(".version"):
                versions[n[9:-8]] = z.read(zi).decode("utf-8", "replace").strip()
            if n.endswith(".kotlin_module") or n.startswith("kotlin/"):
                kotlin_module = True

    row.update(dex_files=dex_n, dex_mb=mb(dex_bytes), native_libs=so_count, native_mb=mb(so_bytes),
               res_mb=mb(res_bytes), assets_mb=mb(asset_bytes), layout_xml=layouts,
               classes=len(classes), method_refs=methods)

    # App-package classes + R8 obfuscation estimate
    pkg_prefix = "L" + row["package"].replace(".", "/") + "/"
    parts = row["package"].split(".")
    root_prefix = "L" + "/".join(parts[:2]) + "/" if len(parts) >= 2 else pkg_prefix
    app_cls = [c for c in classes if c.startswith(pkg_prefix)] or [c for c in classes if c.startswith(root_prefix)]
    row["app_classes"] = len(app_cls)
    obf = [c for c in classes if is_obf(c)]
    row["obfuscated_pct"] = round(100 * len(obf) / len(classes), 1) if classes else 0
    root = sum(1 for c in classes if "/" not in c)
    row["repackaged_pct"] = round(100 * root / len(classes), 1) if classes else 0
    row["r8_obfuscated"] = "yes" if row["obfuscated_pct"] >= 20 else ("partial" if row["obfuscated_pct"] >= 5 else "no")

    descs = classes
    if kotlin_module or any(c.startswith("Lkotlin/") for c in descs):
        row["kotlin"] = "yes"
    else:
        row["kotlin"] = "yes (obf.)" if b"kotlin.jvm.internal" in markers else "no"
    if "androidx.compose.runtime_runtime" in versions or any(c.startswith("Landroidx/compose/") for c in descs):
        row["compose"] = "yes"
    else:
        row["compose"] = "yes (obf.)" if {b"AndroidComposeView", b"Compose Runtime"} & markers else "no"
    row["compose_runtime"] = versions.get("androidx.compose.runtime_runtime", "")
    row["compose_material3"] = versions.get("androidx.compose.material3_material3", "")
    row["compose_ui"] = versions.get("androidx.compose.ui_ui", "")
    row["navigation_compose"] = versions.get("androidx.navigation_navigation-compose", "")
    row["activity"] = versions.get("androidx.activity_activity", "")
    row["coroutines"] = versions.get("kotlinx_coroutines_core", "")
    row["androidx_artifacts"] = sum(1 for k in versions if k.startswith("androidx."))
    if row["compose"].startswith("yes"):
        row["ui_toolkit"] = "Compose" if layouts <= 15 else "Compose + Views"
    else:
        row["ui_toolkit"] = "Views" if layouts else "?"
    found = []
    for name, prefix in LIBS.items():
        if any(c.startswith(prefix) for c in descs):
            found.append(name)
    if "Hilt" in found and "Dagger" in found:
        found.remove("Dagger")
    row["libraries"] = ", ".join(found)

    row.update(signing_info(apk))
    src = meta.get("source", "")
    row["source"] = {"play": "Google Play", "fdroid": "F-Droid"}.get(src, src or "?")
    row["store_url"] = meta.get("url", "")
    row["list_label"] = meta.get("label", "")
    return row


# --------------------------------------------------------------------------- report

def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(x).replace("|", "/") for x in r) + " |")
    return "\n".join(out)


def write_report(rows, failed, out, results_csv):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    n = len(rows)
    tot = sum(r["file_mb"] for r in rows)
    by_src = Counter(r["source"] for r in rows)
    L = ["# Target APK inventory", "",
         f"Generated {now} by `playground/target-prepration/report_targets.py` from {n} APKs in the target folder (`..`). "
         f"The tools used are `aapt2` badging/xmltree, `apksigner` and a dex type-table reader; nothing was decompiled. "
         f"Machine-readable copies: [`apps.csv`](apps.csv), [`apps.json`](apps.json).", "",
         "## Overview", ""]
    sizes = sorted(r["file_mb"] for r in rows)
    med = sizes[n // 2] if n % 2 else (sizes[n // 2 - 1] + sizes[n // 2]) / 2
    L += [md_table(["Metric", "Value"], [
        ["APKs", f"{n} ({', '.join(f'{k}: {v}' for k, v in sorted(by_src.items()))})"],
        ["Total size", f"{tot:.1f} MB (median {med:.1f} MB, min {sizes[0]:.1f}, max {sizes[-1]:.1f})"],
        ["Uses Jetpack Compose", f"{sum(r['compose'].startswith('yes') for r in rows)}/{n} "
                                 f"({sum(r['compose']=='yes (obf.)' for r in rows)} detected only from dex strings: fully obfuscated)"],
        ["Kotlin", f"{sum(r['kotlin'].startswith('yes') for r in rows)}/{n}"],
        ["R8 class repackaging (>50% classes in root package)", f"{sum(r['repackaged_pct']>50 for r in rows)}/{n}"],
        ["R8-obfuscated (≥20% short class names)", f"{sum(r['r8_obfuscated']=='yes' for r in rows)}/{n} "
                                                    f"(partial 5–20%: {sum(r['r8_obfuscated']=='partial' for r in rows)}, no: {sum(r['r8_obfuscated']=='no' for r in rows)})"],
        ["Multi-dex (>1 dex)", f"{sum(r['dex_files']>1 for r in rows)}/{n}"],
        ["With native code", f"{sum(r['abis']!='none' for r in rows)}/{n}"],
        ["Signature verifies", f"{sum(r['sig_verifies']=='yes' for r in rows)}/{n}"],
    ]), ""]

    for key, title in (("minSdk", "minSdk"), ("targetSdk", "targetSdk")):
        c = Counter(int(r[key]) for r in rows if r[key].isdigit())
        L += [f"**{title} distribution:** " + ", ".join(f"API {k} (Android {ANDROID.get(k,'?')}): {v}" for k, v in sorted(c.items())), ""]
    libc = Counter(l for r in rows for l in r["libraries"].split(", ") if l)
    L += ["**Most common libraries:** " + ", ".join(f"{k} ({v})" for k, v in libc.most_common(20)), ""]
    if failed:
        L += ["**Not downloaded** (from `results.csv`): " + "; ".join(f"{f['label'] or f['package']} (`{f['package']}`, {f['source']}): {f['note']}" for f in failed), ""]

    srt = sorted(rows, key=lambda r: (r["source"], r["label"].lower()))
    L += ["## Apps", "", md_table(
        ["#", "App", "Package", "Version (code)", "Source", "Size MB", "minSdk", "targetSdk", "Compose", "R8 obf.", "ABIs"],
        [[i, r["label"], f"`{r['package']}`", f"{r['versionName']} ({r['versionCode']})", r["source"], r["file_mb"],
          f"{r['minSdk']} ({r['minSdk_android']})", f"{r['targetSdk']} ({r['targetSdk_android']})",
          r["compose_runtime"] or r["compose"], f"{r['r8_obfuscated']} ({r['obfuscated_pct']}%)" + (" repkg" if r["repackaged_pct"] > 50 else ""), r["abis"]]
         for i, r in enumerate(srt, 1)]), ""]

    L += ["## Code & size breakdown", "", md_table(
        ["App", "dex files", "dex MB", "classes", "app classes", "method refs", "native MB (.so)", "res MB", "assets MB", "layout XML", "UI toolkit"],
        [[r["label"], r["dex_files"], r["dex_mb"], r["classes"], r["app_classes"], r["method_refs"],
          f"{r['native_mb']} ({r['native_libs']})", r["res_mb"], r["assets_mb"], r["layout_xml"], r["ui_toolkit"]] for r in srt]), ""]

    L += ["## Manifest", "", md_table(
        ["App", "Activities (exp.)", "Services (exp.)", "Receivers (exp.)", "Providers (exp.)", "Perms", "Dangerous permissions", "Special access", "Cleartext", "allowBackup", "Debuggable", "Extras"],
        [[r["label"], f"{r['activities']} ({r['activities_exported']})", f"{r['services']} ({r['services_exported']})",
          f"{r['receivers']} ({r['receivers_exported']})", f"{r['providers']} ({r['providers_exported']})",
          r["permissions_count"], r["dangerous_permissions"] or "–", r["special_permissions"] or "–",
          r["usesCleartextTraffic"] or "–", r["allowBackup"] or "–", r["debuggable"] or "false",
          ", ".join(x for x, f in (("widget", r["widgets"]), ("IME", r["ime"]), ("launcher", r["launcher_app"]),
                                   ("netSecConfig", r["networkSecurityConfig"])) if f) or "–"]
         for r in srt]), ""]

    L += ["## Libraries & Jetpack versions", "", md_table(
        ["App", "Kotlin", "Compose runtime", "Material3", "Navigation-Compose", "Coroutines", "androidx artifacts", "Detected libraries"],
        [[r["label"], r["kotlin"], r["compose_runtime"] or "–", r["compose_material3"] or "–", r["navigation_compose"] or "–",
          r["coroutines"] or "–", r["androidx_artifacts"], r["libraries"] or "–"] for r in srt]), ""]

    L += ["## Signing & identity", "", md_table(
        ["App", "File", "Signer", "Schemes", "Verifies", "Cert SHA-256 (first 16)", "Locales", "Launcher activity"],
        [[r["label"], f"`{r['file']}`", r["signer_dn"], r["sig_schemes"], r["sig_verifies"], r["signer_sha256"][:16],
          r["locales"], f"`{r['launcher_activity']}`" if r["launcher_activity"] else "–"] for r in srt]), ""]

    L += ["## Notes on the columns", "",
          "- **Source**: taken from `playground/target-prepration/results/results.csv`. Google Play APKs are merged from splits and re-signed with the debug key (`CN=Android Debug`). F-Droid APKs keep their original signature.",
          "- **Size MB** is the APK file size. The dex, native, res and assets values are *uncompressed* sizes of those zip entries, so they can add up to more than the file size.",
          "- **R8 obf.** is the share of all dex classes with an R8-style simple name: 1–2 letters, 1–3 lowercase letters plus up to 3 digits (`fi0`), or GMS `zz…` (`yes` at 20% or more, `partial` from 5%). **repkg** marks apps with more than 50% of classes moved to the root package (R8 `-repackageclasses`). This is a heuristic, not proof of a particular R8/ProGuard configuration.",
          "- **Compose / Kotlin `yes (obf.)`**: no class names are left to match, but the dex still contains `AndroidComposeView` / `Compose Runtime` or `kotlin.jvm.internal` strings. Library versions are unknown for these apps, and so is library detection.",
          "- **app classes** are classes under the package name, or under its first two segments when the code lives in another namespace (for example a `.play` or `.release` suffix). Obfuscated apps move most code into short root packages, so this count can be low for them.",
          "- **Exported** counts only an explicit `android:exported=true`.",
          "- **UI toolkit**: Compose if the Compose runtime is present. \"+ Views\" if there are more than 15 `res/layout*` XMLs, which also counts library layouts.",
          "- **Detected libraries** come from class-name prefixes in the dex. Obfuscation can hide some of them.",
          "- Play APKs contain only the splits delivered for an arm64-v8a device profile, so their locales, densities and ABIs are limited to that profile.",
          ""]
    (out / "REPORT.md").write_text("\n".join(L))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-t", "--target", default=str(DEFAULT_TARGET))
    ap.add_argument("--results", default=str(DEFAULT_RESULTS), help="fetch_targets results.csv (for source/labels)")
    ap.add_argument("--report-dir", help="output folder (default: <target>/report)")
    args = ap.parse_args()
    if not (AAPT2 and APKSIGNER):
        sys.exit("aapt2/apksigner not found (Android SDK build-tools)")
    target = Path(args.target)
    out = Path(args.report_dir) if args.report_dir else target / "report"
    out.mkdir(parents=True, exist_ok=True)
    meta, failed = {}, []
    rp = Path(args.results)
    if rp.exists():
        for r in csv.DictReader(rp.open()):
            meta[r["package"]] = r
            if r["status"] == "failed":
                failed.append(r)
    apks = sorted(p for p in target.glob("*.apk") if not p.name.startswith("."))
    rows = []
    for i, apk in enumerate(apks, 1):
        pkg = re.match(r"^(.+?)-[^-]+(?:-[^-]+)*-\d+\.apk$", apk.name)
        pkg_guess = next((k for k in meta if apk.name.startswith(k + "-")), pkg.group(1) if pkg else "")
        print(f"[{i:>3}/{len(apks)}] {apk.name}", flush=True)
        try:
            rows.append(analyze(apk, meta.get(pkg_guess, {})))
        except Exception as e:
            print(f"    FAILED: {e}", flush=True)
    present = {r["package"] for r in rows}
    failed = [f for f in failed if f["package"] not in present]

    cols = list(rows[0].keys())
    with open(out / "apps.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    (out / "apps.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False))
    write_report(rows, failed, out, rp)
    print(f"\n{len(rows)} APKs -> {out / 'REPORT.md'}, apps.csv, apps.json")


if __name__ == "__main__":
    main()
