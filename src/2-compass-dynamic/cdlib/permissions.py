"""Permissions and special access an app asks for, granted right after install and before the app
ever starts (and again after every `pm clear`, which resets runtime permissions).

Detection: the APK manifest (androguard)
  - <uses-permission>                          -> runtime grants (pm grant; non-runtime ones fail harmlessly)
  - special-access permissions                 -> app-ops / settings (SPECIAL below)
  - <service android:permission=BIND_NOTIFICATION_LISTENER_SERVICE>  -> notification listener
  - <service android:permission=BIND_ACCESSIBILITY_SERVICE>          -> accessibility service
  - <receiver android:permission=BIND_DEVICE_ADMIN>                  -> device admin
  - REQUEST_IGNORE_BATTERY_OPTIMIZATIONS / any app                   -> battery whitelist
Everything is applied in ONE shell call and then verified (dumpsys package / appops get)."""
from __future__ import annotations

import re
from pathlib import Path

from loguru import logger

NS = "{http://schemas.android.com/apk/res/android}"

# special-access permission -> app-op that the Settings "special app access" screen toggles
SPECIAL = {
    "android.permission.SYSTEM_ALERT_WINDOW": "SYSTEM_ALERT_WINDOW",
    "android.permission.WRITE_SETTINGS": "WRITE_SETTINGS",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "MANAGE_EXTERNAL_STORAGE",
    "android.permission.PACKAGE_USAGE_STATS": "GET_USAGE_STATS",
    "android.permission.REQUEST_INSTALL_PACKAGES": "REQUEST_INSTALL_PACKAGES",
    "android.permission.SCHEDULE_EXACT_ALARM": "SCHEDULE_EXACT_ALARM",
    "android.permission.MANAGE_MEDIA": "MANAGE_MEDIA",
    "android.permission.ACCESS_NOTIFICATION_POLICY": None,          # DND access: cmd notification allow_dnd
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": None,  # deviceidle whitelist
    "android.permission.USE_FULL_SCREEN_INTENT": "USE_FULL_SCREEN_INTENT",
    "android.permission.MANAGE_ONGOING_CALLS": "MANAGE_ONGOING_CALLS",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED": None,
}
ALWAYS_APPOPS = ("RUN_IN_BACKGROUND", "RUN_ANY_IN_BACKGROUND", "PICTURE_IN_PICTURE", "ACCESS_RESTRICTED_SETTINGS")


def analyse(apk: Path) -> dict:
    from androguard.core.apk import APK
    a = APK(str(apk))
    pkg = a.get_package()
    perms = sorted(set(a.get_permissions()))
    man = a.get_android_manifest_xml()
    app = man.find("application")

    def comps(tag: str, bind: str) -> list[str]:
        out = []
        for el in (app.findall(tag) if app is not None else []):
            if el.get(NS + "permission") == bind:
                name = el.get(NS + "name") or ""
                if name.startswith("."):
                    name = pkg + name
                elif "." not in name:
                    name = f"{pkg}.{name}"
                out.append(f"{pkg}/{name}")
        return out

    plan = {
        "package": pkg,
        "requested": perms,
        "runtime_candidates": [p for p in perms if p.startswith("android.permission.") and p not in SPECIAL],
        "appops": sorted({op for p, op in SPECIAL.items() if p in perms and op}),
        "notification_listeners": comps("service", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"),
        "accessibility_services": comps("service", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
        "device_admins": comps("receiver", "android.permission.BIND_DEVICE_ADMIN"),
        "dnd": "android.permission.ACCESS_NOTIFICATION_POLICY" in perms,
        "battery_whitelist": True,                       # harmless; keeps background work running
    }
    # POST_NOTIFICATIONS is runtime on API 33+: keep it in the runtime list (pm grant works)
    return plan


def script(plan: dict) -> str:
    """One shell script that applies the plan and prints one status line per item."""
    pkg = plan["package"]
    lines = []
    for p in plan["runtime_candidates"]:
        lines.append(f"pm grant {pkg} {p} >/dev/null 2>&1 && echo 'grant ok {p}' || echo 'grant no {p}'")
    for op in list(plan["appops"]) + list(ALWAYS_APPOPS):
        lines.append(f"appops set {pkg} {op} allow >/dev/null 2>&1 && echo 'appop ok {op}' || echo 'appop no {op}'")
    for c in plan["notification_listeners"]:
        lines.append(f"cmd notification allow_listener {c} >/dev/null 2>&1 && echo 'listener ok {c}' || echo 'listener no {c}'")
    if plan["dnd"]:
        lines.append(f"cmd notification allow_dnd {pkg} >/dev/null 2>&1 && echo 'dnd ok' || echo 'dnd no'")
    if plan["accessibility_services"]:
        svcs = ":".join(plan["accessibility_services"])
        lines.append("cur=$(settings get secure enabled_accessibility_services); "
                     f"if [ \"$cur\" = null ] || [ -z \"$cur\" ]; then new='{svcs}'; else new=\"$cur:{svcs}\"; fi; "
                     "settings put secure enabled_accessibility_services \"$new\" && settings put secure accessibility_enabled 1 "
                     f"&& echo 'a11y ok {svcs}' || echo 'a11y no {svcs}'")
    for c in plan["device_admins"]:
        lines.append(f"dpm set-active-admin --user 0 {c} >/dev/null 2>&1 && echo 'admin ok {c}' || echo 'admin no {c}'")
    if plan["battery_whitelist"]:
        lines.append(f"dumpsys deviceidle whitelist +{pkg} >/dev/null 2>&1 && echo 'battery ok' || echo 'battery no'")
    return "; ".join(lines)


def apply(device, plan: dict, verify: bool = True) -> dict:
    out = device.sh(script(plan), timeout=120)
    res = {"granted": [], "not_grantable": [], "appops": [], "special": [], "failed": []}
    for line in out.splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 2:
            continue
        kind, st = parts[0], parts[1]
        what = parts[2] if len(parts) > 2 else kind
        if kind == "grant":
            (res["granted"] if st == "ok" else res["not_grantable"]).append(what)
        elif kind == "appop":
            (res["appops"] if st == "ok" else res["failed"]).append(f"appop {what}")
        else:
            (res["special"] if st == "ok" else res["failed"]).append(f"{kind} {what}")
    if verify:
        dump = device.sh(f"dumpsys package {plan['package']}", timeout=30)
        res["runtime_granted_true"] = sorted(set(re.findall(r"(android\.permission\.[A-Z_]+): granted=true", dump)))
        res["runtime_granted_false"] = sorted(set(re.findall(r"(android\.permission\.[A-Z_]+): granted=false", dump)))
    return res


def revoke_admins(device, plan: dict):
    """Device admins block uninstall: remove them before purging."""
    for c in plan.get("device_admins") or []:
        device.sh(f"dpm remove-active-admin --user 0 {c}", timeout=20)
    if plan.get("accessibility_services"):
        cur = device.sh("settings get secure enabled_accessibility_services", timeout=10).strip()
        keep = [x for x in cur.split(":") if x and x != "null" and x not in plan["accessibility_services"]]
        device.sh(f"settings put secure enabled_accessibility_services '{':'.join(keep)}'" if keep
                  else "settings delete secure enabled_accessibility_services", timeout=10)
