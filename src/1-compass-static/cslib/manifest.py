"""v5: the app's manifest components (activity, activity-alias, service, receiver, provider, application).

Component class names survive R8 (the manifest refers to them), so this is the same for noR8 and R8full.
Per component: type, class descriptor, exported (explicit, or implied by an intent filter before
API 31), enabled, permission, intent filters (actions / categories / data), provider authorities,
launcher (MAIN + LAUNCHER filter), the process it runs in, and whether it comes from a library
(package outside the app's own; informational only)."""
from __future__ import annotations

NS = "{http://schemas.android.com/apk/res/android}"
TAGS = {"activity": "activity", "activity-alias": "activity", "service": "service", "receiver": "receiver",
        "provider": "provider"}


def _full(pkg: str, name: str | None) -> str | None:
    if not name:
        return None
    if name.startswith("."):
        return pkg + name
    return name if "." in name else f"{pkg}.{name}"


def desc(dotted: str) -> str:
    return "L" + dotted.replace(".", "/") + ";"


def _bool(v: str | None) -> bool | None:
    if v is None:
        return None
    return str(v).lower() in ("true", "1", "0xffffffff", "-1")


def components(apk) -> dict:
    """{class descriptor: [component info, ...]} (an alias points at its target activity's class)."""
    pkg = apk.get_package()
    root = apk.get_android_manifest_xml()
    out: dict[str, list] = {}
    app = root.find("application") if root is not None else None
    if app is None:
        return out
    try:
        target_sdk = int(apk.get_effective_target_sdk_version() or 0)
    except Exception:
        target_sdk = 0
    an = _full(pkg, app.get(NS + "name"))
    if an:
        out.setdefault(desc(an), []).append({"type": "application", "name": an, "exported": None,
                                             "launcher": False, "filters": [], "library": not an.startswith(pkg)})
    for el in app:
        tag = el.tag if isinstance(el.tag, str) else ""
        if tag not in TAGS:
            continue
        name = _full(pkg, el.get(NS + "name"))
        target = _full(pkg, el.get(NS + "targetActivity")) if tag == "activity-alias" else name
        if not target:
            continue
        filters = []
        for f in el.findall("intent-filter"):
            filters.append({
                "actions": [a.get(NS + "name") for a in f.findall("action") if a.get(NS + "name")],
                "categories": [c.get(NS + "name") for c in f.findall("category") if c.get(NS + "name")],
                "data": [{k.replace(NS, ""): v for k, v in d.attrib.items()} for d in f.findall("data")]})
        exp = _bool(el.get(NS + "exported"))
        implied = exp is None
        if exp is None:
            exp = bool(filters) if (tag != "provider" or target_sdk >= 17) else True
        launcher = any("android.intent.action.MAIN" in f["actions"] and
                       ("android.intent.category.LAUNCHER" in f["categories"]
                        or "android.intent.category.LEANBACK_LAUNCHER" in f["categories"]) for f in filters)
        info = {"type": TAGS[tag], "name": name, "exported": exp, "exported_implied": implied,
                "enabled": _bool(el.get(NS + "enabled")) is not False, "permission": el.get(NS + "permission"),
                "launcher": launcher, "filters": filters, "library": not target.startswith(pkg)}
        if tag == "activity-alias":
            info["alias_of"] = target
        if el.get(NS + "process"):
            info["process"] = el.get(NS + "process")
        if tag == "provider":
            info["authorities"] = [a for a in (el.get(NS + "authorities") or "").split(";") if a]
        if tag == "service" and el.get(NS + "foregroundServiceType"):
            info["foreground_service_type"] = el.get(NS + "foregroundServiceType")
        out.setdefault(desc(target), []).append(info)
    return out


def adb_trigger(pkg: str, comp: dict, method: str | None = None) -> dict:
    """How the dynamic phase can start this component (rooted device: non-exported ones too, as root)."""
    t, name = comp["type"], comp.get("alias_of") or comp["name"]
    cn = f"{pkg}/{name}"
    act = next((a for f in comp.get("filters", []) for a in f["actions"]), None)
    pre = "" if comp.get("exported") else "su -c "
    if t == "activity":
        cmd = f"{pre}am start -n {cn}" + (f" -a {act}" if act and not comp.get("launcher") else "")
        how = "launch the app (launcher activity)" if comp.get("launcher") else "start the activity"
    elif t == "service":
        cmd = f"{pre}am start-foreground-service -n {cn}" + (f" -a {act}" if act else "")
        how = "start / bind the service" + (" (onBind needs a client: bindService)" if method and "onBind" in method else "")
    elif t == "receiver":
        cmd = f"{pre}am broadcast -n {cn}" + (f" -a {act}" if act else "")
        how = "send a broadcast to the receiver"
    elif t == "provider":
        auth = (comp.get("authorities") or ["<authority>"])[0]
        verb = "query"
        for v in ("insert", "update", "delete", "call", "getType", "openFile"):
            if method and f"->{v}(" in method:
                verb = {"getType": "query", "openFile": "read"}.get(v, v)
        cmd = f"{pre}content {verb} --uri content://{auth}"
        how = "call the content provider (provider onCreate runs at process start)"
    else:                                           # application
        cmd = f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1"
        how = "start the app process (Application callbacks run at process start)"
    return {"how": how, "adb": cmd}
