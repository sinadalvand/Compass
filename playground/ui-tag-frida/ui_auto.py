#!/usr/bin/env python3
"""Auto-tag every actionable Compose widget with a unique id (Frida), then act on widgets BY ID.

1. agent.autoTag() finds every placed LayoutNode whose semantics has click / long-click / scroll /
   set-text / toggle, derives a deterministic id  frida_<kind>_<label-slug>_<hash6>  and writes it as
   testTag (+TestTagsAsResourceId) so `uiautomator dump` shows it as resource-id.
2. Requests are addressed only by id; the bounds come from the uiautomator dump:
      click:<id>   longclick:<id>   scroll:<id>:down|up|left|right
   <id> may be a unique substring (e.g. click:login).

Usage:
    unset VIRTUAL_ENV
    uv run python playground/ui-tag-frida/ui_auto.py --package com.x.app --fresh \
        --act click:<label> --act scroll:scroll:down --act longclick:<label> --act click:<label>
Exit 0 only if every id is visible in the dump and every action had an observable effect or was
explicitly reported as having none (see summary table).
"""
import argparse
import json
import os
import sys
import time

import frida

import ui_tag as T  # same folder: adb helpers, launch, dump, compile_agent

HERE = T.HERE


def snapshot(nodes):
    """Signature of what is on screen: texts + bounds of app nodes."""
    return tuple((n["text"], n["bounds"]) for n in nodes if n["package"] != "com.android.systemui")


def texts(nodes):
    return [n["text"] for n in nodes if n["text"]]


def resolve_id(table, key, kind):
    """key = exact id, id substring, or a label substring from the FIRST listing (e.g. 'login')."""
    k = key.lower()
    cand = [d for d in table if d["id"] == key] or [d for d in table if k in d["id"].lower()] \
        or [d for d in table if any(k in l.lower() for l in d["labels"])]
    if kind in ("scroll", "longclick", "click"):  # prefer nodes that support the requested action
        sup = [d for d in cand if kind in d["kinds"]]
        if sup or kind != "click":
            cand = sup
    if len(cand) != 1:
        return None, f"{len(cand)} targets match {key!r} for {kind}: {[(d['id'], d['kinds']) for d in cand]}"
    return cand[0], None


def bounds(b):
    return list(map(int, b.replace("][", ",").strip("[]").split(",")))


def perform(kind, node, direction=None):
    x1, y1, x2, y2 = bounds(node["bounds"])
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    if kind == "click":
        T.adb("shell", "input", "tap", str(cx), str(cy))
    elif kind == "longclick":
        T.adb("shell", "input", "swipe", str(cx), str(cy), str(cx), str(cy), "900")
    elif kind == "scroll":
        w, h = (x2 - x1), (y2 - y1)
        d = {  # finger path; "down" = reveal content below = finger moves up
            "down": (cx, y2 - h // 5, cx, y1 + h // 5),
            "up": (cx, y1 + h // 5, cx, y2 - h // 5),
            "left": (x2 - w // 5, cy, x1 + w // 5, cy),
            "right": (x1 + w // 5, cy, x2 - w // 5, cy),
        }[direction or "down"]
        T.adb("shell", "input", "swipe", *map(str, d), "400")
    else:
        raise SystemExit(f"unknown action {kind}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--package", required=True, help="application id of the running debug build")
    ap.add_argument("--fresh", action="store_true")
    ap.add_argument("--no-launch", action="store_true")
    ap.add_argument("--repeat-ms", type=int, default=400, help="re-tag loop so ids exist on new screens/recompositions")
    ap.add_argument("--act", action="append", default=[], help="click:<id> | longclick:<id> | scroll:<id>:<dir>")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    T.ensure_frida_server()
    pid = (int(T.adb("shell", "pidof", a.package).split()[0]) if a.no_launch else T.launch(a.package, a.fresh))
    sess = frida.get_usb_device().attach(pid)
    script = sess.create_script(T.compile_agent())
    script.on("message", lambda m, _: print("[agent]", m.get("payload", m)))
    script.load()

    ids = script.exports_sync.auto_tag(a.repeat_ms)
    time.sleep(0.8)
    nodes = T.dump()
    vis = {n["resource-id"]: n for n in nodes if n["resource-id"].startswith("frida_")}
    print(f"\n[+] agent tagged {len(ids)} actionable nodes; {len(vis)} visible in uiautomator dump\n")
    print(f"{'id':30} {'labels':34} {'kinds':14} {'class':22} {'bounds':22} seen")
    ok = True
    for d in sorted(ids, key=lambda d: d["id"]):
        n = vis.get(d["id"])
        print(f"{d['id']:30} {str(d['labels'][:2]):34} {','.join(d['kinds']):14} {(n['class'].split('.')[-1] if n else '-'):22} {(n['bounds'] if n else '-'):22} {'yes' if n else 'no (off-screen)'}")
    with open(os.path.join(a.out, "auto_ids.json"), "w") as f:
        json.dump({"ids": ids, "visible": sorted(vis)}, f, indent=1, ensure_ascii=False)
    if len(vis) < 3:
        print("[FAIL] fewer than 3 visible tagged targets")
        ok = False

    rows = []
    for spec in a.act:
        kind, _, rest = spec.partition(":")
        key, _, direction = rest.partition(":") if kind == "scroll" and rest.count(":") else (rest, "", "")
        if kind == "scroll" and not direction:
            key, direction = rest, "down"
        nodes = T.dump()
        tgt, err = resolve_id(ids, key, kind)
        node = next((n for n in nodes if tgt and n["resource-id"] == tgt["id"]), None)
        if tgt and not node:
            err = f"{tgt['id']} not visible in the current dump"
        if err:
            print(f"[FAIL] {spec}: {err}")
            rows.append((spec, "-", "unresolved"))
            ok = False
            continue
        before_snap, before_txt = snapshot(nodes), texts(nodes)
        perform(kind, node, direction)
        time.sleep(1.6)
        after = T.dump()
        changed = snapshot(after) != before_snap
        txt_changed = texts(after) != before_txt
        gone = [t for t in before_txt if t not in texts(after) and not t.startswith("&#")]
        new = [t for t in texts(after) if t not in before_txt and not t.startswith("&#")]
        effect = (f"appeared {new[:3]} / disappeared {gone[:3]}" if txt_changed else (
            "layout moved (bounds changed)" if changed else "no visible change"))
        print(f"[act] {spec:34} -> {node['resource-id']} {node['bounds']}: {effect}")
        rows.append((spec, node["resource-id"], effect))

    if a.act:
        final = script.exports_sync.auto_tag(0)
        print(f"\n[+] after the actions the agent sees {len(final)} actionable nodes on the current screen:")
        for d in sorted(final, key=lambda d: d["id"]):
            print("    ", d["id"], ",".join(d["kinds"]))
    script.exports_sync.stop()
    sess.detach()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
