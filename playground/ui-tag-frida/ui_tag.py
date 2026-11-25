#!/usr/bin/env python3
"""Inject a testTag into a live Jetpack Compose widget with Frida and see it in UiAutomator.

Standalone: needs only `frida` (17.x), `adb`, a rooted emulator running frida-server, and node/npm
(for the frida-java-bridge dependency, `npm install` in this folder).

Usage:
    unset VIRTUAL_ENV
    uv run python playground/ui-tag-frida/ui_tag.py --package com.x.app --fresh --tap \
        --rule 'Text : \\[Login\\]=login_btn' [--rule ...]
A rule is  <regex on the node's SemanticsConfiguration string>=<tag>[@self].
By default the tag goes on the nearest clickable ancestor of the matching node (the "button");
append @self to tag the matching node itself. Use --list to print the live configs to build regexes.

Exit code 0 only if every tag shows up as resource-id in `uiautomator dump`.
"""
import argparse
import os
import subprocess as sp
import sys
import time
import xml.etree.ElementTree as ET

import frida

HERE = os.path.dirname(os.path.abspath(__file__))


def adb(*a, timeout=60):
    return sp.run(["adb", *a], capture_output=True, text=True, timeout=timeout).stdout


def ensure_frida_server():
    if adb("shell", "pidof", "frida-server").strip():
        return
    adb("root")
    time.sleep(2)
    sp.Popen(["adb", "shell", "nohup /data/local/tmp/frida-server -D >/dev/null 2>&1 &"])
    time.sleep(2)
    if not adb("shell", "pidof", "frida-server").strip():
        sys.exit("frida-server is not running on the device (/data/local/tmp/frida-server)")


def launch(pkg, fresh):
    adb("shell", "am", "force-stop", pkg)
    if fresh:
        adb("shell", "pm", "clear", pkg)
    adb("shell", "monkey", "-p", pkg, "1")
    for _ in range(30):
        time.sleep(0.5)
        pid = adb("shell", "pidof", pkg).strip()
        if pid:
            time.sleep(4)  # let Compose compose the first frame
            return int(pid.split()[0])
    sys.exit(f"{pkg} did not start")


def dump():
    """One uiautomator dump -> list of node attribute dicts (retries on 'idle state' errors)."""
    for _ in range(5):
        out = adb("shell", "uiautomator", "dump", "/sdcard/ui_tag.xml")
        if "dumped to" in out:
            xml = adb("exec-out", "cat", "/sdcard/ui_tag.xml")
            return [n.attrib for n in ET.fromstring(xml[xml.find("<?xml"):]).iter("node")]
        time.sleep(1)
    sys.exit("uiautomator dump failed")


def center(bounds):
    x1, y1, x2, y2 = map(int, bounds.replace("][", ",").strip("[]").split(","))
    return (x1 + x2) // 2, (y1 + y2) // 2


def compile_agent():
    c = frida.Compiler()
    return c.build(os.path.join(HERE, "agent.js"), project_root=HERE)


def parse_rule(s):
    body, _, climb = s.partition("@")
    match, _, tag = body.rpartition("=")
    if not match or not tag:
        sys.exit(f"bad --rule {s!r}: expected REGEX=TAG[@self]")
    return {"match": match, "tag": tag, "climb": climb or "clickable"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--package", required=True, help="application id of the running debug build")
    ap.add_argument("--rule", action="append", help="REGEX=TAG[@self]; repeatable (required unless --list)")
    ap.add_argument("--fresh", action="store_true", help="pm clear + relaunch first (back to the first screen)")
    ap.add_argument("--no-launch", action="store_true", help="attach to the already running app")
    ap.add_argument("--list", action="store_true", help="print live semantics configs and exit")
    ap.add_argument("--repeat-ms", type=int, default=0, help="re-apply tags every N ms (survive recomposition)")
    ap.add_argument("--tap", action="store_true", help="after verifying, tap the element found BY ITS TAG")
    ap.add_argument("--out", default=os.path.join(HERE, "out"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)

    ensure_frida_server()
    pid = None
    if args.no_launch:
        pid = int((adb("shell", "pidof", args.package).strip() or "0").split()[0]) or sys.exit("app not running")
    else:
        pid = launch(args.package, args.fresh)
    print(f"[+] {args.package} pid={pid}")

    dev = frida.get_usb_device()
    sess = dev.attach(pid)
    script = sess.create_script(compile_agent())
    script.on("message", lambda m, _: print("[agent]", m.get("payload", m)))
    script.load()

    if args.list:
        print("\n".join(script.exports_sync.list()))
        return 0

    if not args.rule:
        ap.error("--rule is required unless --list is given")
    rules = [parse_rule(r) for r in args.rule]
    before = {n["resource-id"] for n in dump()}
    print("[+] resource-ids BEFORE injection:", sorted(i for i in before if i and not i.startswith("android:")) or "none")
    for d in script.exports_sync.tag(rules, args.repeat_ms):
        print("[+] injected:", d)

    nodes = dump()
    with open(os.path.join(args.out, "after.xml"), "w") as f:
        f.write(adb("exec-out", "cat", "/sdcard/ui_tag.xml"))
    ok = True
    for r in rules:
        hit = [n for n in nodes if n["resource-id"] == r["tag"]]
        if hit:
            n = hit[0]
            print(f"[OK] UiAutomator sees resource-id={r['tag']!r} class={n['class']} clickable={n['clickable']} bounds={n['bounds']}")
        else:
            ok = False
            print(f"[FAIL] tag {r['tag']!r} not visible in uiautomator dump")

    if ok and args.tap:
        n = next(n for n in nodes if n["resource-id"] == rules[0]["tag"])
        x, y = center(n["bounds"])
        print(f"[+] tapping the node located by tag {rules[0]['tag']!r} at ({x},{y})")
        adb("shell", "input", "tap", str(x), str(y))
        time.sleep(2)
        texts = [n["text"] for n in dump() if n["text"]]
        print("[+] screen texts after tap:", texts[:6])
        time.sleep(1.5)
        now = {n["resource-id"] for n in dump()}
        for r in rules:
            state = "still present" if r["tag"] in now else "GONE (recomposed; use --repeat-ms to re-apply)"
            print(f"[+] after recomposition, tag {r['tag']!r}: {state}")
            ok = ok and (r["tag"] in now or args.repeat_ms == 0)
    script.exports_sync.stop()
    sess.detach()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
