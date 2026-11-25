#!/usr/bin/env python3
"""Drive a static dex-graph-route route on the device, step by step, with ids injected by Frida.

  0. make sure the emulator runs (start the AVD and wait for boot), frida-server runs, the APK is
     installed (same file as the static analysis), then launch the app (fresh data by default)
  1. Frida agent (agent/agent.js):
       1.0 generates a random unique id <rid> per route step
       1.1 tags the step's screen as <rid>-screen
       1.2 tags the step's widget(s) as <rid>-button-<x>
     (re-applied every --repeat-ms: Compose rebuilds semantics on recomposition)
  2. uiautomator dump
  3. wait --wait seconds (2)
  4. act on the widget found BY ITS ID (tap; text-input = tap + type text)
  5. back to 2 for the next step, until the end of the route
  Each step is first VERIFIED: its <rid>-screen tag must be in the dump (we are on that screen).

usage: python route_frida.py <app.apk> <*.route-instr.json> <*.summary.json> [--path path_0]
                             [--avd Resizable_Device] [--wait 2] [--step-timeout 40] [--no-fresh]
                             [--input-text dgr] [--repeat-ms 400] [--out-dir runs]
writes <out-dir>/<stamp>_<target>_<path>/{run.json, frida-instr.json, plan.json, step*.xml}
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess as sp
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "Library/Android/sdk")
os.environ["PATH"] = os.pathsep.join([str(SDK / "platform-tools"), str(SDK / "emulator"), os.environ["PATH"]])
FRIDA_SERVER = "/data/local/tmp/frida-server"
WIDGET_KINDS = ("ui-event", "ui-event-unresolved", "lambda")


def log(*a):
    print("[route-frida]", *a, flush=True)


def adb(*a, timeout=60) -> str:
    return sp.run(["adb", *a], capture_output=True, text=True, timeout=timeout).stdout


# ---------------------------------------------------------------- 0. device
def ensure_emulator(avd: str, boot_timeout=240):
    devs = [l for l in adb("devices").splitlines()[1:] if l.strip().endswith("device")]
    if not devs:
        if not shutil.which("emulator"):
            sys.exit("no device and no `emulator` binary on PATH")
        log(f"starting emulator {avd}")
        sp.Popen(["emulator", "-avd", avd, "-no-snapshot-save", "-no-boot-anim"],
                 stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)
        adb("wait-for-device", timeout=boot_timeout)
    t0 = time.time()
    while adb("shell", "getprop", "sys.boot_completed").strip() != "1":
        if time.time() - t0 > boot_timeout:
            sys.exit("emulator did not finish booting")
        time.sleep(2)
    log("device ready:", adb("shell", "getprop", "ro.product.model").strip(),
        "API", adb("shell", "getprop", "ro.build.version.sdk").strip())


def ensure_frida_server():
    if adb("shell", "pidof", "frida-server").strip():
        return
    adb("root")
    time.sleep(2)
    sp.Popen(["adb", "shell", f"nohup {FRIDA_SERVER} -D >/dev/null 2>&1 &"])
    for _ in range(10):
        time.sleep(1)
        if adb("shell", "pidof", "frida-server").strip():
            log("frida-server started")
            return
    sys.exit(f"frida-server is not running ({FRIDA_SERVER} on the device)")


def md5(path: Path) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def ensure_installed(apk: Path, pkg: str):
    """The app on the device must be the very APK the route was computed from."""
    path = adb("shell", "pm", "path", pkg).strip().splitlines()
    base = next((p[8:] for p in path if p.endswith("base.apk")), None)
    if base and adb("shell", "md5sum", base).split()[:1] == [md5(apk)]:
        return "already installed (same APK)"
    log(f"installing {apk.name} ({'replacing a different build' if base else 'new'})")
    out = sp.run(["adb", "install", "-r", str(apk)], capture_output=True, text=True, timeout=300)
    if "Success" not in out.stdout:
        sys.exit(f"adb install failed: {out.stdout}{out.stderr}")
    return "installed"


def launch(pkg: str, fresh: bool) -> int:
    adb("shell", "am", "force-stop", pkg)
    if fresh:
        adb("shell", "pm", "clear", pkg)
    adb("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
    for _ in range(40):
        time.sleep(0.5)
        pid = adb("shell", "pidof", pkg).strip()
        if pid:
            return int(pid.split()[0])
    sys.exit(f"{pkg} did not start")


# ---------------------------------------------------------------- 2. dump
def dump(save: Path | None = None) -> list[dict]:
    for _ in range(5):
        out = adb("shell", "uiautomator", "dump", "/sdcard/dgr_frida.xml")
        if "dumped to" in out:
            xml = adb("exec-out", "cat", "/sdcard/dgr_frida.xml")
            xml = xml[xml.find("<?xml"):]
            if save:
                save.write_text(xml)
            return [n.attrib for n in ET.fromstring(xml).iter("node")]
        time.sleep(1)
    sys.exit("uiautomator dump failed")


def bounds(b: str) -> tuple[int, int, int, int]:
    return tuple(map(int, b.replace("][", ",").strip("[]").split(",")))  # type: ignore


# ---------------------------------------------------------------- plan
def build_plan(path: dict, runtime: dict) -> dict:
    steps = []
    for r in path["route"]:
        act = r["action"]
        widget = [dict(m, key=f"{r['step']}:w:{n}") for n, m in enumerate(act.get("match", []))] \
            if act["kind"] in WIDGET_KINDS else []
        screen = [dict(m, key=f"{r['step']}:s:{n}") for n, m in enumerate(r.get("screen_handlers", []))]
        screen += [dict(m, key=f"{r['step']}:s:w{n}") for n, m in enumerate(act.get("match", []))
                   if not any(m["dotted"] == x["dotted"] and m["class_id"] == x["class_id"] for x in screen)]
        steps.append({"step": r["step"], "screen_route": r["screen"], "action_kind": act["kind"],
                      "event": act.get("event"), "widget": widget, "screen": screen, "screen_min_hits": 1})
    return {"runtime": runtime, "steps": steps}


def tagged(nodes: list[dict], tag: str) -> list[dict]:
    return [n for n in nodes if n.get("resource-id") == tag]


def inside(n: dict, box: tuple) -> bool:
    x1, y1, x2, y2 = bounds(n["bounds"])
    return x1 >= box[0] and y1 >= box[1] and x2 <= box[2] and y2 <= box[3]


def tap(n: dict) -> tuple[int, int]:
    x1, y1, x2, y2 = bounds(n["bounds"])
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    adb("shell", "input", "tap", str(cx), str(cy))
    return cx, cy


def satisfy_guards(nodes: list[dict], screen: dict, wait: float) -> list[dict]:
    """The route's widget is disabled: the static route does not model UI guards (e.g. an
    'I agree' checkbox that enables 'Accept'). Tick every unchecked checkbox / switch on the screen."""
    box = bounds(screen["bounds"])
    done = []
    for n in nodes:
        if n.get("checkable") == "true" and n.get("checked") == "false" and n.get("enabled") == "true" and inside(n, box):
            xy = tap(n)
            done.append({"tick": n.get("text") or n.get("content-desc") or n.get("class"), "at": list(xy)})
            time.sleep(0.6)
    if done:
        time.sleep(wait)
    return done


def scroll_screen(screen: dict):
    x1, y1, x2, y2 = bounds(screen["bounds"])
    cx, h = (x1 + x2) // 2, y2 - y1
    adb("shell", "input", "swipe", str(cx), str(y2 - h // 4), str(cx), str(y1 + h // 4), "400")


def ui_sig(nodes: list[dict]) -> tuple:
    return tuple((n.get("text"), n.get("bounds")) for n in nodes if n.get("package") != "com.android.systemui")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk")
    ap.add_argument("instr")
    ap.add_argument("summary")
    ap.add_argument("--path", default="path_0")
    ap.add_argument("--avd", default="Resizable_Device")
    ap.add_argument("--wait", type=float, default=2.0, help="seconds between dump and action (step 3)")
    ap.add_argument("--step-timeout", type=float, default=40.0, help="give up on a step after this many seconds")
    ap.add_argument("--repeat-ms", type=int, default=400, help="agent re-tag period")
    ap.add_argument("--no-fresh", action="store_true", help="do not clear app data before launching")
    ap.add_argument("--input-text", default="dgr", help="text typed for text-input steps")
    ap.add_argument("--out-dir", default=str(HERE / "runs"))
    a = ap.parse_args()

    import frida

    apk = Path(a.apk).resolve()
    instr = json.loads(Path(a.instr).read_text())
    summary = json.loads(Path(a.summary).read_text())
    target = next(iter(instr))
    if a.path not in instr[target]:
        sys.exit(f"{a.path} not in {a.instr} (has {', '.join(instr[target])})")
    path = instr[target][a.path]
    pkg = summary["package_name"]
    plan = build_plan(path, summary["frida_runtime"])
    if path.get("origin") != "app-start":
        log(f"WARNING: route origin is {path.get('origin')!r}; the steps before its first screen are unknown")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = Path(a.out_dir) / f"{stamp}_{re.sub(r'[^A-Za-z0-9]+', '_', target).strip('_')[:40]}_{a.path}"
    out.mkdir(parents=True, exist_ok=True)
    run = {"apk": str(apk), "package": pkg, "target": target, "path": a.path, "origin": path.get("origin"),
           "wait_seconds": a.wait, "steps": [], "result": None}

    # 0. device + app
    ensure_emulator(a.avd)
    ensure_frida_server()
    run["install"] = ensure_installed(apk, pkg)
    pid = launch(pkg, not a.no_fresh)
    log(f"{pkg} pid={pid} (fresh={not a.no_fresh})")
    time.sleep(3)                                            # first frame

    # 1. agent: ids (1.0) + tags (1.1, 1.2)
    sess = frida.get_usb_device().attach(pid)
    script = sess.create_script(frida.Compiler().build(str(HERE / "agent" / "agent.js"), project_root=str(HERE)))
    script.on("message", lambda m, _: log("agent:", m.get("payload", m)))
    script.load()
    ids = script.exports_sync.init(plan)
    for st, i in zip(plan["steps"], ids):
        st.update(rid=i["rid"])
    (out / "plan.json").write_text(json.dumps(plan, indent=1))
    first = script.exports_sync.start(a.repeat_ms)
    log(f"agent: {first['live_nodes']} layout nodes, {first['actionable']} actionable, parent field {first['parent_field']}")

    # ids into the route objects
    tagged_instr = copy.deepcopy(instr)
    troute = tagged_instr[target][a.path]["route"]
    for r, i in zip(troute, ids):
        r["id"] = i["rid"]
        r["screen_tag"] = i["screen_tag"]
        if r["action"]["kind"] in WIDGET_KINDS and r["action"].get("match"):
            r["action"]["button_tag"] = f"{i['button_tag_prefix']}0"

    # 2-5. walk the route
    ok = True
    for st, r in zip(plan["steps"], troute):
        rid = st["rid"]
        stag, btag = f"{rid}-screen", f"{rid}-button-0"
        need_widget = bool(st["widget"])
        rec = {"step": st["step"], "screen": st["screen_route"], "id": rid, "screen_tag": stag,
               "button_tag": btag if need_widget else None, "action_kind": st["action_kind"], "event": st["event"]}
        log(f"step {st['step']}: {st['screen_route']}  expect {stag}" + (f" + {btag}" if need_widget else ""))
        t0, n, scrolls = time.time(), 0, 0
        while True:
            n += 1
            nodes = dump(out / f"step{st['step']}_dump{n}.xml")                # 2. dump
            s_nodes, b_nodes = tagged(nodes, stag), tagged(nodes, btag)
            if s_nodes and (b_nodes or not need_widget):
                break
            if time.time() - t0 > a.step_timeout:
                break
            if s_nodes and need_widget and n >= 2 and scrolls < 4:            # on the screen, widget not visible
                scroll_screen(s_nodes[0])
                scrolls += 1
            time.sleep(a.wait)                                                 # 3. wait, then dump again
        rec["scrolls"] = scrolls
        rec.update(screen_verified=bool(s_nodes), widget_found=bool(b_nodes) if need_widget else None,
                   dumps=n, seconds_to_verify=round(time.time() - t0, 1),
                   tags_in_dump=sorted({x["resource-id"] for x in nodes if x.get("resource-id", "").startswith(tuple(s["rid"] for s in plan["steps"]))}))
        r["verified"] = rec["screen_verified"]
        if not s_nodes or (need_widget and not b_nodes):
            rec["error"] = (f"screen tag {stag} not in the dump" if not s_nodes else f"widget tag {btag} not in the dump") \
                + f" after {rec['seconds_to_verify']}s"
            log("  FAIL:", rec["error"])
            run["steps"].append(rec)
            ok = False
            break
        log(f"  verified {stag}" + (f"; widget {btag} at {b_nodes[0]['bounds']}" if need_widget else ""))
        time.sleep(a.wait)                                                     # 3. wait 2 s
        before = dump()
        if need_widget:                                                        # 4. act by id
            b = tagged(before, btag) or b_nodes
            if b[0].get("enabled") == "false":
                rec["guards"] = satisfy_guards(before, tagged(before, stag)[0] if tagged(before, stag) else s_nodes[0], a.wait)
                log(f"  {btag} is disabled; guard handling: {rec['guards'] or 'nothing to tick'}")
                before = dump(out / f"step{st['step']}_after_guards.xml")
                b = tagged(before, btag) or b
                if b[0].get("enabled") == "false":
                    rec["error"] = f"widget {btag} stays disabled (unsatisfied guard)"
                    log("  FAIL:", rec["error"])
                    run["steps"].append(rec)
                    ok = False
                    break
            cx, cy = tap(b[0])
            rec["action"] = {"tap": [cx, cy], "bounds": b[0]["bounds"], "class": b[0].get("class")}
            if st["event"] == "text-input":
                time.sleep(0.5)
                adb("shell", "input", "text", a.input_text)
                rec["action"]["typed"] = a.input_text
            r["action"]["performed"] = rec["action"]
            log(f"  {st['event'] or 'tap'} {btag} at ({cx},{cy})")
        else:
            rec["action"] = {"none": f"{st['action_kind']}: the target runs when the screen is shown"}
            log(f"  no widget action ({st['action_kind']})")
        run["steps"].append(rec)                                               # 5. next step

    # after the last action: did it have a visible effect?
    time.sleep(a.wait)
    final = dump(out / "final.xml")
    if ok and run["steps"]:
        last = run["steps"][-1]
        still = bool(tagged(final, last["screen_tag"]))
        changed = ui_sig(final) != ui_sig(before)
        last["effect"] = ("left the screen" if not still else "UI changed on the same screen" if changed
                          else "no visible change")
        log(f"  effect of the last action: {last['effect']}")
    run["final"] = {"texts": [n["text"] for n in final if n.get("text")][:20],
                    "route_tags": sorted({n["resource-id"] for n in final if re.match(r"^[0-9a-f]{8}-", n.get("resource-id", ""))})}
    run["agent_last_scan"] = script.exports_sync.status()
    if ok and run["steps"] and run["steps"][-1].get("effect") == "no visible change" and run["steps"][-1].get("button_tag"):
        run["result"] = "completed, but the last action had no visible effect"
    else:
        run["result"] = "completed" if ok else f"failed at step {run['steps'][-1]['step']}"
    script.exports_sync.stop()
    sess.detach()

    (out / "run.json").write_text(json.dumps(run, indent=1, ensure_ascii=False))
    (out / "frida-instr.json").write_text(json.dumps(tagged_instr, indent=1, ensure_ascii=False))
    log(f"result: {run['result']}  ({len(run['steps'])}/{len(plan['steps'])} steps)")
    log(f"-> {out}/run.json, frida-instr.json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
