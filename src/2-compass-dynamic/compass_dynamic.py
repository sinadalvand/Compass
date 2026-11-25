#!/usr/bin/env python3
"""compass-dynamic: replay compass-static (v8) paths on rooted emulators and measure how many
targets / paths are reachable.

  doctor                       devices, root, frida-server, spawn-gating test
  probe   --instr X --serial S launch the app with the agent; print hooks + screen scan
  run-app --instr X --serial S run every target of one instr.json
  run-group --set S --mode M   all apps of a group on every healthy device, in parallel
  aggregate --set S --mode M   group summary.csv / metrics.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from loguru import logger

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cdlib import inputs  # noqa: E402
from cdlib.device import Device, DeviceError  # noqa: E402


def adb_serials() -> list[str]:
    import subprocess as sp
    out = sp.run(["adb", "devices"], capture_output=True, text=True, timeout=20).stdout
    return [l.split()[0] for l in out.splitlines()[1:] if l.strip().endswith("device")]


def cmd_doctor(a):
    import frida
    from cdlib.session import agent_source
    agent_source()
    print("agent compiled OK")
    for s in a.serial or adb_serials():
        d = Device(s)
        row = {"serial": s}
        try:
            row["root"] = d.ensure_root()
            row["frida_server"] = d.start_frida_server(restart=a.restart)
            row["mem_available_mb"] = d.mem_available_mb()
            fd = frida.get_device(s, timeout=10)
            t0 = time.time()
            pid = fd.spawn(["com.android.settings"])
            fd.resume(pid)
            time.sleep(1)
            fd.kill(pid)
            row["spawn_test"] = f"ok ({time.time() - t0:.1f}s)"
        except Exception as e:
            row["error"] = str(e)[:300]
        print(json.dumps(row))


def cmd_probe(a):
    from cdlib.session import Session
    app = inputs.load_app(Path(a.instr))
    d = Device(a.serial)
    d.start_frida_server()
    print("install:", d.install(app.apk, app.pkg))
    specs = inputs.hook_specs(app, app.out_dir / f"{app.stem}-hooks.json")
    screens = inputs.screen_catalog(app)
    cfg = {"runtime": app.summary.get("frida_runtime"), "generic": True, "debug": True, "screens": screens,
           "hooks": [{k: s[k] for k in ("id", "cls", "name", "params", "static", "id_field", "case_ids", "clinit", "proxy")}
                     for s in specs if s["hookable"] and not a.no_hooks and (not a.hook_ids or s["id"] in {int(x) for x in a.hook_ids.split(",")})]}
    d.force_stop(app.pkg)
    d.clear(app.pkg)
    sess = Session(a.serial, app.pkg, cfg)
    sess.open()
    try:
        d.launch(app.pkg)
        print("main attached:", sess.wait_main(25))
        time.sleep(a.wait)
        st = sess.hook_state or {}
        print("hooks:", sum(v.startswith("ok") for v in st.values()), "ok /", len(st), {k: v for k, v in st.items() if v != "ok"})
        d.screencap(Path(a.save).with_suffix(".png")) if a.save else None
        t0 = time.time()
        r = sess.rpc("start", 0)
        print(f"start took {time.time()-t0:.1f}s")
        print("first pass:", json.dumps({k: v for k, v in (r or {}).items() if k != "generic"})[:1500])
        print("generic:", len((r or {}).get("generic", [])))
        time.sleep(1.5)
        nodes = d.dump(Path(a.save) if a.save else None)
        rids = sorted({n.get("resource-id") for n in nodes if n.get("resource-id", "").startswith("cd-")})
        print("cd- ids in dump:", rids)
        byt = {s["tag"]: s["route"] for s in screens}
        print("screens in dump:", [byt[r] for r in rids if r in byt])
        print("hits:", {specs[i]["target"]: v for i, v in sess.hits.items()})
        print("events:", *[e for e in sess.events if e["event"] != "spawn"][-30:], sep="\n  ")
    finally:
        sess.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("doctor")
    p.add_argument("--serial", action="append")
    p.add_argument("--restart", action="store_true")
    p = sub.add_parser("probe")
    p.add_argument("--instr", required=True)
    p.add_argument("--serial", required=True)
    p.add_argument("--wait", type=float, default=4)
    p.add_argument("--save")
    p.add_argument("--no-hooks", action="store_true")
    p.add_argument("--hook-ids")
    from cdlib import cli_run  # noqa: E402  (run-app / run-group / aggregate)
    cli_run.add_parsers(sub)
    a = ap.parse_args()
    logger.remove()
    logger.disable("androguard")            # its DEBUG output would flood run.log
    logger.add(sys.stderr, level="INFO", format="<green>{time:HH:mm:ss}</green> {message}")
    {"doctor": cmd_doctor, "probe": cmd_probe}.get(a.cmd, cli_run.dispatch)(a)


if __name__ == "__main__":
    main()
