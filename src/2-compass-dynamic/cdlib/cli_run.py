"""run-app / run-group / aggregate.

run-group: a device pool. One worker thread per healthy device; apps are taken from a shared
queue (claim = an in-memory set + a .claim file, so a second run-group on other devices skips
them); an app is done when its metrics.json says complete. A device that fails its health check
(offline, no root, frida-server spawn test) is restarted (frida-server) and retried; after 3
failures its worker stops and the app goes back to the queue for the other devices. Resuming is
per target: <stem>-progress.jsonl keeps finished targets."""
from __future__ import annotations

import json
import os
import queue
import subprocess as sp
import threading
import time
from pathlib import Path

from loguru import logger

from . import inputs, report
from .device import Device, DeviceError

# packages left out of run-random / run-group unless --skip says otherwise (default: none)
DEFAULT_SKIP = ""


def add_llm_args(p, full: bool = True):
    p.add_argument("--llm", action="store_true",
                   help="LLM guide (Claude) at stuck points; output goes to out/2-compass-dynamic-llm/v2/<tag>")
    if not full:
        return
    p.add_argument("--llm-model", default="claude-sonnet-5-5")
    p.add_argument("--llm-effort", default="low", choices=["low", "medium", "high"])
    p.add_argument("--llm-max-calls", type=int, default=80, help="LLM calls per app (default 80)")
    p.add_argument("--llm-per-goal", type=int, default=8, help="LLM calls per stuck navigation (default 8; replayed answers are free)")
    p.add_argument("--llm-shot", action="store_true", help="also send a screenshot with every LLM call")
    p.add_argument("--llm-per-page", type=int, default=10, help="LLM calls per page session (default 10)")
    p.add_argument("--llm-no-page", action="store_true", help="no page sessions (v2 behaviour: navigation + trigger rescue)")
    p.add_argument("--llm-notes", default=None,
                   help="folder (or file) with optional operator notes per APK: <apk stem>.md or <package>.md "
                        "(default: <repo>/app-notes, or a .md next to the APK)")


def llm_config(a) -> dict | None:
    if not getattr(a, "llm", False):
        return None
    return {"model": a.llm_model, "effort": a.llm_effort, "max_calls": a.llm_max_calls, "per_goal": a.llm_per_goal,
            "shot": a.llm_shot, "per_page": getattr(a, "llm_per_page", 10), "page": not getattr(a, "llm_no_page", False),
            "notes": getattr(a, "llm_notes", None)}


def llm_argv(a) -> list[str]:
    """The --llm flags of `a` for a run-app subprocess (campaign)."""
    if not getattr(a, "llm", False):
        return []
    out = ["--llm", "--llm-model", a.llm_model, "--llm-effort", a.llm_effort, "--llm-max-calls", str(a.llm_max_calls),
           "--llm-per-goal", str(a.llm_per_goal)]
    out += ["--llm-per-page", str(a.llm_per_page)] + (["--llm-no-page"] if a.llm_no_page else [])
    out += ["--llm-notes", a.llm_notes] if a.llm_notes else []
    return out + (["--llm-shot"] if a.llm_shot else [])


def add_parsers(sub):
    for name in ("run-app", "run-group"):
        p = sub.add_parser(name)
        if name == "run-app":
            p.add_argument("--instr", required=True)
            p.add_argument("--serial", required=True)
            p.add_argument("--targets", help="comma-separated target indices (default: all)")
        else:
            p.add_argument("--set", required=True, help="real | groundtruth/R8Full | groundtruth/noR8")
            p.add_argument("--mode", required=True, help="fair | inapp | random")
            p.add_argument("--serial", action="append", help="devices (default: every adb device)")
            p.add_argument("--workers", type=int, default=0, help="max parallel devices (default: all)")
            p.add_argument("--apps", help="comma-separated packages to run (default: all)")
            p.add_argument("--min-mem-mb", type=int, default=600)
            p.add_argument("--skip", default=DEFAULT_SKIP, help="comma-separated packages to leave out (default: none)")
        p.add_argument("--target-timeout", type=float, default=300)
        p.add_argument("--app-timeout", type=float, default=1800, help="whole-app budget in seconds (default 30 min)")
        p.add_argument("--tag", help="output sub-folder (v2/<tag>/...), e.g. test1 / final")
        p.add_argument("--attempts", type=int, default=3, help="run-group: max runs of an app that did not complete")
        p.add_argument("--no-probes", action="store_true", help="no call-chain probe hooks")
        p.add_argument("--no-purge", action="store_true", help="keep the app on the device afterwards")
        p.add_argument("--max-paths", type=int, default=None)
        p.add_argument("--keep-data", action="store_true", help="do not clear app data before each path")
        p.add_argument("--no-shots", action="store_true")
        p.add_argument("--uninstall", action="store_true", help="uninstall the app when done")
        p.add_argument("--scheduler", choices=["screen", "target"], default="screen",
                       help="screen: visit screens, run every trigger there (default); target: v1 per-target / per-path resets")
        p.add_argument("--hooks", choices=["all", "single"], default="all",
                       help="all: every target hook live all the time (default); single: original-GAPS style, only the "
                            "hook of the target being run (implies --scheduler target; no opportunistic hits)")
        p.add_argument("--steps-kb", help="step ledger of an earlier run (<stem>-steps.json): its step recipes are used")
        p.add_argument("--retries", type=int, default=2, help="max retries of a path after its failed step was passed (default 2)")
        p.add_argument("--learn", action="store_true",
                       help="per-target scheduler: use the step ledger (park paths at steps known to fail, "
                            "retry them when another path passes the step, replay step recipes). "
                            "Default off: the ledger is only a log")
        add_llm_args(p)
    p = sub.add_parser("run-random", help="one random app per set (noR8 + R8Full, different packages), in parallel; "
                                          "a set with no v8 seeds is skipped and its slot goes to another app of the remaining set")
    add_llm_args(p)
    p.add_argument("--mode", default="fair")
    p.add_argument("--sets", default="groundtruth/noR8,groundtruth/R8Full")
    p.add_argument("--skip", default=DEFAULT_SKIP, help="comma-separated packages to leave out (default: none)")
    p.add_argument("--serial", action="append")
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--pkg-noR8")
    p.add_argument("--pkg-R8Full")
    p.add_argument("--target-timeout", type=float, default=300)
    p.add_argument("--app-timeout", type=float, default=1800)
    p.add_argument("--max-paths", type=int, default=None)
    p.add_argument("--keep-data", action="store_true")
    p.add_argument("--no-shots", action="store_true")
    p.add_argument("--no-probes", action="store_true")
    p.add_argument("--no-purge", action="store_true")
    p.add_argument("--uninstall", action="store_true")
    p.add_argument("--scheduler", choices=["screen", "target"], default="screen")
    p.add_argument("--hooks", choices=["all", "single"], default="all")
    p = sub.add_parser("aggregate")
    add_llm_args(p, full=False)
    p.add_argument("--set", required=True)
    p.add_argument("--mode", required=True)
    p.add_argument("--tag")
    p = sub.add_parser("analyze", help="per-app report of why each UI target was not reached")
    add_llm_args(p, full=False)
    p.add_argument("--tag", required=True)
    p.add_argument("--set", default="groundtruth/R8Full")
    p.add_argument("--mode", default="fair")
    p.add_argument("--out", default=None)
    p = sub.add_parser("compare", help="reached per app across passes, e.g. --tags test1,test2,final")
    p.add_argument("--tags", required=True)
    p.add_argument("--set", default="groundtruth/R8Full")
    p.add_argument("--mode", default="fair")
    p = sub.add_parser("audit", help="tool-problem audit of every finished app of a pass")
    add_llm_args(p, full=False)
    p.add_argument("--tag", required=True)
    p.add_argument("--set", default="groundtruth/R8Full")
    p.add_argument("--mode", default="fair")
    p = sub.add_parser("campaign", help="one pass over a group: batches of N apps (one per device), each batch a "
                                        "separate process with a hard timeout")
    p.add_argument("--set", default="groundtruth/R8Full")
    p.add_argument("--mode", default="fair")
    p.add_argument("--tag", required=True)
    p.add_argument("--apps", help="comma-separated packages (default: every app of the group)")
    p.add_argument("--skip", default=DEFAULT_SKIP)
    p.add_argument("--batch", type=int, default=3)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--app-timeout", type=float, default=1800)
    p.add_argument("--extra", default="", help="extra arguments for run-group")
    p.add_argument("--serial", action="append", help="only these devices (default: every healthy device)")
    p.add_argument("--rerun", action="store_true", help="run --apps again even if campaign.jsonl lists them (old output replaced)")
    add_llm_args(p)
    p = sub.add_parser("report")
    add_llm_args(p, full=False)
    p.add_argument("--instr", required=True)


def run_one(app: inputs.App, dev: Device, a) -> dict:
    from .executor import AppRunner
    only = [int(x) for x in a.targets.split(",")] if getattr(a, "targets", None) else None
    r = AppRunner(app, dev, target_timeout=a.target_timeout, app_timeout=a.app_timeout, fresh=not a.keep_data,
                  shots=not a.no_shots, only=only, max_paths=a.max_paths, probes=not a.no_probes, purge=not a.no_purge,
                  scheduler=getattr(a, "scheduler", "screen"), llm=llm_config(a),
                  hooks=getattr(a, "hooks", "all"), learn=getattr(a, "learn", False),
                  retries=getattr(a, "retries", 2), steps_kb=getattr(a, "steps_kb", None))
    with logger.contextualize(serial=dev.serial):
        meta = r.run()
    m = report.app_report(app)
    if a.uninstall and m.get("complete"):
        dev.uninstall(app.pkg)
    logger.info(f"[{dev.serial}] {app.label}: UI targets reached {m['ui_targets_reached']}/{m['ui_targets']} "
                f"({m['ui_reach_rate']} %), UI paths {m['paths_reached']}/{m['paths_tried']} tried, {meta.get('seconds')} s")
    return m


def health(dev: Device, restart: bool = False) -> str | None:
    import frida
    try:
        if not dev.online():
            return "offline"
        if not dev.boot_completed():
            return "not booted"
        dev.start_frida_server(restart=restart)
        fd = frida.get_device(dev.serial, timeout=10)
        pid = fd.spawn(["com.android.settings"])
        fd.resume(pid)
        time.sleep(0.8)
        fd.kill(pid)
        return None
    except Exception as e:
        return f"{type(e).__name__}: {str(e)[:200]}"


def complete(app_instr: Path) -> bool:
    try:
        app = inputs.load_app(app_instr)
    except Exception:
        return False
    mp = app.out_dir / f"{app.stem}-metrics.json"
    return mp.exists() and json.loads(mp.read_text()).get("complete", False)


def run_group(a):
    instrs = inputs.group_apps(a.set, a.mode)
    if a.apps:
        want = set(a.apps.split(","))
        instrs = [p for p in instrs if p.parent.parent.name in want]
    skip = {x for x in (a.skip or "").split(",") if x}
    instrs = [p for p in instrs if p.parent.parent.name not in skip]
    todo = [p for p in instrs if not complete(p)]
    logger.info(f"{a.set}/{a.mode}: {len(instrs)} apps, {len(instrs) - len(todo)} complete, {len(todo)} to run")
    serials = a.serial or [l.split()[0] for l in sp.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:] if l.strip().endswith("device")]
    if a.workers:
        serials = serials[: a.workers]
    q: queue.Queue = queue.Queue()
    for p in todo:
        q.put((p, 0))
    results, lock = [], threading.Lock()

    def worker(serial: str):
        dev = Device(serial)
        logger.bind(serial=serial)
        fails = 0
        while True:
            try:
                p, attempt = q.get_nowait()
            except queue.Empty:
                return
            err = health(dev) or None
            if err:
                err = health(dev, restart=True)
            if err:
                fails += 1
                logger.warning(f"[{serial}] unhealthy ({err}); app back to the queue")
                q.put((p, attempt))
                if fails >= 3:
                    logger.error(f"[{serial}] giving up on this device")
                    return
                time.sleep(30)
                continue
            mem = dev.mem_available_mb()
            if 0 <= mem < a.min_mem_mb:
                dev.sh("am kill-all", timeout=20)
                time.sleep(5)
            try:
                app = inputs.load_app(p)
                m = run_one(app, dev, a)
                with lock:
                    results.append(m)
                if not m.get("complete") and attempt < a.attempts - 1:
                    q.put((p, attempt + 1))
            except Exception as e:
                logger.exception(f"[{serial}] {p.name} failed: {e}")
                if attempt < a.attempts - 1:
                    q.put((p, attempt + 1))

    threads = [threading.Thread(target=worker, args=(s,), name=s) for s in serials]
    for t in threads:
        t.start()
        time.sleep(3)
    for t in threads:
        t.join()
    g = report.aggregate(a.set, a.mode)
    logger.info(f"group: {json.dumps({k: v for k, v in g.items() if not isinstance(v, dict)})}")


def run_random(a):
    import random
    rnd = random.Random(a.seed)
    serials = a.serial or [l.split()[0] for l in sp.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:] if l.strip().endswith("device")]
    healthy = []
    for s_ in serials:
        err = health(Device(s_)) or health(Device(s_), restart=True)
        if err:
            logger.warning(f"[{s_}] unhealthy: {err}")
        else:
            healthy.append(s_)
    if len(healthy) < 2:
        raise SystemExit(f"need 2 healthy devices, have {healthy}")

    skip = {x for x in (a.skip or "").split(",") if x}

    def candidates(set_):
        out = []
        for p in inputs.group_apps(set_, a.mode):
            if p.parent.parent.name in skip or complete(p):
                continue
            app = inputs.load_app(p)
            rt = app.summary.get("frida_runtime") or {}
            if not rt or rt.get("error") or not inputs.ui_targets(app):
                continue
            out.append(p)
        return out

    want = [x for x in a.sets.split(",") if x]
    forced_by = {"groundtruth/noR8": a.pkg_noR8, "groundtruth/R8Full": a.pkg_R8Full}
    have = [x for x in want if inputs.group_apps(x, a.mode)]
    if not have:
        raise SystemExit(f"no v8 seeds in any of {want} ({a.mode})")
    if len(have) < len(want):
        logger.warning(f"no v8 seeds for {sorted(set(want) - set(have))}: both apps come from {have}")
    slots = [x if x in have else have[-1] for x in want][: len(healthy)]
    pick = {}
    for n_, set_ in enumerate(slots):
        first_of_set = set_ not in [k.split("#")[0] for k in pick]
        forced = forced_by.get(set_) if first_of_set else None
        c = candidates(set_)
        c = [p for p in c if p.parent.parent.name not in {q.parent.parent.name for q in pick.values()}]
        if forced:
            c = [p for p in inputs.group_apps(set_, a.mode) if p.parent.parent.name == forced]
        if not c:
            raise SystemExit(f"no candidate app left in {set_}/{a.mode}")
        pick[f"{set_}#{n_}"] = rnd.choice(c)
    logger.info("picked: " + ", ".join(f"{k}: {v.parent.parent.name}" for k, v in pick.items()))
    results = {}

    def work(set_, p, serial):  # set_ = "<set>#<slot>"
        app = inputs.load_app(p)
        dev = Device(serial)
        try:
            results[set_] = run_one(app, dev, a)
        except Exception as e:
            logger.exception(f"[{serial}] {app.label} failed: {e}")

    ths = [threading.Thread(target=work, args=(k, v, s_)) for (k, v), s_ in zip(pick.items(), healthy)]
    for t in ths:
        t.start()
        time.sleep(2)
    for t in ths:
        t.join()
    for k, m in results.items():
        print(f"\n=== {k}: {m['package']} ({m['stem']}) — UI targets reached {m['ui_targets_reached']}/{m['ui_targets']} = {m['ui_reach_rate']} %")
        for u in m["ui_target_list"]:
            print(f"  t{u['tidx']:>2} {'REACHED' if u['status'] == 'reached' else u['status']:<24} {u['by_path'] or '':<8} "
                  f"{(u['original'] or u['target'])[:110]}")


def campaign(a):
    """One pass over a group: one worker per healthy device; each worker takes the next app as soon as
    its device is free (no idle device waiting for the slowest app of a batch). Every app runs as
    `run-app` in its own process (code fixes made meanwhile apply to the next app) with a hard
    timeout of app-timeout + 10 min (a hung adb / Frida call cannot block the pass). One line per
    app in v2/<tag>/campaign.jsonl; apps already listed there are skipped (resume)."""
    import random
    import sys
    instrs = {p.parent.parent.name: p for p in inputs.group_apps(a.set, a.mode)}
    skip = {x for x in (a.skip or "").split(",") if x}
    want = {x for x in a.apps.split(",")} if a.apps else None
    apps = [x for x in instrs if x not in skip and (want is None or x in want)]
    random.Random(a.seed).shuffle(apps)
    inputs.set_tag(a.tag)
    base = inputs.DYN_OUT
    base.mkdir(parents=True, exist_ok=True)
    log = base / "campaign.jsonl"
    done = set()
    if log.exists():
        for l in log.read_text().splitlines():
            r = json.loads(l)
            done |= set(r.get("apps") or [r.get("app")])
    q: queue.Queue = queue.Queue()
    import shutil
    for x in apps:
        if a.rerun and want is not None:
            shutil.rmtree(base / a.set / a.mode / x, ignore_errors=True)
            q.put(x)
        elif x not in done:
            q.put(x)
    serials = [l.split()[0] for l in sp.run(["adb", "devices"], capture_output=True, text=True).stdout.splitlines()[1:]
               if l.strip().endswith("device")]
    if a.serial:
        serials = [s for s in serials if s in a.serial]
    healthy = [s for s in serials if not (health(Device(s)) and health(Device(s), restart=True))]
    logger.info(f"campaign {a.tag}: {len(apps)} apps, {q.qsize()} to run on {healthy}, app budget {a.app_timeout:.0f}s")
    here = Path(__file__).resolve().parents[1]
    lock = threading.Lock()
    (base / "logs").mkdir(exist_ok=True)

    def worker(serial: str):
        while True:
            try:
                x = q.get_nowait()
            except queue.Empty:
                return
            # claim the app: several campaign processes (one per freed device) can share a pass
            (base / "claims").mkdir(exist_ok=True)
            try:
                fd_ = os.open(str(base / "claims" / x), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd_, serial.encode())
                os.close(fd_)
            except FileExistsError:
                if not a.rerun:
                    continue
            if health(Device(serial)) and health(Device(serial), restart=True):
                logger.warning(f"[{serial}] unhealthy: {x} back to the queue, worker stops")
                try:
                    os.remove(base / "claims" / x)       # release the claim for the other workers
                except OSError:
                    pass
                q.put(x)
                return
            cmd = [sys.executable, str(here / "compass_dynamic.py"), "run-app", "--instr", str(instrs[x]),
                   "--serial", serial, "--app-timeout", str(a.app_timeout), "--tag", a.tag] + llm_argv(a) + a.extra.split()
            t0 = time.time()
            status = "ok"
            logger.info(f"[{serial}] start {x}")
            with open(base / "logs" / f"{x}.log", "w") as out:
                pr = sp.Popen(cmd, stdout=out, stderr=sp.STDOUT)
                try:
                    pr.wait(timeout=a.app_timeout + 600)
                except sp.TimeoutExpired:
                    pr.kill()
                    status = "killed (hard timeout)"
                    Device(serial).purge(inputs.load_app(instrs[x]).pkg)
            if status == "ok" and pr.returncode != 0:
                status = f"exit {pr.returncode}"
                try:
                    Device(serial).purge(inputs.load_app(instrs[x]).pkg)
                except Exception:
                    pass
            mp = list((base / a.set / a.mode / x).glob("*/*-metrics.json"))
            m = json.loads(mp[0].read_text()) if mp else {}
            res = {k2: m.get(k2) for k2 in ("ui_targets", "ui_targets_reached", "ui_reach_rate", "complete", "seconds",
                                            "app_broken")} if m else None
            with lock:
                with open(log, "a") as f:
                    f.write(json.dumps({"app": x, "serial": serial, "status": status, "rc": pr.returncode,
                                        "seconds": round(time.time() - t0), "results": res}) + "\n")
            logger.info(f"[{serial}] {x} {status} in {time.time() - t0:.0f}s: {res}")

    ths = [threading.Thread(target=worker, args=(s,), name=s) for s in healthy]
    for t in ths:
        t.start()
        time.sleep(2)
    for t in ths:
        t.join()
    print(json.dumps(report.aggregate(a.set, a.mode), indent=1, default=str))


def dispatch(a):
    if getattr(a, "llm", False):
        inputs.use_llm_root()
    if getattr(a, "tag", None):
        inputs.set_tag(a.tag)
    if a.cmd == "campaign":
        return campaign(a)
    if a.cmd == "analyze":
        from .analyze import write
        out = Path(a.out) if a.out else inputs.ROOT / "docs" / "analysis" / "2-compass-dynamic" / "v2" / a.tag
        print(write(a.tag, out, a.set, a.mode))
        return
    if a.cmd == "compare":
        from .audit import compare
        return compare(a.tags.split(","), a.set, a.mode)
    if a.cmd == "audit":
        from .audit import print_table, summary
        return print_table(summary(a.tag, a.set, a.mode))
    if a.cmd == "run-app":
        app = inputs.load_app(Path(a.instr))
        run_one(app, Device(a.serial), a)
    elif a.cmd == "run-random":
        run_random(a)
    elif a.cmd == "run-group":
        run_group(a)
    elif a.cmd == "aggregate":
        print(json.dumps(report.aggregate(a.set, a.mode), indent=1))
    elif a.cmd == "report":
        print(json.dumps(report.app_report(inputs.load_app(Path(a.instr))), indent=1))
    else:
        raise SystemExit(f"unknown command {a.cmd}")
