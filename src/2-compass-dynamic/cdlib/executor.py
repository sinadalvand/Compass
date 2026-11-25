"""Run the UI paths of one app on one device (compass-static v8 instr).

Scope: only targets that have a path through a Compose component (path_type screen / app-shell);
only those paths are tried (entry-point-only targets are out of scope and listed as such).

Budgets: --app-timeout (default 1800 s) for the whole app; each target gets
min(--target-timeout, max(45 s, app time left / UI targets left)); each path a fair share of
its target's budget. Targets are run cheapest first (fewest screens on their best path).

One path (v8: actions[0] = launch, actions[1:] grouped into page steps, the last action = trigger):
  reset    force-stop, clear data, re-grant permissions; per-path call-chain probes configured
  launch   actions[0].adb (am start -n <launcher>); tagging starts; wait 2.5 s; observe
  steps    page by page. Before each page: observe; if we are already on a LATER page of the path,
           jump there (resync); if we are elsewhere, the navigator goes to the page one hop at a
           time. On the page every action runs in order, dispatched on its `gesture`
           (click, toggle, input_text, scroll, back, pull_refresh, resume, wait); widgets are found
           by injected id (handler lambda -> semantics node), then `candidates`, then text.
           Guard actions ("satisfy guard ...") that find no widget are skipped, not fatal.
  trigger  the last action: click/toggle -> every holder (+ long-click); wait -> the page shown
           (+ scroll, rotate); scroll / pull_refresh / back / resume / input_text as named;
           lambda / ui-event-unresolved without a widget -> the untried actions of the page
  verdict  reached = the target's hook fired after the path started; otherwise the failing step,
           the reason, and how deep along the static call chain execution got (probes)
  crash    the app died: logcat crash buffer saved; native crash in frida-agent -> retried once
           without probes and generic ids (instrumentation problem), Java crash -> app problem
After the app: it is uninstalled and its data / caches are removed from the device.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from loguru import logger

from . import inputs, permissions
from .device import Device, DeviceError, bounds, center, tap_point
from .navigator import SETTLE, LoopGuard, Navigator, Trace, Wall, node_label, ui_signature
LINGER = 8.0          # single-hook mode: seconds the app stays open after a failed path, for late hits
from .session import Session
from . import stepkb
from .stepkb import StepLedger

INPUT_TEXT = {"email": "test@example.com", "mail": "test@example.com", "password": "Passw0rd!", "pass": "Passw0rd!",
              "phone": "5551234567", "number": "42", "amount": "42", "url": "https://example.com", "name": "Test"}


def real_route(r: str | None) -> bool:
    """A page the navigator can aim for: not <app-shell> / <entry-point>, not a `?…` pseudo-page
    (static could not resolve the source; AmaRadio: `?Leu2.invoke@122`)."""
    return bool(r) and not r.startswith(("<", "?"))


class PathFail(Exception):
    def __init__(self, step, reason):
        super().__init__(reason)
        self.step, self.reason = step, reason


class Reached(Exception):
    def __init__(self, hit, phase):
        super().__init__(phase)
        self.hit, self.phase = hit, phase


class AppCrashed(Exception):
    pass


class EntryGuard(Exception):
    """D3: the first page is opened only by the app's own state (auto / graph-start start resolver)
    and the state after a fresh start does not open it."""

    def __init__(self, page: str, caller_kind: str, guards: list, seen: str | None):
        super().__init__(f"entry-guard not satisfied: {page} ({caller_kind}) not opened after launch (on {seen})")
        self.page, self.caller_kind, self.guards, self.seen = page, caller_kind, guards, seen


class AppRunner:
    def __init__(self, app: inputs.App, device: Device, target_timeout: float = 300, app_timeout: float = 900,
                 fresh: bool = True, shots: bool = True, only: list[int] | None = None, max_paths: int | None = None,
                 probes: bool = True, purge: bool = True, scheduler: str = "screen", llm: dict | None = None,
                 hooks: str = "all", learn: bool = False, retries: int = 2, steps_kb: str | None = None):
        self.app, self.device = app, device
        self.target_timeout, self.app_timeout = target_timeout, app_timeout
        self.fresh, self.shots, self.only, self.max_paths = fresh, shots, only, max_paths
        self.use_probes, self.do_purge = probes, purge
        self.out = app.out_dir
        self.out.mkdir(parents=True, exist_ok=True)
        self.specs = inputs.hook_specs(app, self.out / f"{app.stem}-hooks.json")
        self.screens = inputs.screen_catalog(app)
        rt = app.summary.get("frida_runtime") or {}
        self.tagging = bool(rt) and not rt.get("error")
        self.explore_on = inputs.env_on("CD_EXPLORE")          # v6: chain-guided page exploration
        self.explorer = None                                    # one per app run (its states are remembered)
        self.explore_log: list[dict] = []
        self.assisted_now: str | None = None                    # v7: the visit was entered by an assisted jump
        self.cfg = {"runtime": rt if self.tagging else None, "generic": True, "debug": False, "screens": self.screens,
                    # v7: NavController classes (static 14): the agent reads the live back stack from them
                    "nav": inputs.nav_cfg(app),                 # v8: + Navigation 3 hosts and key classes (static 15)
                    "stacks": inputs.env_on("CD_STACKS"),       # v6: Java stack of each target's first hit
                    "reach": [int(os.environ.get("CD_REACH_DEPTH", 7)), int(os.environ.get("CD_REACH_VISIT", 400))],
                    "probes": [],
                    "hooks": [{k: s.get(k) for k in ("id", "cls", "name", "params", "static", "id_field", "case_ids", "clinit", "proxy")}
                              for s in self.specs if s["hookable"]]}
        # hooks "all": every target hook is live in every process (D5; hits during another target's
        # path count as opportunistic). "single": like the original GAPS, each path's process gets
        # only the hook of the target being run, so a target can be reached only by its own path
        # (app start included) and opportunistic hits cannot happen. Needs the per-target scheduler.
        self.hook_mode = hooks
        self.all_hooks = self.cfg["hooks"]
        # step ledger (per-target scheduler): every step's attempts, how passed steps were passed,
        # the paths waiting for a step; learn=False (default) keeps the logging only (no parking / retry / recipes); --learn turns them on
        self.ledger = StepLedger()
        self.learn, self.max_retries, self.steps_kb = learn, retries, steps_kb
        self.retry_queue: list[dict] = []
        self.target_results: dict[int, dict] = {}
        self._cur_key = self._cur_target = self._cur_pname = None
        self._cur_tidx = None
        if hooks == "single":
            scheduler = "target"
        self.session: Session | None = None
        self.nav: Navigator | None = None
        self.progress_file = self.out / f"{app.stem}-progress.jsonl"
        self.path_t0 = 0.0
        self.cur_hook = None
        self.cur_phase = "launch"
        self.cur_screen = None
        self.relaunches = 0
        self.perm_plan: dict | None = None
        self.launch_cmd: str | None = None
        self.trace: Trace | None = None
        self.reached: dict[int, dict] = {}          # hook id -> where/when its first hit happened (D5)
        self.last_action: dict | None = None
        self.cur_path: str | None = None
        self.scheduler = scheduler
        self.first_hop_fail: dict[str, dict] = {}   # first page -> wall / entry-guard verdict (D3 cache)
        self.cur_path_obj: dict | None = None        # the static path being walked (LLM guide context)
        self.guide = None                            # --llm: llm_guide.Guide (None = deterministic only)
        if llm is not None:
            from .llm_guide import Guide
            self.guide = Guide(self, **llm)

    # ------------------------------------------------------------ permissions
    def grant_permissions(self, log: bool = False) -> dict | None:
        """Every permission / special access the manifest asks for, before the app starts."""
        if self.perm_plan is None:
            self.perm_plan = permissions.analyse(self.app.apk)
        res = permissions.apply(self.device, self.perm_plan, verify=log)
        if log:
            logger.info(f"[{self.device.serial}] permissions: {len(res['granted'])} runtime granted, "
                        f"appops {res['appops']}, special {res['special']}, failed {res['failed']}")
        return res

    # ------------------------------------------------------------ app lifecycle
    def launch_app(self):
        """v8 actions[0].adb (am start -n <pkg>/<launcher activity>); monkey when there is none."""
        if self.nav is not None:
            self.nav.trail = []
            self.nav.action_trail = []
        if self.launch_cmd:
            self.device.sh(self.launch_cmd, timeout=30)
        else:
            self.device.launch(self.app.pkg)

    def relaunch(self):
        """Back to the app's start page: a cold start (force-stop, data kept). am start alone resumes
        the task wherever it was (Owl: "relaunched" on the course page it left)."""
        self.relaunches += 1
        self.device.force_stop(self.app.pkg)
        time.sleep(0.5)
        self.launch_app()
        self._after_start()
        time.sleep(SETTLE)

    def _after_start(self, timeout: float = 20):
        if self.session.wait_main(timeout) and self.tagging:
            time.sleep(1.5)
            self.session.rpc("start", 800)

    def reset(self):
        d, pkg = self.device, self.app.pkg
        d.force_stop(pkg)
        if self.fresh:
            d.clear(pkg)
            self.grant_permissions()           # pm clear resets runtime permissions
        d.portrait()
        d.sh("logcat -b crash -c", timeout=10)
        time.sleep(0.5)

    def smoke_launch(self) -> str | None:
        """One instrumented launch. If the app dies with our agent although it ran without it
        (baseline), the hooks are the cause (they initialise target classes at spawn): the session
        is reopened with the hooks installed 3 s after spawn. Returns the reason or None."""
        d, pkg = self.device, self.app.pkg
        self.reset()
        t0 = time.time()
        d.launch(pkg)
        self.session.wait_main(20)
        time.sleep(5)
        crashed = self.session.crashes_since(t0) or not d.pids(pkg)
        d.force_stop(pkg)
        if not crashed:
            return None
        log = d.sh("logcat -b crash -d", timeout=15)
        m = re.search(r"Caused by: ([^\n]+)", log)
        why = (m.group(1).strip() if m else "app died right after spawn with the agent")[:200]
        logger.warning(f"[{d.serial}] {pkg}: crashes with hooks at spawn ({why}); hooks are installed 3 s after spawn")
        self.session.close()
        self.session = Session(d.serial, pkg, self.cfg)
        self.session.defer_hooks = 3.0
        self.session.open()
        return why

    def baseline(self) -> dict:
        """Launch WITHOUT Frida: does the APK run at all on this device?"""
        d, pkg = self.device, self.app.pkg
        self.reset()
        d.launch(pkg)
        time.sleep(6)
        crash = d.sh("logcat -b crash -d", timeout=15)
        alive = bool(d.pids(pkg))
        focus = d.current_focus()
        m = re.search(r"Caused by: ([^\n]+)", crash) or re.search(r"FATAL EXCEPTION[^\n]*\n[^\n]*\n[^\n]*?: ([^\n]+)", crash)
        res = {"alive": alive, "crash": (m.group(1).strip()[:300] if m else None) if ("FATAL" in crash or not alive) else None,
               "main_crash": bool(re.search(rf"Process: {re.escape(pkg)}, PID", crash)), "focus": focus}
        # Google Play license check (PairIP): a sideloaded APK only shows "get this app from Play"
        # (e.g. com.pairip.licensecheck.LicenseActivity)
        res["license_blocked"] = bool(re.search(r"licensecheck|pairip", focus, re.I))
        if res["main_crash"]:
            # a FATAL exception in the main process: broken only if it happens again on a second
            # start (ComposeTodoList: one NoSuchFieldException in a background thread, then alive)
            d.force_stop(pkg)
            d.sh("logcat -b crash -c", timeout=10)
            d.launch(pkg)
            time.sleep(6)
            crash2 = d.sh("logcat -b crash -d", timeout=15)
            res["second_start"] = {"alive": bool(d.pids(pkg)),
                                   "main_crash": bool(re.search(rf"Process: {re.escape(pkg)}, PID", crash2))}
            # the same main-process crash on both starts: broken, even if Android restarted a process
            # (ComposeTodoList: NoSuchFieldException on every start, the run only relaunched)
            res["main_crash"] = res["second_start"]["main_crash"]
        d.screencap(self.out / "baseline.png")
        d.force_stop(pkg)
        return res

    # ------------------------------------------------------------ hit / crash check
    def collect_hits(self):
        """D5: every target hook stays live for the whole app run; any first hit marks its target
        reached, with where we were (page, phase, last action, the path being run)."""
        if self.session is None:
            return
        for hid, h in list(self.session.hits.items()):
            if hid not in self.reached:
                self.reached[hid] = {"t": h["t"], "page": self.cur_screen, "phase": self.cur_phase, "path": self.cur_path,
                                     "action": self.last_action, "process": h.get("process"), "stack": h.get("stack"),
                                     "assisted": ("route:" + self.assisted_now) if self.assisted_now
                                     else getattr(self, "assisted_launch", None)}
                g = self.guide
                if g is not None:
                    # v9: a target that runs while a guide action is the last thing done is the guide's doing;
                    # `llm_calls_in_visit` says whether the visit needed the guide at all before the hit
                    self.reached[hid]["llm"] = dict(g.now) if g.now else None
                    self.reached[hid]["llm_calls_in_visit"] = g.calls - getattr(self, "visit_llm0", g.calls)
                    if g.now:
                        t = next((s.get("target") or s.get("sig") for s in self.specs if s.get("id") == hid), hid)
                        g.hit_targets.append({"target": t, **g.now, "page": self.cur_screen})
                        g.count(g.now.get("kind") or "?", hits=1)

    def check_hit(self):
        self.collect_hits()
        if self.cur_hook is not None:
            h = self.session.hit(self.cur_hook, self.path_t0)
            if h:
                raise Reached(h, self.cur_phase)
        if self.session.crashes_since(self.path_t0):
            raise AppCrashed()

    def wait_hit(self, seconds: float, step: float = 0.4):
        t1 = time.time() + seconds
        while time.time() < t1:
            self.check_hit()
            time.sleep(step)
        self.check_hit()

    def _deadline(self, deadline: float):
        if time.time() > deadline + self.llm_credit():
            raise TimeoutError()

    def llm_credit(self) -> float:
        """--llm: seconds spent waiting for the model since the path started (at most 45), added to
        the path's deadlines - the guide's thinking time must not eat the navigation budget (#169)."""
        g = getattr(self, "guide", None)
        if g is None:
            return 0.0
        return max(0.0, min(45.0, g.latency - getattr(self, "lat_mark", g.latency)))

    # ------------------------------------------------------------ input actions
    def perform(self, n: dict, event: str | None, widget: str | None = None, value: str | None = None,
                nodes: list[dict] | None = None) -> str:
        """event = v8 gesture (click, toggle, input_text, scroll, pull_refresh, longclick, ...).
        Taps go to a point of n that no nested clickable covers (device.tap_point)."""
        x, y = tap_point(n, nodes)
        self.last_tap = (x, y)
        ev = (event or "click").lower()
        wl = (widget or "").lower()
        if "long" in ev:
            self.device.long_press(x, y)
            return "longclick"
        if ev == "double_click":
            self.device.tap(x, y); time.sleep(0.1); self.device.tap(x, y)
            return "doubleclick"
        if ev == "pull_refresh":
            x1, y1, x2, y2 = bounds(n["bounds"])
            self.device.swipe(x, y1 + (y2 - y1) // 8, x, y1 + (y2 - y1) * 3 // 4, 500)
            return "pull_refresh"
        if ev == "scroll":
            x1, y1, x2, y2 = bounds(n["bounds"])
            self.device.swipe(x, y2 - (y2 - y1) // 5, x, y1 + (y2 - y1) // 5)
            return "scroll"
        if ev == "llm_text":
            # v9: a TYPE step of the LLM guide REPLACES the field's content (select all + delete, then the text;
            # an empty text clears the field) and does not press Enter: the model presses the submit button
            self.device.tap(x, y)
            time.sleep(0.4)
            self.device.sh("input keycombination 113 29", timeout=10)
            self.device.key(67)
            if value:
                self.device.text(value)
            return "text"
        if "text" in ev or "value" in ev or "textfield" in wl or "EditText" in n.get("class", ""):
            self.device.tap(x, y)
            time.sleep(0.4)
            self.device.text(value or self.input_value(n))
            self.device.key(66)
            return "text"
        if n.get("scrollable") == "true" and n.get("clickable") != "true":
            x1, y1, x2, y2 = bounds(n["bounds"])
            self.device.swipe(x, y2 - (y2 - y1) // 5, x, y1 + (y2 - y1) // 5)
            return "scroll"
        self.device.tap(x, y)
        return "click"

    @staticmethod
    def input_value(n: dict | None, hint: str = "") -> str:
        h = (hint + " " + ((n or {}).get("hint") or "") + " " + ((n or {}).get("content-desc") or "") + " "
             + ((n or {}).get("text") or "")).lower()
        return next((v for k, v in INPUT_TEXT.items() if k in h), "test")

    def scroll_screen(self, nodes: list[dict], up: bool = False):
        sc = [n for n in nodes if n.get("scrollable") == "true" and n.get("package") == self.app.pkg]
        if sc:
            sc.sort(key=lambda n: -(lambda b: (b[2] - b[0]) * (b[3] - b[1]))(bounds(n["bounds"])))
            x1, y1, x2, y2 = bounds(sc[0]["bounds"])
        else:
            W, H = self.device.screen_size()
            x1, y1, x2, y2 = 0, H // 6, W, H * 5 // 6
        cx, h = (x1 + x2) // 2, y2 - y1
        a, b = y2 - h // 5, y1 + h // 5
        self.device.swipe(cx, b if up else a, cx, a if up else b, 450)

    def satisfy_guards(self, nodes: list[dict]) -> list[str]:
        done = []
        for n in nodes:
            if n.get("package") != self.app.pkg:
                continue
            if n.get("checkable") == "true" and n.get("checked") == "false" and n.get("enabled") == "true":
                self.device.tap(*center(n))
                done.append("tick " + (node_label(n) or n.get("class", "")))
                time.sleep(0.5)
            elif "EditText" in n.get("class", "") and (not n.get("text") or n.get("text") == n.get("hint")):
                hint = (n.get("hint") or n.get("content-desc") or "").lower()
                val = next((v for k, v in INPUT_TEXT.items() if k in hint), "test")
                self.device.tap(*center(n))
                time.sleep(0.3)
                self.device.text(val)
                done.append(f"type {hint or 'field'}={val}")
        return done

    # ------------------------------------------------------------ one path
    def run_path(self, spec: dict, pname: str, path: dict, deadline: float, pdir: Path, probes: bool, generic: bool,
                 keep_process: bool = False) -> dict:
        """keep_process (single-hook mode, 2nd+ path of a target): no force-stop / data clear, the
        path continues in the running app (its process already carries this target's hook), as the
        original GAPS does between the paths of one target."""
        pdir.mkdir(parents=True, exist_ok=True)
        rec = {"path": pname, "rank": path.get("rank"), "dyn_cost": path.get("dyn_cost"), "path_type": path.get("path_type"),
               "origin": path.get("origin"), "trigger_id": path.get("trigger_id"), "trigger_kind": inputs.trigger_kind(path),
               "screens": (path.get("length") or {}).get("screens"),
               "pages": [s["screen"] for s in path.get("_steps") or []], "steps": [], "status": None,
               "probes_enabled": probes, "generic_ids": generic,
               "blockers": len(path.get("blockers") or []), "guide_verdicts": (path.get("guide_summary") or {}).get("verdicts")}
        seq = path.get("call_sequence") or []
        pspecs = inputs.probe_specs(path, {spec["target"]}) if probes else []
        self.cfg["probes"] = [{k: p[k] for k in ("id", "cls", "name", "params")} for p in pspecs]
        self.cfg["generic"] = generic
        if self.hook_mode == "single":           # read by the agent of every process spawned from here on
            self.cfg["hooks"] = [h for h in self.all_hooks if h["id"] == spec["id"]]
        t_start = time.time()
        self.cur_hook = spec["id"] if spec["hookable"] else None
        self.cur_phase, self.cur_screen = "launch", None
        self._cur_key, self._cur_target, self._cur_pname = None, spec["target"], pname
        self._cur_tidx = spec["id"]
        keep_process = keep_process and bool(self.device.pids(self.app.pkg))
        if not keep_process:
            self.reset()
        rec["kept_process"] = keep_process
        self._kept = keep_process
        self.path_t0 = time.time()
        self.lat_mark = self.guide.latency if self.guide else 0.0
        trace = Trace(self, pdir, self.shots)
        self.nav.trace, self.nav.guard = trace, LoopGuard()
        llm0 = self.guide.calls if self.guide else 0
        launch = path.get("_launch") or {}
        self.launch_cmd = inputs._adb_shell(launch["adb"]) if launch.get("adb") else None
        trace.log("path", path=pname, rank=path.get("rank"), pages=rec["pages"], trigger=rec["trigger_kind"],
                  launch=self.launch_cmd, opens=launch.get("opens"),
                  actions=[(a.get("screen"), a.get("gesture"), a.get("purpose")) for a in path.get("actions") or []],
                  probes=[(p["id"], p["sig"]) for p in pspecs])
        try:
            self.launch_app()
            self._after_start()
            time.sleep(SETTLE)
            self.check_hit()
            self._ui_path(path, rec, deadline, trace)
            raise PathFail(None, "trigger performed, target not executed")
        except Reached as r:
            rec.update(status="reached", phase=r.phase, hit_after=round(r.hit["t"] - self.path_t0, 2), hit_process=r.hit["process"])
        except PathFail as f:
            rec.update(status="failed", failed_step=f.step, reason=f.reason)
        except AppCrashed:
            rec.update(status="crash", reason="app died during the path")
        except TimeoutError:
            rec.update(status="timeout", reason="path budget exhausted")
        except Wall as e:                      # per-target scheduler: an input page on the way (D2)
            rec.update(status="wall", reason=f"wall: {e}")
        except EntryGuard as e:
            rec.update(status="entry-guard", reason=str(e))
        except Exception as e:
            logger.exception(f"path {pname} error")
            rec.update(status="error", reason=f"{type(e).__name__}: {str(e)[:200]}")
        if rec["status"] in ("failed", "timeout") and self.hook_mode == "single" and self.cur_hook is not None \
                and self.device.pids(self.app.pkg):
            # do not close the app right after the last action: code started by it (a coroutine,
            # a delayed effect, a navigation) gets LINGER seconds to reach the target
            t1 = time.time() + LINGER
            while time.time() < t1 and not self.session.hit(self.cur_hook, self.path_t0):
                time.sleep(0.4)
        if rec["status"] != "reached" and self.cur_hook is not None:      # a late hit still counts
            h = self.session.hit(self.cur_hook, self.path_t0)
            if h:
                rec.update(status="reached", phase="late", hit_after=round(h["t"] - self.path_t0, 2), reason=None, failed_step=None)
        crashes = self.session.crashes_since(self.path_t0)
        if crashes or rec["status"] == "crash":
            log = self.device.sh("logcat -b crash -d", timeout=15)
            (pdir / "crash.txt").write_text(log + "\n\n" + json.dumps(crashes, indent=1, default=str))
            m = re.search(r"Caused by: ([^\n]+)", log) or re.search(r"(Fatal signal[^\n]+)", log)
            rec["crash"] = {"native_in_frida": "frida-agent" in log, "java": "FATAL EXCEPTION" in log,
                            "summary": (crashes[0].get("crash") if crashes else None) or (m.group(1) if m else None)}
            if rec["status"] != "reached":
                rec["status"] = "crash"
        # how far along the static call chain (index 0 = target, last = outermost) did execution get?
        ph = self.session.probes_since(self.path_t0)
        rec["probes_hit"] = dict(sorted(ph.items(), key=lambda kv: kv[1]))
        if seq:
            rec["chain"] = {**inputs.chain_depth(path, ph), "probed": len(pspecs)}
        rec["seconds"] = round(time.time() - t_start, 1)
        if self.guide:
            rec["llm_calls"] = self.guide.calls - llm0
        if self.scheduler == "target":
            self._ledger_path_end(rec, path)
        trace.log("verdict", **{k: rec.get(k) for k in ("status", "phase", "failed_step", "reason", "hit_after", "chain")})
        trace.close()
        if self.shots:
            self.device.screencap(pdir / "final.png")
        (pdir / "run.json").write_text(json.dumps(rec, indent=1, ensure_ascii=False, default=str))
        return rec

    # ------------------------------------------------------------ step ledger
    def _obs(self, w: dict | None, srec: dict, arec: dict | None = None, llm: int = 0) -> dict:
        """What one try of a step saw (compared between tries: did anything change?)."""
        w = w or {}
        info = (arec or {}).get("widget") or {}
        return {"screen": w.get("screen"), "identified_by": w.get("source"),
                "signature": ui_signature(w["nodes"], self.app.pkg)[:12] if w.get("nodes") else None,
                "agent_tagged": info.get("agent_tagged"), "in_dump": info.get("in_dump") if "in_dump" in info else None,
                "found_by": info.get("by"), "tapped": (arec or {}).get("tapped"),
                "guards": (arec or {}).get("guards") or srec.get("guards"), "llm_calls": llm,
                "done": (arec or {}).get("done"), "arrived_by": srec.get("arrived_by")}

    def _step_line(self, key: str, k, outcome: str, r: dict, extra: str = ""):
        ch = r.get("changed_vs_previous")
        chs = "first try" if ch is None else ("nothing changed vs previous try" if not ch else "changed: " + ", ".join(ch))
        logger.info(f"[step] t{self._cur_tidx} {self._cur_pname} step{k} {key[-60:]} | try {r['try_n']} | {outcome}"
                    f"{(' | ' + extra) if extra else ''} | {chs}"
                    f"{' | LLM ' + str(r['observed']['llm_calls']) + ' call(s)' if r['observed'].get('llm_calls') else ''}")

    def _ledger_pass(self, key: str, k: int, srec: dict, w: dict, llm0: int, route: list, result_page: str,
                     arec: dict | None = None):
        if self.scheduler != "target":
            return
        llm = (self.guide.calls - llm0) if self.guide else 0
        if llm:
            srec["llm_calls"] = srec.get("llm_calls", 0) + llm
        obs = self._obs(w, srec, arec, llm)
        r = self.ledger.record(key, self._cur_target, self._cur_pname, k, "passed", None, obs)
        srec.setdefault("ledger", []).append({"key": key, "outcome": "passed", "try_total": r["try_n"],
                                              "changed_vs_previous": r["changed_vs_previous"]})
        self._step_line(key, k, "passed", r, srec.get("arrived_by", "") if arec is None else f"tap '{(arec.get('tapped') or {}).get('label')}'")
        unb = self.ledger.mark_pass(key, {"route": route, "tapped": (arec or {}).get("tapped"), "result_page": result_page,
                                          "by": (self._cur_target, self._cur_pname), "llm": bool(llm),
                                          "cold_start": not getattr(self, "_kept", False)})
        for u in unb:
            logger.info(f"[step]   {key[-60:]} passed: path {u['path']} of t{u['tidx']} (stuck there) queued for a retry")
        self.retry_queue += unb

    def _ledger_action(self, key: str, k: int, srec: dict, a: dict, w: dict, llm0: int, moved: bool):
        """One non-trigger action: passed when performed (a navigating action: when the next page came)."""
        if self.scheduler != "target":
            return
        arec = srec["actions"][-1] if srec["actions"] else {}
        arec["key"], arec["component_id"] = key, a.get("component_id")
        done = arec.get("done") or ""
        nav_action = inputs.is_open_action(a)
        if done == "widget not found":
            outcome = "widget-not-found"
        elif nav_action and not moved:
            outcome = "no-move"
        else:
            outcome = "passed"
        if outcome == "passed":
            self._ledger_pass(key, k, srec, w, llm0, route=list(self.nav.action_trail[:-1]), result_page=w.get("screen"), arec=arec)
            return
        llm = (self.guide.calls - llm0) if self.guide else 0
        r = self.ledger.record(key, self._cur_target, self._cur_pname, k, outcome, done, self._obs(w, srec, arec, llm))
        arec["ledger"] = {"outcome": outcome, "try_total": r["try_n"], "changed_vs_previous": r["changed_vs_previous"]}
        self._step_line(key, k, outcome, r, "the navigator takes over" if nav_action else "")

    def _arrive_by_recipe(self, key: str, route: str, w: dict, deadline: float, srec: dict) -> dict:
        """Page not reached: if another path (this run or an earlier one) reached it, replay how."""
        rcp = self.ledger.recipe(key)
        if not rcp or rcp.get("route") is None or srec.get("recipe_tried") or time.time() > deadline - 20:
            return w
        if (rcp.get("by") or (None, None))[0] == self._cur_target and rcp.get("by")[1] == self._cur_pname:
            return w
        srec["recipe_tried"] = rcp.get("by")
        logger.info(f"[step]   {route}: not reached; replaying the {len(rcp['route'])} action(s) by which {rcp.get('by')} got there")
        self.relaunch()
        w2 = self.nav.replay(rcp["route"], deadline)
        if w2 is not None and self.nav.on(w2, route):
            srec["arrived_by"] = f"recipe from {rcp.get('by')}"
            return w2
        srec["recipe_failed"] = True
        return w2 or self.nav.where()

    def _ledger_path_end(self, rec: dict, path: dict):
        """Record the failure point, summarise the path (passed up to / failed at / never reached /
        LLM steps), save the ledger."""
        key = self._cur_key
        st = rec["status"]
        steps = rec.get("steps") or []
        last = steps[-1] if steps else {}
        if rec.get("failed_step") is None and st != "reached" and steps:
            rec["failed_step"] = last.get("step")
        if key:
            outcome = stepkb.outcome_of(rec.get("reason"), st)
            if st == "reached" or outcome != "passed" or key.endswith("|trigger"):
                obs = self._obs(None, last, (last.get("actions") or [None])[-1] if last.get("actions") else None,
                                last.get("llm_calls", 0))
                obs["screen"] = last.get("seen")
                r = self.ledger.record(key, self._cur_target, self._cur_pname, rec.get("failed_step"), outcome, rec.get("reason"), obs)
                last.setdefault("ledger", []).append({"key": key, "outcome": outcome, "try_total": r["try_n"],
                                                      "changed_vs_previous": r["changed_vs_previous"]})
                self._step_line(key, rec.get("failed_step"), outcome, r, (rec.get("reason") or "")[:80])
        if st != "reached" and key:
            rec["failed_key"] = key
        if rec.get("failed_step") is None and st != "reached" and steps:
            rec["failed_step"] = last.get("step")
        pages = rec.get("pages") or []
        verified = [x["step"] for x in steps if x.get("screen_verified")]
        top = max(verified) if verified else -1
        rec["passed_upto"] = top                       # last step whose page was reached
        rec["expected_not_reached"] = [p for j, p in enumerate(pages) if j > top] if st != "reached" else []
        rec["llm_steps"] = sorted({x["step"] for x in steps if x.get("llm_calls") or x.get("llm_rescue")})
        rec["step_tries"] = {str(x["step"]): x.get("attempt") for x in steps}
        short = lambda r: (r or "?").rsplit(".", 1)[-1][:40]
        ok = ", ".join(short(p) for j, p in enumerate(pages) if j <= top)
        logger.info(f"[path] t{self._cur_tidx} {self._cur_pname}: {st}"
                    + (f" | passed steps 0-{top} ({ok})" if top >= 0 else (" | before the first page" if st == "reached" else " | no page reached"))
                    + (f" | failed at step {rec.get('failed_step')} {(key or '')[-60:]}: {rec.get('reason')}" if st != "reached" else "")
                    + (f" | never reached: {', '.join(short(p) for p in rec['expected_not_reached'])}" if rec["expected_not_reached"] else "")
                    + (f" | LLM at step(s) {rec['llm_steps']}" if rec["llm_steps"] else "")
                    + (f" | retry of {rec['retry_of']} with {rec.get('retried_with')}" if rec.get("retry_of") else ""))
        try:
            self.ledger.save(self.out / f"{self.app.stem}-steps.json")
        except Exception as e:
            logger.warning(f"step ledger not saved: {e}")

    def _process_retries(self, app_deadline: float):
        """Re-run the paths whose failure point was passed by another path since (D: learn)."""
        if not self.learn:
            self.retry_queue.clear()
            return
        names = list(self.app.paths)
        while self.retry_queue and app_deadline - time.time() > 60:
            u = self.retry_queue.pop(0)
            i, pname = u["tidx"], u["path"]
            res = self.target_results.get(i)
            if res is None or res.get("status") == "reached":
                continue
            n_prev = sum(1 for p in res["paths"] if p.get("retry_of") == pname)
            if n_prev >= self.max_retries:
                continue
            t = names[i]
            path = inputs.ui_paths(self.app.paths[t]).get(pname)
            if path is None:
                continue
            logger.info(f"[retry] t{i} {pname}: {u['unblocked_by'][-60:]} was passed by {u.get('recipe_by')}; retry {n_prev + 1}")
            pdl = min(app_deadline, time.time() + max(60.0, self.target_timeout / 2))
            pdir = self.out / "targets" / f"t{i:02d}" / f"{pname}_retry{n_prev + 1}"
            pr = self.run_path(self.specs[i], pname, path, pdl, pdir, probes=self.use_probes, generic=True)
            pr.update(retry_of=pname, retried_with={"key": u["unblocked_by"], "by": u.get("recipe_by")})
            res["paths"].append(pr)
            if pr["status"] == "reached":
                res.update(status="reached", by_path=pname, path_rank=path.get("rank"), reached_via_retry=True)
            elif pr.get("failed_key") and not pr["failed_key"].endswith("|trigger"):
                self.ledger.add_pending(pr["failed_key"], t, i, pname)
            res["seconds"] = round(res.get("seconds", 0) + pr.get("seconds", 0), 1)
            with open(self.progress_file, "a") as f:
                f.write(json.dumps(res, ensure_ascii=False, default=str) + "\n")
            logger.info(f"[retry] t{i} {pname}: {pr['status']} -> target {res['status']}")

    # ------------------------------------------------------------ v8 actions
    def _prefix(self, alts: list[dict], k: int, ai: int) -> str:
        return f"cd-w-{inputs.short_hash(json.dumps([x['matchers'] for x in alts], sort_keys=True) + f'{k}.{ai}', 6)}"

    def _act_widget(self, a: dict, k: int, ai: int, srec: dict, scrolls: int = 3, w0: dict | None = None) -> tuple[list[dict], dict, dict]:
        alts = inputs.alternatives(self.app, a)
        prefix = self._prefix(alts, k, ai)
        if not alts:
            return [], w0 or self.nav.where(), {"by": None, "via": None, "alternatives": 0}
        hs, w, info = self.nav.find_widget(alts, prefix, scrolls=scrolls, label=f"step{k}_{ai}_find", w0=w0)
        info["alternatives"] = len(alts)
        info["prefix"] = prefix
        if not hs and self.learn and self.scheduler == "target":
            # the static component is not on screen: how did an earlier path pass this step?
            S0 = (self.cur_path_obj or {}).get("_steps") or []
            rcp = self.ledger.recipe(stepkb.step_key(S0[k]["screen"] if k < len(S0) else self.cur_screen, a))
            if rcp and rcp.get("tapped"):
                n = self.nav._find_learned(w["nodes"], rcp["tapped"])
                if n is not None:
                    hs = [n]
                    info.update(by="recipe", recipe_by=rcp.get("by"))
                    logger.info(f"[step]   recipe from {rcp.get('by')}: '{rcp['tapped'].get('label')}' "
                                f"{rcp['tapped'].get('rid') or ''} found on screen")
        self.trace.log("widget", step=k, action=ai, gesture=a.get("gesture"), holders=len(hs), **info)
        S = (self.cur_path_obj or {}).get("_steps") or []
        on = S[k]["screen"] if k < len(S) else self.cur_screen
        last = k == len(S) - 1 and ai == len(S[k]["actions"]) - 1 if k < len(S) else False
        nxt = "<trigger: target>" if last else next((st["screen"] for st in S[k + 1:]), None) \
            if inputs.is_open_action(a) else f"<{a.get('purpose') or a.get('gesture')}>"
        self.nav.nav_log(f"step{k}.{ai}", on, nxt, S[-1]["screen"] if S else None, f"path action ({a.get('gesture')})",
                         alts, info, hs, note=f"runtime page {self.cur_screen}" if self.cur_screen != on else None)
        return hs, w, info

    def _do_action(self, a: dict, route: str, k: int, ai: int, srec: dict, deadline: float, nxt: list[str],
                   w0: dict | None = None) -> dict:
        """One non-trigger action of the page. Returns the new `where`."""
        nav = self.nav
        g = (a.get("gesture") or a.get("action") or "click").lower()
        arec = {"i": ai, "gesture": g, "action": a.get("action"), "purpose": a.get("purpose"), "guard": inputs.is_guard_action(a)}
        srec["actions"].append(arec)
        if g == "wait":
            # the page moves on by itself (auto navigation / composition): wait for a later page
            w = None
            for _ in range(3):
                self.wait_hit(SETTLE)
                w = nav.where(label=f"step{k}_{ai}_wait")
                if any(nav.on(w, p) for p in nxt):
                    break
            arec["done"] = "waited"
            return w
        if g == "back":
            arec["done"] = "back"
            return nav.act_global("back", why=f"step {k}: {a.get('purpose') or 'press back'}")
        if g == "resume":
            arec["done"] = "resume"
            return nav.act_global("resume", why=f"step {k}: pause + resume")
        hs, w, info = self._act_widget(a, k, ai, srec, w0=w0)
        arec["widget"] = info
        if not hs:
            if g == "input_text":
                arec["done"] = "guards: " + ", ".join(self.satisfy_guards(w["nodes"]))
                return nav.where()
            if g == "scroll":
                self.scroll_screen(w["nodes"])
                arec["done"] = "screen scrolled (container not found)"
                return nav.where()
            arec["done"] = "widget not found"
            return w
        if hs[0].get("enabled") == "false":
            arec["guards"] = self.satisfy_guards(w["nodes"])
            self.trace.log("guards", done=arec["guards"])
            time.sleep(1.0)
            hs2, w, _ = self._act_widget(a, k, ai, srec, scrolls=1)
            hs = hs2 or hs
        nav._nodes = w["nodes"]
        how = {"toggle": "click", "scroll_to": "scroll"}.get(g, g)
        if g == "scroll" and a.get("container"):
            arec["done"] = "found while scrolling"         # scroll_to: the goal was to bring it into view
            return w
        arec["tapped"] = {"label": (node_label(hs[0]) or "")[:40], "rid": hs[0].get("resource-id"), "bounds": hs[0].get("bounds")}
        w2 = nav.act(hs[0], "click", why=f"step {k}.{ai}: {a.get('purpose') or g}", event=how, widget=a.get("widget"))
        arec["done"] = how
        return w2

    def _trigger(self, a: dict, path: dict, route: str, k: int, srec: dict, deadline: float, w0: dict | None = None):
        """The last action of the path. Raises Reached (via check_hit) or PathFail. --llm: a failed
        trigger gets a few guided actions (llm_guide.Guide.rescue_trigger) before PathFail."""
        try:
            self._trigger_plain(a, path, route, k, srec, deadline, w0)
        except PathFail as f:
            if self.guide is None or self.guide.page_on or not self.guide.available() or time.time() > deadline - 15:
                raise
            n = self.guide.rescue_trigger(path, route, f.reason, deadline)
            srec["llm_rescue"] = n
            raise PathFail(f.step, f.reason + (f" (+{n} LLM-guided action(s))" if n else "")) from None

    def _trigger_plain(self, a: dict, path: dict, route: str, k: int, srec: dict, deadline: float, w0: dict | None = None):
        """The last action of the path, without the guide."""
        nav = self.nav
        trig = path.get("_trigger") or {}
        kind = trig.get("kind")
        g = (a.get("gesture") or trig.get("gesture") or "wait").lower()
        srec["trigger"] = {"kind": kind, "gesture": g, "runs_when": trig.get("runs_when"), "action": a.get("action")}
        w = w0 or nav.where()
        if g == "wait":
            srec["action"] = "show page"
            self.wait_hit(SETTLE)
            if kind in ("lambda", "ui-event-unresolved"):
                # the lambda may need its widget: first the holders of its match, then the untried
                # actions of the page (cheap, likely), the slow scroll + rotate last
                hs, w, info = self._act_widget(a, k, len(srec["actions"]), srec, scrolls=0, w0=w0) if a.get("match") else ([], w, {})
                for n in hs[:4]:
                    nav._nodes = w["nodes"]
                    nav.act(n, "click", why="trigger lambda holder")
                    self.wait_hit(1.0)
                srec["holders_tried"] = min(len(hs), 4)
                # D6: explore the page only when static gives no widget at all (no match, no candidates)
                srec["explored"] = 0 if inputs.alternatives(self.app, a) else self._explore_page(route, deadline, srec, max_actions=6)
            w = nav.where()
            if nav.on(w, route) or not real_route(route):
                for _ in range(2):
                    self.scroll_screen(w["nodes"])
                    self.wait_hit(1.5)
                self.scroll_screen(w["nodes"], up=True)
                if "rotate" not in getattr(self, "bad_stimuli", ()):
                    self.device.rotate(); self.wait_hit(SETTLE); self.device.portrait(); self.wait_hit(SETTLE)
            if kind in ("lambda", "ui-event-unresolved"):
                raise PathFail(k, f"{kind}: page shown ({srec['holders_tried']} holder(s), explored {srec['explored']}, "
                                  f"+scroll, rotate), target not executed")
            raise PathFail(k, f"{kind}: page shown (+scroll, rotate), target not executed")
        if g in ("back", "resume"):
            srec["action"] = g
            nav.act_global(g, why=f"trigger: {g}")
            self.wait_hit(SETTLE)
            raise PathFail(k, f"trigger {g} performed, target not executed")
        hs, w, info = self._act_widget(a, k, len(srec["actions"]), srec, w0=w0)
        srec["widget"] = info
        if not hs:
            if g == "scroll":
                for up in (False, False, True):
                    self.scroll_screen(w["nodes"], up=up)
                    self.wait_hit(1.0)
                raise PathFail(k, "scroll trigger: container not found, screen scrolled, target not executed")
            if g == "pull_refresh":
                W, H = self.device.screen_size()
                self.device.swipe(W // 2, H // 4, W // 2, H * 3 // 4, 500)
                self.wait_hit(SETTLE)
                raise PathFail(k, "pull_refresh trigger: container not found, screen pulled, target not executed")
            if kind in ("lambda", "ui-event-unresolved") and not info.get("alternatives"):
                srec["action"] = "explore page"
                srec["explored"] = self._explore_page(route, deadline, srec, max_actions=6)
                raise PathFail(k, f"{kind}: no widget holds the handler; explored the page, target not executed")
            raise PathFail(k, "widget not found (no node holds the handler lambda)")
        if hs[0].get("enabled") == "false":
            srec["guards"] = self.satisfy_guards(w["nodes"])
            self.trace.log("guards", done=srec["guards"])
            time.sleep(1.0)
            hs2, w, _ = self._act_widget(a, k, len(srec["actions"]), srec, scrolls=1)
            if not hs2 or hs2[0].get("enabled") == "false":
                raise PathFail(k, "widget disabled (guard not satisfied)")
            hs = hs2
        how = {"toggle": "click"}.get(g, g)
        if g in ("scroll", "pull_refresh", "input_text"):
            for n in hs[:2]:
                nav._nodes = w["nodes"]
                nav.act(n, "click", why=f"trigger {g}", event=how, widget=a.get("widget"))
                self.wait_hit(1.0)
                if g == "scroll":
                    nav.act(n, "click", why="trigger scroll again", event="scroll")
                    self.wait_hit(1.0)
            raise PathFail(k, f"trigger {g} performed on the widget, target not executed")
        # click: every holder (tabs, rows, menu items), coming back to the page between them
        tried = 0
        prefix = info["prefix"]
        for x in range(min(len(hs), 8)):
            self._deadline(deadline)
            if x > 0:
                w = nav.where()
                if not nav.on(w, route):
                    w = nav.goto(route, min(deadline, time.time() + 60))
                    if not nav.on(w, route):
                        break
                hs, w, _ = nav.find_widget(inputs.alternatives(self.app, a), prefix, scrolls=1)
                if x >= len(hs):
                    break
            nav._nodes = w["nodes"]
            nav.act(hs[x], "click", why=f"trigger holder {x}", event=how, widget=a.get("widget"))
            tried += 1
            self.wait_hit(1.0)
        srec["holders_tried"] = tried
        w = nav.where()
        if nav.on(w, route):
            hs, w, _ = nav.find_widget(inputs.alternatives(self.app, a), prefix, scrolls=0)
            if hs:
                nav.act(hs[0], "longclick", why="trigger: long-click the first holder")
                self.wait_hit(1.0)
        raise PathFail(k, f"trigger widget acted on ({tried} holder(s), click + long-click), target not executed")

    def _first_hop(self, path: dict, route: str, w: dict, deadline: float, srec: dict) -> dict:
        """D3: how the first page is entered, from actions[0].then.caller_kind.
          (no then)       start page / shell: already there after launch
          widget-handler  tap the holder of then.match (shell tab / menu lambda)
          intent          run the deep link of then.launch (VALUE placeholders -> 1)
          auto, graph-start, route-data
                          only the app's own state opens it: wait, then planned hops without
                          exploring; on an input page -> Wall, else EntryGuard (with then.guards)
          unknown         normal navigation (goto, exploring allowed)"""
        nav = self.nav
        then = (path.get("_launch") or {}).get("then") or {}
        ck = then.get("caller_kind") or ("none" if not then else "unknown")
        srec["caller_kind"] = ck
        pages = {s["screen"] for s in path.get("_steps") or []}
        if ck == "widget-handler" and then.get("match"):
            alts = [{"matchers": inputs.norm_matches(then["match"]), "texts": [], "ordinal": None, "via": "then.match"}]
            hs, w2, info = nav.find_widget(alts, "cd-f-" + inputs.short_hash(json.dumps(alts[0]["matchers"], sort_keys=True), 6),
                                           scrolls=0, label="first_hop_find")
            srec["first_hop"] = {"how": "widget-handler", "holders": len(hs), **info}
            if hs:
                nav._nodes = w2["nodes"]
                w = nav.act(hs[0], "click", why=f"first hop (widget-handler) -> {route}")
                if nav.on(w, route):
                    return w
        elif ck == "intent":
            cmds = ((then.get("launch") or {}).get("adb")) or []
            cmds = cmds if isinstance(cmds, list) else [cmds]
            if cmds:
                cmd = inputs._adb_shell(cmds[0])
                srec["first_hop"] = {"how": "intent", "cmd": cmd}
                if cmd in nav.dead_cmds:
                    srec["first_hop"]["skipped"] = "this deep link did not land before"
                else:
                    w = nav.act_global("adb", why=f"first hop (deep link) -> {route}", cmd=cmd)
                    self._after_start(5)
                    if nav.on(w, route):
                        return w
                    nav.dead_cmds.add(cmd)
                    for e2 in nav.static.get("*", []):          # the same link as a page-graph edge
                        if e2.get("kind") == "deep-link" and e2.get("to") == route:
                            nav.dead_edges.add(nav.hop_key("*", route, "deep-link", e2))
        elif ck in ("auto", "graph-start", "route-data"):
            self.wait_hit(SETTLE)
            w = nav.where(label="first_hop_wait")
            srec["first_hop"] = {"how": f"{ck} (wait)"}
            if nav.on(w, route):
                return w
            if not (nav.assist_on and route in nav.ui_failed):
                w = nav.goto(route, min(deadline, time.time() + 40), explore=False, allowed=pages)
            if nav.on(w, route):
                return w
            if nav.nav_on:
                # v7: a first-run page static does not know (welcome / onboarding) in front of the start page
                w = nav.pass_first_run(w, route)
                if nav.on(w, route):
                    srec["first_hop"]["first_run_passed"] = True
                    return w
            self._deadline(deadline)
            w2 = self._assist(route, srec, "the page is opened by the app itself (auto) and did not open")
            if w2 is not None:
                nav.ui_failed.add(route)
                return w2
            w2 = self._llm_goto(route, srec, deadline, None, pages)
            if w2 is not None and nav.on(w2, route):
                return w2
            guards = [g.get("condition") for g in then.get("guards") or []]
            raise EntryGuard(route, ck, guards, w["screen"])
        if nav.on(w, route):
            return w
        if nav.assist_on and route in nav.ui_failed:
            return w
        w = nav.goto(route, min(deadline, time.time() + (60 if nav.assist_on else 120)), allowed=pages)
        return w

    def _llm_goto(self, route: str, srec: dict, deadline: float, hints: list[str] | None, allowed) -> dict | None:
        """v9 (--llm, CD_LLM_NAV=last): the guide's navigation, after the driver's UI search and the assisted jump
        both failed. None when it is not available; else the last observation (on the page or not). A Wall the
        guide could not pass is raised."""
        nav, g = self.nav, self.guide
        if g is None or not nav.llm_last() or not g.available():
            return None
        # from now on this route goes straight to the guide (its answers are replayed for free): the driver's
        # search and the jump used up a whole visit before the guide could start (Habitized habit_screen: 143 s)
        nav.llm_routes.add(route)
        # the guide has its own time, 90 s at least, also past the visit's deadline (never past the app's)
        dl2 = min(getattr(self, "app_deadline", deadline) - 10, max(deadline, time.time() + 90))
        if time.time() > dl2 - 20:
            return None
        srec["llm_navigation"] = True
        w = nav.goto(route, dl2, hints, allowed=allowed, llm=True)
        if nav.on(w, route):
            srec["arrived_by"] = "LLM guide (UI steps; the driver's search and the jump had failed)"
        return w

    def _assist(self, route: str, srec: dict, why: str) -> dict | None:
        """v7: assisted entry of `route` (Navigator.assist) with its bookkeeping. None when it did not work."""
        nav = self.nav
        if not real_route(route) or not getattr(nav, "assist_on", False):
            return None
        w = nav.assist(route, why=why)
        if w is not None:
            srec["arrived_by"] = "assisted (navigate by route)"
            srec["assisted"] = True
            self.assisted_now = route
        return w

    def _ui_path(self, path: dict, rec: dict, deadline: float, trace: Trace, mode: str = "full"):
        """mode full: every page step incl. the trigger; enter: stop on the final page (returns its
        observation); final: only the final page's actions (the app is already on that page)."""
        nav = self.nav
        self.trace = trace
        self.cur_path_obj = path
        S = path.get("_steps") or []
        pages = [st["screen"] for st in S]
        allowed = set(pages)
        real = real_route
        k = len(S) - 1 if mode == "final" else 0
        attempts: dict = {}
        while k < len(S):
            self._deadline(deadline)
            st = S[k]
            route = st["screen"]
            final = k == len(S) - 1
            attempts[k] = attempts.get(k, 0) + 1
            if attempts[k] > 3:
                raise PathFail(k, f"step {k} ({route}) attempted 3 times without moving on")
            self.cur_phase = "trigger" if final else f"step{k}"
            srec = {"step": k, "screen": route, "attempt": attempts[k], "actions": [],
                    "gestures": [a.get("gesture") for a in st["actions"]]}
            rec["steps"].append(srec)
            akey = stepkb.step_key(route)
            srec.update(key=akey, expected_screen=route, try_n=attempts[k],
                        try_total=len(self.ledger.attempts.get(akey, [])) + 1)
            self._cur_key = akey
            llm_s = self.guide.calls if self.guide else 0
            # 1. where are we? (the widgets of every action of this page are sent to the agent first,
            #    so this observation already shows them) already on a LATER page -> continue there
            nav.set_widgets([p for ai, a in enumerate(st["actions"])
                             for p in nav.widget_plan(inputs.alternatives(self.app, a),
                                                      self._prefix(inputs.alternatives(self.app, a), k, ai))])
            w = nav.where(label=f"step{k}_arrive")
            fresh = w                               # valid for the first action as long as nothing happened
            self.cur_screen = w["screen"]
            later = [j for j in range(k + 1, len(S)) if real(pages[j]) and nav.on(w, pages[j])]
            if mode != "final" and later and not (real(route) and nav.on(w, route)):
                trace.log("resync", from_step=k, to_step=later[-1], page=pages[later[-1]])
                srec["resync_to"] = later[-1]
                k = later[-1]
                continue
            launch = path.get("_launch") or {}
            if not nav.on(w, route) and k == 0 and mode != "final" and w["foreground"] and w["source"] == "signature" \
                    and len(nav.trail) <= 1 and launch.get("opens") == route and not (launch.get("then") or {}):
                # right after launch nothing identifies the page (no tag, no fingerprint): trust the
                # static claim that the launch opens it (Wiggles: its handlers are never found)
                w["routes"].append(route)
                w["source"] = "launch-opens (assumed)"
                trace.log("assume-page", page=route, why="launch opens it; no runtime identity")
            srec["arrived_by"] = "launch" if k == 0 else "previous step"
            if not nav.on(w, route):
                fresh = None
                hints = [t for a in st["actions"] for al in inputs.alternatives(self.app, a) for t in al["texts"]]
                try:
                    if route in getattr(nav, "llm_routes", ()) and self.guide is not None and self.guide.available():
                        srec["arrived_by"] = "navigator skipped (the guide navigated here before)"
                    elif k == 0 and mode != "final" and attempts[k] == 1:
                        w = self._first_hop(path, route, w, deadline, srec)
                        if not srec.get("assisted"):
                            srec["arrived_by"] = "first hop (" + str(srec.get("caller_kind")) + ")"
                    elif getattr(nav, "assist_on", False) and route in nav.ui_failed:
                        srec["arrived_by"] = "navigator skipped (no UI way found earlier in this run)"
                    else:
                        srec["arrived_by"] = "navigator (goto)"
                        # v7: with the assisted jump as a fallback the UI search gets half the time
                        t_ui = 40 if mode == "final" else (60 if getattr(nav, "assist_on", False) else 120)
                        w = nav.goto(route, min(deadline, time.time() + t_ui), hints, allowed=allowed)
                except Wall:
                    # v7: an input page on the way: the assisted jump goes past it, else the wall stands
                    w2 = self._assist(route, srec, "an input page is on the way")
                    if w2 is None:
                        w2 = self._llm_goto(route, srec, deadline, hints, allowed)     # v9: the guide fills it in
                        if w2 is None:
                            raise
                    w = w2
                if not nav.on(w, route):
                    # v7: no UI way worked (hop widget not found, page not identified, no static edge)
                    w2 = self._assist(route, srec, "no UI path worked")
                    if w2 is not None:
                        w = w2
                        nav.ui_failed.add(route)
                if not nav.on(w, route):
                    # v9: neither the UI search nor the jump entered the page: the LLM guide navigates
                    w2 = self._llm_goto(route, srec, deadline, hints, allowed)
                    if w2 is not None:
                        w = w2
                if srec.get("assisted"):
                    rec["assisted_entry"] = "route:" + route
                srec["navigated"] = True
                if not nav.on(w, route) and self.learn and self.scheduler == "target" and mode != "final":
                    w = self._arrive_by_recipe(akey, route, w, deadline, srec)
                if not nav.on(w, route):
                    self._deadline(deadline)        # out of time while navigating -> timeout, not "not reached"
            srec["screen_verified"], srec["seen"], srec["identified_by"] = nav.on(w, route), w["screen"], w["source"]
            if not srec["screen_verified"]:
                raise PathFail(k, f"page {route} not reached (on {w['screen']})")
            self._ledger_pass(akey, k, srec, w, llm_s, route=list(nav.action_trail), result_page=route)
            self.check_hit()
            if final and mode == "enter":
                rec["arrived"] = {"page": route, "after_s": round(time.time() - self.path_t0, 1)}
                return w
            # 2. the page's actions in order; the last action of the path is the trigger
            nxt = [p for p in pages[k + 1:] if real(p) or p == inputs.SHELL]
            acts = st["actions"]
            moved = False
            for ai, a in enumerate(acts):
                self._deadline(deadline)
                w0 = fresh if (ai == 0 and fresh is not None and nav.on(fresh, route)) else None
                fresh = None
                if final and ai == len(acts) - 1:
                    self._cur_key = stepkb.step_key(route, a, trigger=True)
                    srec["trigger_key"] = self._cur_key
                    self._trigger(a, path, route, k, srec, deadline, w0)    # raises
                before_act = w0 or {"screen": self.cur_screen}
                key = stepkb.step_key(route, a)
                self._cur_key = key
                llm_a = self.guide.calls if self.guide else 0
                w = self._do_action(a, route, k, ai, srec, deadline, nxt, w0)
                self._ledger_action(key, k, srec, a, w, llm_a, moved=not final and any(nav.on(w, p) for p in nxt if real(p)))
                if not final and inputs.is_open_action(a) and nxt and real(nxt[0]) and not nav.on(w, nxt[0]):
                    nav.claim(before_act, w, nxt[0])       # the open action led to an unidentified page
                if not final and any(nav.on(w, p) for p in nxt if real(p)):
                    moved = True
                    break
                if real(route) and not nav.on(w, route) and ai < len(acts) - 1:
                    # a guard action left the page (dialog closed it, wrong widget): come back
                    w = nav.goto(route, min(deadline, time.time() + 40), allowed=allowed)
                    if not nav.on(w, route):
                        raise PathFail(k, f"left page {route} during action {ai} and could not come back (on {w['screen']})")
            if not final:
                if moved:
                    srec["navigates_to"] = w["screen"]
                else:
                    srec["note"] = "next page not reached by the step's actions; the navigator takes over"
                k += 1
        return None

    def _explore_page(self, route: str | None, deadline: float, srec: dict, max_actions: int = 12):
        """No widget for the handler: the untried actions of the page, coming back after each."""
        nav = self.nav
        n_done = 0
        for _ in range(max_actions):
            self._deadline(deadline)
            w = nav.where()
            if route and not route.startswith("<") and not nav.on(w, route):
                w = nav.goto(route, min(deadline, time.time() + 40))
                if not nav.on(w, route):
                    break
            if nav.explore_one(w, set(), why="explore trigger page") is None:
                break
            n_done += 1
            self.wait_hit(0.5)
        srec["explored"] = n_done
        return n_done

    # ------------------------------------------------------------ whole app
    def done_targets(self) -> dict[str, dict]:
        out = {}
        if self.progress_file.exists():
            for line in self.progress_file.read_text().splitlines():
                if line.strip():
                    r = json.loads(line)
                    out[r["target"]] = r
        return out

    def run(self) -> dict:
        app, d = self.app, self.device
        sink = logger.add(self.out / "run.log", level="DEBUG", enqueue=True, filter=lambda r: r["extra"].get("serial") == d.serial)
        t0 = time.time()
        app_deadline = t0 + self.app_timeout
        self.app_deadline = app_deadline
        meta = {"app": app.label, "stem": app.stem, "apk": str(app.apk), "serial": d.serial, "started": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tagging": self.tagging, "scheduler": self.scheduler, "hooks": self.hook_mode, "target_timeout": self.target_timeout, "app_timeout": self.app_timeout, "fresh": self.fresh,
                "scope": "UI targets only (a path through a Compose screen / app shell); only their UI paths are tried"}
        try:
            d.start_frida_server()
            try:
                meta["install"] = d.install(app.apk, app.pkg)
            except DeviceError as ex:
                # not installable on this device (AsComplete: x86_64-only native code on the arm64
                # emulators -> INSTALL_FAILED_NO_MATCHING_ABIS): report every UI target as such
                meta["install_error"] = str(ex)[-200:]
                meta["app_broken"] = True
                logger.error(f"[{d.serial}] {app.pkg}: {meta['install_error']}")
                names = list(app.paths)
                for i in inputs.ui_targets(app):
                    r = {"target": names[i], "tidx": i, "hookable": self.specs[i]["hookable"], "status": "not-installable",
                         "paths": [], "n_paths": len(inputs.ui_paths(app.paths[names[i]])), "seconds": 0.0}
                    with open(self.progress_file, "a") as f:
                        f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
                meta["ui_targets"] = len(inputs.ui_targets(app))
                return meta
            d.force_stop(app.pkg)
            if inputs.env_on("CD_FIXTURES"):                    # v6: user files on shared storage (once per device)
                try:
                    from . import fixtures
                    meta["fixtures"] = fixtures.push(d)
                except Exception as ex:
                    meta["fixtures"] = {"error": str(ex)[:200]}
            self.perm_plan = permissions.analyse(app.apk)
            meta["permissions"] = {"plan": self.perm_plan, "applied": self.grant_permissions(log=True)}
            meta["baseline"] = self.baseline()
            logger.info(f"[{d.serial}] {app.label}: {meta['install']}; baseline {meta['baseline']}")
            # broken: no process, or a FATAL exception in the main process without our agent
            # (OpenCallShield: "CompositionLocal LocalLifecycleOwner not present" on every start)
            meta["app_broken"] = not meta["baseline"]["alive"] or bool(meta["baseline"].get("main_crash"))
            # recorded, not "broken": code that runs at start still counts (e.g. hits
            # before a Play license screen)
            meta["license_blocked"] = bool(meta["baseline"].get("license_blocked"))
            self.session = Session(d.serial, app.pkg, self.cfg)
            self.session.open()
            self.nav = Navigator(self)
            if not meta["app_broken"]:
                meta["hooks_deferred"] = self.smoke_launch()
            if self.hook_mode == "single":
                # the smoke launch ran with every hook (it only decides whether hooks must be
                # deferred); its start-up hits belong to no target's own path: forget them
                with self.session.lock:
                    self.session.hits.clear()
                    self.session.hit_log.clear()
                self.reached.clear()
                self.cfg["hooks"] = []
            done = self.done_targets()
            names = list(app.paths)
            ui = inputs.ui_targets(app)
            if self.only is not None:
                ui = [i for i in ui if i in self.only]
            ui.sort(key=lambda i: min((p.get("length") or {}).get("screens") or 0 for p in inputs.ui_paths(app.paths[names[i]]).values()))
            todo = [i for i in ui if names[i] not in done]
            meta["ui_targets"] = len(ui)
            if self.scheduler == "target":
                kb = self.out / f"{app.stem}-steps.json"
                if self.steps_kb:
                    meta["steps_kb"] = self.steps_kb if self.ledger.load(Path(self.steps_kb), from_run=True) else f"not found: {self.steps_kb}"
                elif done and kb.exists():
                    meta["steps_kb"] = str(kb) if self.ledger.load(kb) else None
                if meta.get("steps_kb"):
                    logger.info(f"[step] ledger loaded from {meta['steps_kb']}: {self.ledger.summary()}")
            logger.info(f"[{d.serial}] {app.pkg}: {len(ui)} UI targets ({len(todo)} to run), app budget {self.app_timeout:.0f}s")
            if self.scheduler == "screen" and not meta["app_broken"]:
                from .scheduler import ScreenScheduler
                sch = ScreenScheduler(self, todo, app_deadline)
                recs = sch.run()
                meta["visits"] = sch.visits
                meta["first_hop_fail"] = self.first_hop_fail
                meta["walls"] = [list(k) for k in self.nav.walls]
                for r in recs:
                    with open(self.progress_file, "a") as f:
                        f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
                    logger.info(f"[{d.serial}] {app.pkg} t{r['tidx']} {r['status']}{' (' + r['reached_mode'] + ')' if r.get('reached_mode') else ''} "
                                f"({len(r['paths'])}/{r['n_paths']} UI paths) {r['target'][:90]}")
                todo = []
            for n_left, i in zip(range(len(todo), 0, -1), todo):
                t = names[i]
                left = app_deadline - time.time()
                if left < 20:
                    r = {"target": t, "tidx": i, "hookable": self.specs[i]["hookable"], "status": "not-tried (app budget)",
                         "paths": [], "n_paths": len(inputs.ui_paths(app.paths[t])), "seconds": 0.0}
                else:
                    r = self.run_target(i, t, self.specs[i], min(self.target_timeout, max(45.0, left / n_left)),
                                        broken=meta["app_broken"])
                with open(self.progress_file, "a") as f:
                    f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
                logger.info(f"[{d.serial}] {app.pkg} t{i} {r['status']} ({r['seconds']}s, {len(r['paths'])}/{r['n_paths']} UI paths) {t[:90]}")
                if self.scheduler == "target" and not meta["app_broken"]:
                    self._process_retries(app_deadline)
            if self.scheduler == "target":
                meta["step_ledger"] = {**self.ledger.summary(), "retried_paths": sum(
                    1 for r in self.target_results.values() for p in r["paths"] if p.get("retry_of")),
                    "reached_via_retry": sum(1 for r in self.target_results.values() if r.get("reached_via_retry")),
                    "parked_paths": sum(1 for r in self.target_results.values() for p in r["paths"] if p["status"] == "parked")}
                logger.info(f"[step] ledger: {meta['step_ledger']}")
            meta["finished"] = time.strftime("%Y-%m-%d %H:%M:%S")
            meta["seconds"] = round(time.time() - t0, 1)
        finally:
            if self.session:
                meta["frida_events"] = [e for e in self.session.events if e["event"] not in ("spawn", "trace")][-200:]
                meta["spawns"] = sum(1 for e in self.session.events if e["event"] == "spawn")
                meta["crashes"] = self.session.crashes
                meta["global_hits"] = {self.specs[k]["target"]: round(v["t"] - t0, 1) for k, v in self.session.hits.items()}
                self.session.close()
            if self.nav:
                self.nav.save()
            meta["relaunches"] = self.relaunches
            if self.guide is not None:
                meta["llm"] = self.guide.stats()
            meta["probes_off"] = getattr(self, "probes_off_reason", None)
            meta["explore"] = self.explore_log
            if self.nav is not None:
                meta["nav_state"] = {**self.nav.nav_stats, "ms": round(self.nav.nav_stats["ms"]),
                                     "assisted_routes": sorted(self.nav.assisted),
                                     "assist_failed": sorted(self.nav.assist_dead)}
            meta["tagging_off"] = getattr(self, "tagging_off_reason", None)
            if self.do_purge:
                try:
                    if self.perm_plan:
                        permissions.revoke_admins(d, self.perm_plan)
                    meta["purge"] = d.purge(app.pkg)
                    logger.info(f"[{d.serial}] removed {app.pkg} and its data/caches: {meta['purge']}")
                except Exception as e:
                    meta["purge"] = {"error": str(e)[:200]}
            (self.out / f"{app.stem}-run-meta.json").write_text(json.dumps(meta, indent=1, ensure_ascii=False, default=str))
            logger.remove(sink)
        return meta

    def run_target(self, i: int, target: str, spec: dict, budget: float, broken: bool = False) -> dict:
        paths = inputs.ui_paths(self.app.paths[target])
        t0 = time.time()
        res = {"target": target, "tidx": i, "hookable": spec["hookable"], "why_unhookable": spec.get("why"),
               "n_paths": len(paths), "n_all_paths": len(self.app.paths[target]), "budget": round(budget), "paths": [], "status": None}
        if not spec["hookable"]:
            res.update(status="unhookable", seconds=0.0)
            return res
        if broken:
            res.update(status="app-broken", seconds=0.0)
            return res
        deadline = t0 + budget
        names = list(paths)[: self.max_paths] if self.max_paths else list(paths)
        self.target_results[i] = res
        for k, pname in enumerate(names):
            now = time.time()
            if now > deadline - 10:
                break
            ran = sum(1 for x in res["paths"] if x["status"] != "parked")
            bk = self.ledger.blocking_key(paths[pname]) if self.learn else None
            if bk and (ran > 0 or k < len(names) - 1):
                # every earlier try of this step failed and no path ever passed it: do not spend the
                # budget on it now; the path is retried as soon as another path passes that step
                nf = self.ledger.failures(bk)
                pr = {"path": pname, "rank": paths[pname].get("rank"), "status": "parked", "failed_key": bk,
                      "reason": f"step {bk} failed {nf} time(s) in other paths and was never passed", "seconds": 0.0,
                      "pages": [s_["screen"] for s_ in paths[pname].get("_steps") or []]}
                self.ledger.add_pending(bk, target, i, pname, parked=True)
                res["paths"].append(pr)
                logger.info(f"[path] t{i} {pname}: parked at {bk[-60:]} ({nf} failure(s), never passed)")
                continue
            left = len(names) - k
            pdl = min(deadline, now + max(45.0, (deadline - now) / min(left, 4)))
            pdir = self.out / "targets" / f"t{i:02d}" / pname
            prev_run = [x for x in res["paths"] if x["status"] != "parked"]
            pr = self.run_path(spec, pname, paths[pname], pdl, pdir, probes=self.use_probes, generic=True,
                               keep_process=self.hook_mode == "single" and bool(prev_run)
                               and prev_run[-1]["status"] != "crash")
            if pr["status"] == "crash" and (pr.get("crash") or {}).get("native_in_frida") and time.time() < deadline - 20:
                # instrumentation crash: verify by running the path again without probes / generic ids
                logger.warning(f"  t{i} {pname}: native crash in frida-agent; retrying without probes and generic ids")
                pr2 = self.run_path(spec, pname, paths[pname], min(deadline, time.time() + 60), pdir.with_name(pname + "_retry"),
                                    probes=False, generic=False)
                pr2["retry_of_crash"] = pr.get("crash")
                pr = pr2
            res["paths"].append(pr)
            logger.debug(f"  t{i} {pname} {pr['status']} {pr.get('reason') or pr.get('phase')}")
            if pr["status"] != "reached" and pr.get("failed_key") and not pr["failed_key"].endswith("|trigger"):
                self.ledger.add_pending(pr["failed_key"], target, i, pname)
            if pr["status"] == "reached":
                res.update(status="reached", by_path=pname, path_rank=paths[pname].get("rank"))
                break
        if res["status"] is None:
            res["status"] = "not-reached"
        res["not_tried"] = [p for p in paths if p not in {x["path"] for x in res["paths"]}]
        res["seconds"] = round(time.time() - t0, 1)
        return res
