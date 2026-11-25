"""Screen-by-screen scheduling of an app's UI paths (improvements D2-D5, D7, D9, D10).

The per-target scheduler (executor.AppRunner.run_target) resets the app for every path and
gives each target about app budget / targets (~40 s), which is less than one path needs. Here the
unit of work is a screen visit instead:

  order    final screens by a greedy cover of the still-unreached UI targets (most targets first,
           then the cheapest dyn_cost); budget per visit = max(60 s, time left / screens left)
  enter    reset + launch once; walk the cheapest path's page steps up to the final screen
           (first hop by caller_kind, D3); if that fails try the next path with a different page
           sequence. A first page that turned out to be a wall / entry-guard is cached: later paths
           starting there get the same verdict without a launch.
  routine  on arrival: settle and collect hits (serves every `wait` trigger), then cheap stimuli
           once (scroll down / up, rotate, HOME + resume)
  triggers for every path of the screen whose target is still unreached (lowest dyn_cost first,
           `back` gestures last): come back to the screen if needed (no reset), run the final
           page's actions. A failed trigger marks its blocker set (D7): the target's other paths
           with the same blocker_set_id are skipped.
  hits     every target hook is live all the time (D5); a hit counts whenever it happens.
           reached_mode: confirmed = hit while running one of the target's own paths (its entry,
           its routine visit or its trigger); opportunistic = hit while doing something else.
  crash    the visit stops; the next visit starts with a reset.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from pathlib import Path

from loguru import logger

from . import inputs
from .navigator import SETTLE, LoopGuard, Trace, Wall


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", s)[-40:].strip("_") or "page"


class ScreenScheduler:
    def __init__(self, runner, todo: list[int], app_deadline: float):
        from .executor import AppCrashed, EntryGuard, PathFail, Reached
        self.E = {"AppCrashed": AppCrashed, "EntryGuard": EntryGuard, "PathFail": PathFail, "Reached": Reached}
        self.r = runner
        self.app = runner.app
        self.names = list(self.app.paths)
        self.todo = todo
        self.app_deadline = app_deadline
        self.t0 = time.time()
        # target index -> spec; only hookable targets are scheduled
        self.items: list[dict] = []          # one per UI path
        for i in todo:
            spec = runner.specs[i]
            t = self.names[i]
            for pname, p in inputs.ui_paths(self.app.paths[t]).items():
                self.items.append({"i": i, "t": t, "pname": pname, "p": p, "spec": spec,
                                   "screen": p["_steps"][-1]["screen"], "rec": None})
        self.failed_sets: set[tuple] = set()      # (target, blocker_set_id) that failed after the page was shown
        self.visits: list[dict] = []
        self.never: set[str] = set()
        self.bad_stimuli: set[str] = set()        # routine stimuli that crashed this app
        self.llm_pages: dict[str, int] = {}       # v9: page sessions of the LLM guide per screen (2 = no more)
        runner.bad_stimuli = self.bad_stimuli     # shared: the executor's wait triggers skip them too
        self.seq = 0

    # ------------------------------------------------------------ bookkeeping
    def reached_target(self, i: int) -> bool:
        return self.r.specs[i]["id"] in self.r.reached

    def open_items(self, screen: str | None = None) -> list[dict]:
        return [it for it in self.items if it["rec"] is None and it["spec"]["hookable"] and not self.reached_target(it["i"])
                and (screen is None or it["screen"] == screen)]

    def new_rec(self, it: dict, mode: str, visit: str) -> dict:
        p = it["p"]
        then = (p.get("_launch") or {}).get("then") or {}
        return {"path": it["pname"], "rank": p.get("rank"), "dyn_cost": p.get("dyn_cost"), "path_type": p.get("path_type"),
                "origin": p.get("origin"), "trigger_id": p.get("trigger_id"), "trigger_kind": inputs.trigger_kind(p),
                "screens": (p.get("length") or {}).get("screens"), "pages": [s["screen"] for s in p.get("_steps") or []],
                "caller_kind": then.get("caller_kind") or ("none" if not then else "unknown"),
                "blocker_set_id": p.get("blocker_set_id"),
                "unresolved_blockers": sum(1 for b in p.get("blockers") or [] if b.get("resolve") == "unknown"),
                "needs_data": any(str(b.get("needs") or "") == "non-empty" for b in p.get("blockers") or []),
                "mode": mode, "visit": visit, "steps": [], "status": None,
                # v6: the page is another activity's content, entered by starting that activity with adb (not
                # through the app's own UI): a target reached there is reached with an assisted entry
                **({"assisted_entry": inputs.activity_of(it["screen"])} if inputs.activity_of(it["screen"]) else {}),
                **({"assisted_entry": "activity:" + str((p.get("_launch") or {}).get("screen"))}
                   if (p.get("_launch") or {}).get("assisted") and not inputs.activity_of(it["screen"]) else {}),
                **({"assisted_entry": "route:" + self.r.assisted_now} if self.r.assisted_now else {}),
                "_llm0": self.r.guide.calls if self.r.guide else None}

    def finish(self, it: dict, rec: dict):
        """Attach a verdict to a path (first verdict wins) and write its run.json."""
        if it["rec"] is not None:
            return
        it["rec"] = rec
        llm0 = rec.pop("_llm0", None)
        if llm0 is not None:
            rec["llm_calls"] = self.r.guide.calls - llm0
        pdir = self.r.out / "targets" / f"t{it['i']:02d}" / it["pname"]
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "run.json").write_text(json.dumps(rec, indent=1, ensure_ascii=False, default=str))

    def chain(self, it: dict, since: float) -> dict | None:
        ph = self.r.session.probes_since(since)
        c = inputs.chain_depth(it["p"], ph)
        return c

    # ------------------------------------------------------------ main loop
    def run(self) -> list[dict]:
        r = self.r
        screens_done: set[str] = set()
        while True:
            left = self.app_deadline - time.time()
            open_ = self.open_items()
            if not open_ or left < 20:
                break
            by_screen: dict[str, set] = defaultdict(set)
            cost: dict[str, float] = {}
            for it in open_:
                if it["screen"] in screens_done or it["screen"] in self.never:
                    continue
                by_screen[it["screen"]].add(it["i"])
                cost[it["screen"]] = min(cost.get(it["screen"], 1e9), it["p"].get("dyn_cost") or 0)
            if not by_screen:
                break
            screen = max(by_screen, key=lambda s: (len(by_screen[s]), -cost[s]))
            # --llm: a visit may need a few guided steps on top (each ~3 s + the action)
            budget = max(60.0 + (30.0 if getattr(r, "guide", None) else 0.0), left / len(by_screen))
            if r.explore_on:
                # v6: time in proportion to the open targets of the screen (static 13 adds one small screen
                # per extra activity; an even split left the shell, where most targets are, a sixth)
                tot = sum(len(v) for v in by_screen.values())
                budget = max(budget if len(by_screen) == 1 else 90.0, left * len(by_screen[screen]) / max(1, tot))
            vs = [v for v in self.visits if v["screen"] == screen]
            # a screen is visited again while it still has untried paths, at most 3 times, and only
            # if its last visit decided at least one path (no endless re-entry of a dead screen)
            if len(vs) >= 3 or (vs and vs[-1].get("decided", 0) == 0):
                screens_done.add(screen)
                continue
            before = sum(1 for it in self.items if it["rec"] is not None)
            self.visit(screen, min(self.app_deadline, time.time() + budget))
            self.visits[-1]["decided"] = sum(1 for it in self.items if it["rec"] is not None) - before
        return self.target_records()

    # ------------------------------------------------------------ one screen
    def visit(self, screen: str, deadline: float):
        r, nav = self.r, self.r.nav
        self.seq += 1
        vname = f"v{self.seq:02d}_{_slug(screen)}"
        vdir = r.out / "visits" / vname
        vrec = {"visit": vname, "screen": screen, "targets": sorted({it["i"] for it in self.open_items(screen)}),
                "entries": [], "arrived": False, "routine_hits": [], "triggers": 0, "t_start": time.time()}
        self.visits.append(vrec)
        logger.info(f"[{r.device.serial}] {r.app.pkg} visit {vname}: {len(vrec['targets'])} targets, "
                    f"{len(self.open_items(screen))} paths, budget {deadline - time.time():.0f}s")
        items = sorted(self.open_items(screen), key=lambda it: (it["p"].get("dyn_cost") or 0, it["p"].get("rank") or 0))
        # --llm: time spent waiting for the model is given back to the visit (at most 45 s, never past
        # the app deadline) - #169: Read You ran out of visit budget while the guide was thinking
        guide = getattr(r, "guide", None)
        lat0 = guide.latency if guide else 0.0
        base_deadline = deadline

        def dl() -> float:
            return min(self.app_deadline, base_deadline + (min(45.0, guide.latency - lat0) if guide else 0.0))
        r.visit_llm0 = guide.calls if guide else 0
        # v9: with page sessions on, the driver's own exploration and triggers leave time for the guide: a quarter
        # of the visit, 60 to 150 s (only when the guide can still be asked and has not served this page twice)
        page_llm = bool(guide and guide.page_on and guide.available() and self.llm_pages.get(screen, 0) < 2)
        reserve = min(150.0, max(60.0, 0.25 * (deadline - time.time()))) if page_llm else 0.0
        # ---- enter: cheapest path per distinct page sequence
        tried_seq: set[tuple] = set()
        arrived = None
        entry_it = None
        for it in items:
            deadline = dl()
            if time.time() > deadline - 15:
                break
            seq = tuple(s["screen"] for s in it["p"]["_steps"])
            ck = ((it["p"].get("_launch") or {}).get("then") or {}).get("caller_kind")
            # a different page sequence or first-hop kind is a new way in; the same one is retried
            # at most 3 times per visit (exploration differs between attempts: loop guard, learned edges)
            n_same = sum(1 for x in tried_seq if x[:2] == (seq, ck))
            if n_same >= (1 if len(vrec["entries"]) >= 3 else 3):
                continue
            tried_seq.add((seq, ck, it["pname"]))
            first = seq[0]
            if first in r.first_hop_fail:
                v = r.first_hop_fail[first]
                for it2 in items:
                    if it2["rec"] is None and tuple(s["screen"] for s in it2["p"]["_steps"])[0] == first:
                        rec = self.new_rec(it2, "entry (cached)", vname)
                        rec.update(status=v["status"], reason=v["reason"] + " [cached from an earlier path]", failed_step=0,
                                   seconds=0.0)
                        self.finish(it2, rec)
                continue
            arrived = self.enter(it, vname, vdir, deadline, vrec)
            if arrived is not None:
                entry_it = it
                break
        if arrived is None:
            vrec["seconds"] = round(time.time() - vrec["t_start"], 1)
            return
        vrec["arrived"] = True
        trace = r.trace
        # ---- routine: settle + stimuli; hits are collected for every target. Stimuli run one at a
        # time; one that crashes the app (ScannerCode: rotating re-adds the camera preview ->
        # IllegalStateException) is never used again for this app, and the screen is re-entered so
        # its triggers still run.
        before = set(r.reached)
        r.cur_hook, r.cur_phase, r.cur_path = None, "routine", f"visit:{vname}"
        stimuli = [("scroll", None), ("rotate", None), ("resume", None)]
        try:
            r.wait_hit(SETTLE)
            w = nav.where(label="routine_settle")
            if nav.on(w, screen):
                for name, _ in stimuli:
                    if name in self.bad_stimuli:
                        continue
                    vrec["stimulus"] = name
                    if name == "scroll":
                        r.scroll_screen(w["nodes"]); r.wait_hit(1.2)
                        r.scroll_screen(w["nodes"], up=True); r.wait_hit(1.2)
                    elif name == "rotate":
                        r.device.rotate(); r.wait_hit(SETTLE); r.device.portrait(); r.wait_hit(SETTLE)
                    else:
                        nav.act_global("resume", why="routine: HOME + resume")
                        r.wait_hit(1.0)
                vrec.pop("stimulus", None)
        except self.E["AppCrashed"]:
            bad = vrec.pop("stimulus", "settle")
            vrec["crash"] = f"routine ({bad})"
            if bad != "settle":
                self.bad_stimuli.add(bad)
            logger.warning(f"[{r.device.serial}] {r.app.pkg}: the app crashed on stimulus '{bad}'; not used again")
        except Exception as e:                    # Reached cannot happen (cur_hook None)
            vrec["routine_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        new = set(r.reached) - before
        vrec["routine_hits"] = sorted(new)
        for it in items:
            if it["rec"] is None and it["spec"]["id"] in new and (it["p"]["actions"][-1].get("gesture") in ("wait", "resume")):
                rec = self.new_rec(it, "routine", vname)
                h = r.reached[it["spec"]["id"]]
                rec.update(status="reached", reached_mode="confirmed", phase="routine (page shown + stimuli)",
                           hit_after=round(h["t"] - vrec["t_start"], 2), seconds=0.0)
                self.finish(it, rec)
        if vrec.get("crash"):
            # re-enter once (reset + walk) and go on with the triggers
            again = self.enter(entry_it, vname + "_re", r.out / "visits" / (vname + "_re"), deadline, vrec) \
                if entry_it is not None and time.time() < deadline - 20 else None
            if again is None:
                vrec["seconds"] = round(time.time() - vrec["t_start"], 1)
                return
            vrec["re_entered"] = True
        # ---- v6: explore the page's states (tabs, dialogs, menus, sheets, list items, other activities) with
        # every hook live; the static components of the open paths are tapped first
        if r.explore_on:
            try:
                self.explore(screen, items, entry_it, vname, vrec, dl() - reserve)
            except self.E["AppCrashed"]:
                vrec["explore_crash"] = True
            except Exception as e:
                logger.exception("explore error")
                vrec["explore_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        # ---- triggers, lowest dyn_cost first, back gestures last
        trig = [it for it in items if it["rec"] is None]
        trig.sort(key=lambda it: (it["p"]["actions"][-1].get("gesture") == "back", it["p"].get("dyn_cost") or 0,
                                  it["p"].get("rank") or 0))
        ok = "ok"
        for n_left, it in zip(range(len(trig), 0, -1), trig):
            deadline = dl() - reserve
            if it["rec"] is not None:
                continue
            if self.reached_target(it["i"]):
                continue
            if (it["t"], it["p"].get("blocker_set_id")) in self.failed_sets:
                rec = self.new_rec(it, "trigger", vname)
                rec.update(status="skipped", reason="same blocker set as a failed path of this target (D7)", seconds=0.0)
                self.finish(it, rec)
                continue
            now = time.time()
            if now > deadline - 8:
                break
            idl = min(deadline, now + max(25.0, (deadline - now) / n_left))
            ok = self.trigger(it, vname, idl, vrec)
            if ok == "crash":
                break
        # ---- v9 (--llm): one guided session for the targets of this page that still did not run
        if page_llm and ok != "crash":
            try:
                # the session has its own time (80 s at least), also when the entry used up the visit
                self.llm_page(screen, items, vname, vrec, min(self.app_deadline - 5, max(dl(), time.time() + 130)))
            except self.E["AppCrashed"]:
                vrec["llm_page_crash"] = True
            except Exception as e:
                logger.exception("llm page session error")
                vrec["llm_page_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        vrec["seconds"] = round(time.time() - vrec["t_start"], 1)

    def home(self, screen: str, deadline: float) -> dict:
        """Cold start and back to `screen` (the explorer and the guide leave the page): the UI way, else the
        assisted jump when the page was entered that way."""
        r, nav = self.r, self.r.nav
        real = not inputs.is_shell(screen) and not screen.startswith("?")
        r.relaunch()
        w = nav.where(label="home")
        if real and not nav.on(w, screen):
            if r.assisted_now == screen:
                w = nav.assist(screen, why="back to the page") or w
            else:
                w = nav.goto(screen, min(deadline, time.time() + 60))
                if not nav.on(w, screen):
                    w2 = nav.assist(screen, why="back to the page")
                    if w2 is not None:
                        r.assisted_now = screen
                        w = w2
                if not nav.on(w, screen) and r.guide is not None and nav.llm_last() and r.guide.available():
                    w = nav.goto(screen, min(deadline, time.time() + 90), llm=True)     # mostly replayed answers
        return w

    def llm_page(self, screen: str, items: list[dict], vname: str, vrec: dict, deadline: float):
        """v9: the page session of the LLM guide (llm_guide.PageSession). Asked last: the routine, the explorer
        and the static triggers are free, a call is not. Targets that run are found by their hooks (records
        get `llm` from the hit); paths keep the verdict they already have."""
        r, nav, g = self.r, self.r.nav, self.r.guide
        todo = [it for it in items if it["spec"]["hookable"] and not self.reached_target(it["i"])]
        if not todo or deadline - time.time() < 40:
            return
        real = not inputs.is_shell(screen) and not screen.startswith("?")
        r.cur_hook, r.cur_phase, r.cur_path = None, "llm", f"visit:{vname}"
        r.path_t0 = time.time()
        w = nav.where(label="llm_page_start")
        if not w["foreground"] or (real and not nav.on(w, screen)):
            w = self.home(screen, deadline)
        if not w["foreground"] or (real and not nav.on(w, screen)):
            vrec["llm_page"] = {"skipped": "the page is not on screen"}
            return
        ps = g.page_session(screen, todo, chain=lambda it: self.chain(it, vrec["t_start"]), reached=self.reached_target,
                            home=lambda: self.home(screen, deadline), t_visit=vrec["t_start"])
        info = ps.run(deadline)
        self.llm_pages[screen] = self.llm_pages.get(screen, 0) + (1 if info.get("hits") or info.get("progress_steps") else 2)
        vrec["llm_page"] = info
        r.trace.log("llm-page", screen=screen, **{k: v for k, v in info.items() if k != "hits"}, hits=len(info.get("hits") or []))
        logger.info(f"[llm] page {vname}: {info['calls']} call(s), {info['steps']} step(s), {len(info['hits'])} target(s) ran, "
                    f"{info['progress_steps']} step(s) advanced a chain; ended: {info['ended']}")
        r.cur_screen = screen

    def explore(self, screen: str, items: list[dict], entry_it: dict | None, vname: str, vrec: dict, deadline: float):
        """v6: chain-guided exploration of the page (cdlib/explore.py). Paths whose trigger is `wait` (the
        target runs on composition / an effect / a lambda static could not tie to a widget) get their
        verdict here: reached when their target ran during the exploration, else failed with what was done.
        Paths with a widget trigger keep their own trigger afterwards (their target may already be hit)."""
        from .explore import Explorer
        r, nav = self.r, self.r.nav
        open_ = [it for it in items if it["rec"] is None and not self.reached_target(it["i"])]
        left = deadline - time.time()
        if not open_ or left < 45:
            return
        waits = [it for it in open_ if (it["p"]["actions"][-1].get("gesture") in ("wait", "resume"))]
        others = len(open_) - len(waits)
        # time: most of the visit when every open path only waits; a share when widget triggers follow
        share = float(os.environ.get("CD_EXPLORE_SHARE", 0.7)) if others else 0.9
        budget = max(30.0, min(left * share, float(os.environ.get("CD_EXPLORE_MAX", 900)), left - 30 - 25 * min(others, 4)))
        budget = min(budget, left - 10)
        # hot widgets: the static components of the open paths (trigger widget, guard enablers, candidates)
        plan, seen = [], set()
        for it in open_:
            # every component static relates to the path: its actions, and every enabler of its blockers (the
            # path's own actions only carry the first enabler of each blocker)
            acts = list(it["p"]["_steps"][-1]["actions"])
            for b in it["p"].get("blockers") or []:
                acts += [{"component_id": e.get("component_id")} for e in b.get("enabled_by") or []]
            for a in acts:
                alts = inputs.alternatives(self.app, a)
                key = json.dumps([x["matchers"] for x in alts], sort_keys=True)
                if alts and key not in seen and len(plan) < 80:
                    seen.add(key)
                    plan += nav.widget_plan(alts, f"cd-e-{inputs.short_hash(key, 5)}")
        nav.set_widgets(plan)
        real = not inputs.is_shell(screen) and not screen.startswith("?")

        def home():
            r.relaunch()
            w = nav.where(label="explore_home")
            if real and not nav.on(w, screen):
                if r.assisted_now == screen:               # this page was entered by an assisted jump: again
                    w = nav.assist(screen, why="explorer: back to the page") or w
                else:
                    w = nav.goto(screen, min(deadline, time.time() + 60))
                    if not nav.on(w, screen):
                        w2 = nav.assist(screen, why="explorer: back to the page")
                        if w2 is not None:
                            r.assisted_now = screen
                            w = w2
            return w
        if r.explorer is None:
            r.explorer = Explorer(r)
        ex = r.explorer
        ex.home = home
        r.cur_hook, r.cur_phase, r.cur_path = None, "explore", f"visit:{vname}"
        r.path_t0 = time.time()
        f0, s0 = len(ex.finds), len(ex.steps)
        info = ex.run(nav.where(label="explore_start"), time.time() + budget, label=f"{vname}")
        info.update(hot_plans=len(plan), wait_paths=len(waits), widget_paths=others,
                    hot_taps=sum(1 for s in ex.steps[s0:] if s.get("prio") == 0))
        vrec["explore"] = info
        r.explore_log.append({"visit": vname, "screen": screen, **info})
        finds = {f["hook"]: f for f in ex.finds[f0:]}
        r.trace.log("explore", **info, finds=[{k: f.get(k) for k in ("hook", "after", "how", "depth", "trail", "activity")}
                                              for f in finds.values()],
                    steps=ex.steps[s0:][-200:])
        for it in open_:
            hid = it["spec"]["id"]
            if hid in finds and it["rec"] is None:
                f = finds[hid]
                rec = self.new_rec(it, "explore", vname)
                rec.update(status="reached", reached_mode="confirmed", phase="explore (page states)",
                           hit_after=round(f["t"] - vrec["t_start"], 2), seconds=0.0,
                           found={k: f.get(k) for k in ("after", "how", "depth", "trail", "activity")})
                rec["chain"] = self.chain(it, vrec["t_start"])
                self.finish(it, rec)
        for it in waits:
            if it["rec"] is not None or self.reached_target(it["i"]):
                continue
            rec = self.new_rec(it, "explore", vname)
            kind = rec["trigger_kind"]
            reason = (f"{kind}: page shown and explored ({info['actions']} action(s), {info['states']} state(s), "
                      f"{info.get('rounds', 1)} round(s)), target not executed")
            if rec["unresolved_blockers"]:
                reason += f" — guarded ({rec['unresolved_blockers']} unresolved blockers)"
            if rec["needs_data"]:
                reason += " — needs data"
            rec.update(status="failed", failed_step=len(it["p"]["_steps"]) - 1, reason=reason, seconds=0.0,
                       steps=[{"step": len(it["p"]["_steps"]) - 1, "screen": screen, "actions": [],
                               "trigger": {"kind": kind, "gesture": "wait", "action": "explore"}}])
            rec["chain"] = self.chain(it, vrec["t_start"])
            self.failed_sets.add((it["t"], it["p"].get("blocker_set_id")))
            self.finish(it, rec)
        # back on the page for the widget triggers
        w = nav.where(label="explore_end")
        if not nav.on(w, screen) or ex.path:
            try:
                home()
            except Exception:
                pass
        r.cur_screen = screen

    def enter(self, it: dict, vname: str, vdir: Path, deadline: float, vrec: dict) -> dict | None:
        """Reset, launch, walk to the final page of `it`. Returns the observation on arrival, or
        None (the path gets its verdict)."""
        r, nav = self.r, self.r.nav
        llm_nav = bool(getattr(r, "guide", None) and nav.llm_last() and r.guide.available())
        rec = self.new_rec(it, "entry", vname)
        group = self.open_items(it["screen"])
        # D9: the probes of every open path of this screen, de-duplicated, installed once per visit
        pspecs, seen = [], set()
        # v6: first the units behind each path's UI gates (static 13 `gates`): they tell the explorer which
        # gate an action passed; then the rest of the chains
        for x in group:
            gu = set(inputs.gate_units(x["p"]))
            for ps in inputs.probe_specs(x["p"], {x["t"]}, gates_first=True):
                if (x["p"].get("call_sequence") or [None] * (ps["k"] + 1))[ps["k"]] in gu and ps["sig"] not in seen \
                        and len(pspecs) < 70:
                    seen.add(ps["sig"])
                    pspecs.append(ps)
        for x in group:
            for ps in inputs.probe_specs(x["p"], {x["t"]}):
                if ps["sig"] not in seen and len(pspecs) < 100:
                    seen.add(ps["sig"])
                    pspecs.append(ps)
        r.cfg["probes"] = [{k: p[k] for k in ("id", "cls", "name", "params")} for p in pspecs] if r.use_probes else []
        r.cfg["generic"] = True
        r.assisted_now = None                      # v7: set when this visit's page is entered by an assisted jump
        t_start = time.time()
        r.cur_hook, r.cur_phase, r.cur_screen, r.cur_path = it["spec"]["id"], "launch", None, it["pname"]
        r.reset()
        r.path_t0 = time.time()
        r.lat_mark = r.guide.latency if getattr(r, "guide", None) else 0.0
        trace = Trace(r, vdir / f"entry_t{it['i']:02d}_{it['pname']}", r.shots)
        r.trace = trace
        nav.trace, nav.guard = trace, LoopGuard()
        launch = it["p"].get("_launch") or {}
        # v7: the visit starts in an activity opened by adb (not through the app's own UI)
        r.assisted_launch = ("activity:" + str(launch.get("screen"))) if launch.get("assisted") else None
        r.launch_cmd = inputs._adb_shell(launch["adb"]) if launch.get("adb") else None
        trace.log("entry", target=it["t"], path=it["pname"], pages=rec["pages"], caller_kind=rec["caller_kind"],
                  launch=r.launch_cmd, probes=len(pspecs))
        vrec["entries"].append({"target": it["i"], "path": it["pname"], "pages": rec["pages"]})
        w = None
        E = self.E
        try:
            r.launch_app()
            r._after_start()
            time.sleep(SETTLE)
            if not r.device.pids(r.app.pkg) and r.cfg["probes"]:
                # the process is gone right after an instrumented launch, without a Java crash: a
                # probe hook kills it (JetSnack: 41 x "process-terminated"). Probes off for this app.
                r.use_probes = False
                r.probes_off_reason = "the app process died right after launch with call-chain probes"
                logger.warning(f"[{r.device.serial}] {r.app.pkg}: {r.probes_off_reason}; probes disabled for this app")
                trace.log("probes-off", reason=r.probes_off_reason)
                trace.close()
                return self.enter(it, vname, vdir, deadline, vrec)
            if not r.device.pids(r.app.pkg) and r.tagging:
                # still dying with probes off: the tagging pass (it walks live Compose objects
                # through reflection) kills it (Archiv: 50 entries, all "app died"). Tagging off:
                # text / bounds navigation only, for this app.
                r.tagging = False
                r.cfg["runtime"] = None
                r.tagging_off_reason = "the app process died right after launch with Compose tagging (probes already off)"
                logger.warning(f"[{r.device.serial}] {r.app.pkg}: {r.tagging_off_reason}; tagging disabled for this app")
                trace.log("tagging-off", reason=r.tagging_off_reason)
                trace.close()
                return self.enter(it, vname, vdir, deadline, vrec)
            if not r.device.pids(r.app.pkg):
                raise self.E["AppCrashed"]()
            r.check_hit()
            w = r._ui_path(it["p"], rec, deadline, trace, mode="enter")
        except E["Reached"] as x:            # its own target fired while navigating: keep going for the others
            rec.update(status="reached", reached_mode="confirmed", phase=x.phase, hit_after=round(x.hit["t"] - r.path_t0, 2))
            r.cur_hook = None
            try:
                w = r._ui_path(it["p"], {"steps": []}, deadline, trace, mode="enter")
            except Exception as e2:
                w = None
                trace.log("entry-continue-failed", error=f"{type(e2).__name__}: {str(e2)[:160]}")
        except Wall as x:
            rec.update(status="wall", reason=str(x), failed_step=0, wall_page=x.page)
            if rec["steps"] and rec["steps"][-1]["step"] == 0 and not llm_nav:
                r.first_hop_fail[rec["pages"][0]] = {"status": "wall", "reason": str(x)}
        except E["EntryGuard"] as x:
            rec.update(status="entry-guard", reason=str(x), failed_step=0, guards=x.guards)
            if not llm_nav:                # with the guide the first page is tried again (by the guide)
                r.first_hop_fail[rec["pages"][0]] = {"status": "entry-guard", "reason": str(x)}
        except E["PathFail"] as x:
            rec.update(status="failed", failed_step=x.step, reason=x.reason)
        except E["AppCrashed"]:
            rec.update(status="crash", reason="app died while entering the screen")
        except TimeoutError:
            rec.update(status="timeout", reason="visit budget exhausted while entering the screen")
        except Exception as e:
            logger.exception(f"entry {it['pname']} error")
            rec.update(status="error", reason=f"{type(e).__name__}: {str(e)[:200]}")
        if llm_nav and rec["status"] in ("wall", "entry-guard", "failed", "timeout"):
            # v9: the driver could not enter this page: the next visit goes straight to the LLM guide
            nav.llm_routes.update(p for p in rec["pages"] if not p.startswith(("<", "?")))
        rec["seconds"] = round(time.time() - t_start, 1)
        rec["chain"] = self.chain(it, r.path_t0)
        trace.log("entry-verdict", status=rec["status"] or "arrived", reason=rec.get("reason"))
        if r.shots:
            r.device.screencap(trace.pdir / "final.png")
        trace.close()
        if rec["status"] is not None:
            self.finish(it, rec)
            if rec["status"] != "reached" or w is None:
                return None
        else:
            it["entry_rec"] = rec
        # arrived: the entry path's own trigger runs with the others; the visit trace continues
        r.trace = Trace(r, vdir / "on_screen", r.shots)
        nav.trace = r.trace
        return w

    def trigger(self, it: dict, vname: str, deadline: float, vrec: dict) -> str:
        r, nav = self.r, self.r.nav
        E = self.E
        rec = self.new_rec(it, "trigger", vname)
        if it.get("entry_rec"):
            rec["entry"] = {k: it["entry_rec"].get(k) for k in ("steps", "arrived", "seconds")}
            if it["entry_rec"].get("_llm0") is not None:
                rec["_llm0"] = it["entry_rec"]["_llm0"]      # LLM calls of the entry count for this path too
        trace = r.trace
        t_start = time.time()
        r.cur_hook, r.cur_phase, r.cur_path = it["spec"]["id"], "trigger", it["pname"]
        r.path_t0 = t_start
        r.lat_mark = r.guide.latency if getattr(r, "guide", None) else 0.0
        trace.log("trigger-start", target=it["t"], path=it["pname"], trigger=rec["trigger_kind"],
                  gestures=[a.get("gesture") for a in it["p"]["_steps"][-1]["actions"]])
        out = "ok"
        try:
            r._ui_path(it["p"], rec, deadline, trace, mode="final")
            raise E["PathFail"](None, "trigger performed, target not executed")
        except E["Reached"] as x:
            rec.update(status="reached", reached_mode="confirmed", phase=x.phase, hit_after=round(x.hit["t"] - t_start, 2))
        except E["PathFail"] as x:
            reason = x.reason
            if re.search(r"page shown|not executed", reason or ""):
                self.failed_sets.add((it["t"], it["p"].get("blocker_set_id")))
                if rec["unresolved_blockers"]:
                    reason += f" — guarded ({rec['unresolved_blockers']} unresolved blockers)"
                if rec["needs_data"]:
                    reason += " — needs data"
            rec.update(status="failed", failed_step=x.step, reason=reason)
        except Wall as x:
            rec.update(status="wall", reason=str(x), wall_page=x.page)
        except E["AppCrashed"]:
            rec.update(status="crash", reason="app died during the trigger")
            out = "crash"
        except TimeoutError:
            rec.update(status="timeout", reason="trigger budget exhausted")
        except Exception as e:
            logger.exception(f"trigger {it['pname']} error")
            rec.update(status="error", reason=f"{type(e).__name__}: {str(e)[:200]}")
        if rec["status"] != "reached" and it["spec"]["id"] in r.reached:
            h = r.reached[it["spec"]["id"]]
            if h["t"] >= t_start:
                rec.update(status="reached", reached_mode="confirmed", phase="late", hit_after=round(h["t"] - t_start, 2), reason=None)
        crashes = r.session.crashes_since(t_start)
        if crashes:
            log = r.device.sh("logcat -b crash -d", timeout=15)
            pdir = r.out / "targets" / f"t{it['i']:02d}" / it["pname"]
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "crash.txt").write_text(log + "\n\n" + json.dumps(crashes, indent=1, default=str))
            rec["crash"] = {"native_in_frida": "frida-agent" in log, "java": "FATAL EXCEPTION" in log}
            out = "crash"
        rec["seconds"] = round(time.time() - t_start, 1)
        rec["chain"] = self.chain(it, vrec["t_start"])       # probes of the whole visit (entry included)
        trace.log("verdict", path=it["pname"], status=rec["status"], reason=rec.get("reason"), chain=rec.get("chain"))
        vrec["triggers"] += 1
        self.finish(it, rec)
        return out

    # ------------------------------------------------------------ results per target
    def target_records(self) -> list[dict]:
        r = self.r
        by_t: dict[int, list[dict]] = defaultdict(list)
        for it in self.items:
            by_t[it["i"]].append(it)
        out = []
        for i in self.todo:
            t = self.names[i]
            spec = r.specs[i]
            its = by_t.get(i, [])
            paths = [it["rec"] for it in its if it["rec"] is not None]
            res = {"target": t, "tidx": i, "hookable": spec["hookable"], "why_unhookable": spec.get("why"),
                   "n_paths": len(inputs.ui_paths(self.app.paths[t])), "n_all_paths": len(self.app.paths[t]),
                   "paths": paths, "scheduler": "screen"}
            conf = next((p for p in paths if p["status"] == "reached"), None)
            hit = r.reached.get(spec["id"])
            if not spec["hookable"]:
                res["status"] = "unhookable"
            elif conf:
                res.update(status="reached", reached_mode="confirmed", by_path=conf["path"], path_rank=conf.get("rank"))
            elif hit:
                res.update(status="reached", reached_mode="opportunistic", by_path=None,
                           reached_at={k: hit.get(k) for k in ("page", "phase", "path", "action")})
            elif not paths:
                # nothing of this target ran: its screen was given up (visited 3 times / a visit decided
                # nothing, never entered) or the app budget ran out before the screen came up
                scr = {it["screen"] for it in its}
                vs = [v for v in self.visits if v["screen"] in scr]
                if vs and not any(v.get("arrived") for v in vs):
                    res.update(status="not-reached", reason=f"screen not entered in {len(vs)} visit(s): "
                                                              + ", ".join(sorted(scr))[:120])
                else:
                    res["status"] = "not-tried (app budget)"
            else:
                st = {p["status"] for p in paths}
                res["status"] = "wall" if st == {"wall"} else "entry-guard" if st <= {"entry-guard", "wall"} and "entry-guard" in st \
                    else "not-reached"
            if hit and hit.get("llm"):
                res["llm"] = hit["llm"]                      # v9: the target ran during this guide action
            if hit and hit.get("llm_calls_in_visit"):
                res["llm_calls_in_visit"] = hit["llm_calls_in_visit"]     # the visit needed the guide before the hit
            if hit and hit.get("stack"):
                # v6: the real call chain of the first hit, and how much of the static chains it confirms
                res["hit_stack"] = hit["stack"][:40]
                res["chain_check"] = inputs.chain_check(inputs.ui_paths(self.app.paths[t]), hit["stack"])
            if conf and conf.get("assisted_entry"):
                res["assisted_entry"] = conf["assisted_entry"]
            elif not conf and hit and hit.get("assisted"):
                res["assisted_entry"] = hit["assisted"]
            res["not_tried"] = [it["pname"] for it in its if it["rec"] is None]
            res["seconds"] = round(sum(p.get("seconds") or 0 for p in paths), 1)
            out.append(res)
        return out
