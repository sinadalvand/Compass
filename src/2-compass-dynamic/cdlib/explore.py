"""Page-state exploration with call-chain feedback (compass-dynamic v6).

Why: most unreached targets sit on a page the run did show ("page shown, target code not run"). Static ties
them to the page (often the app shell) with a `wait` trigger, but the code only runs in a UI state the page
does not start in: another tab of a pager, an open dialog / menu / bottom sheet, a list item, a second
activity. The v4 run did nothing on such pages (scroll + rotate). The explorer drives the page through its
states instead, with every target hook live:

  state       the set of clickable things on screen (labels; coarse bounds for unlabelled ones). Two
              observations are the same state when their sets overlap by >= SAME (texts that change by
              themselves - timers, counters - do not make a new state)
  search      online and depth-first: on the state on screen, do its next untried action; a new state is
              explored at once (depth <= max_depth). A finished state is left with `back`; when that leads
              nowhere new, a state that still has actions is reached again by a cold start + the recorded
              actions that led to it (its trail). No exact state restoration is assumed.
  candidates  (1) nodes the agent tagged for a static component of an open path (`hot` resource-id
              prefixes: the trigger widget, or a widget whose handler writes the state a gate of the chain
              reads); (2) bottom-bar tabs; (3) everything else top-down. Rows of one list count once
              (first two items, plus one long-click); destructive labels are never pressed; closing
              buttons last; empty text fields of a state are filled once before its buttons are pressed
  feedback    after every action: new target hits and new call-chain probe hits (a chain unit that ran
              for the first time in this app run). A state gets more actions while it keeps producing
              them (`gain`), a cold state is left early
The explorer never raises on a target hit: hits are collected by the runner (D5) and reported in `finds`.
"""
from __future__ import annotations

import re
import time

from loguru import logger

from .device import bounds, center
from .navigator import CLOSING, DESTRUCTIVE, PROGRESS, SETTLE, bottom_nav, clickable_nodes, is_input, node_label

SAME = 0.72          # Jaccard overlap of two clickable sets that count as one state
EXPLORE_SETTLE = 1.2 # seconds between an action and the observation (the dump adds ~2.4 s)
COLD = 4             # a state is left after this many actions in a row that changed nothing and ran no new code
HOT = ("cd-e-", "cd-w-", "cd-g-")
# never pressed while exploring: they leave the app for good or change the device
LEAVE = re.compile(r"\b(rate( us| app)?|share|donate|buy|purchase|upgrade|premium|privacy policy|terms|licen[sc]es?|"
                   r"github|website|open source|play store|send feedback|contact|translate|sponsor|telegram|discord)\b", re.I)


class Stop(Exception):
    pass


def _coarse(b: str) -> str:
    x1, y1, x2, y2 = bounds(b)
    return f"{x1 // 40},{y1 // 40},{(x2 - x1) // 40},{(y2 - y1) // 40}"


class Explorer:
    def __init__(self, runner, max_depth: int = 3, root_actions: int = 24, state_actions: int = 7,
                 home=None, hot: tuple = HOT, fill: bool = True):
        self.r, self.nav, self.d, self.pkg = runner, runner.nav, runner.device, runner.app.pkg
        self.max_depth, self.root_actions, self.state_actions = max_depth, root_actions, state_actions
        self.home = home                      # () -> observation of the base page after a cold start
        self.hot, self.fill = hot, fill
        self.states: list[frozenset] = []     # states already expanded in this app run
        self.dead: set[tuple] = set()         # (state index, action key): crashed / left the app
        self.steps: list[dict] = []           # one record per action
        self.finds: list[dict] = []           # one record per newly hit target
        self.seen_hits: set = set()
        self.seen_probes: set = set()
        self.cur: dict | None = None
        self.taps = 0
        self.info: dict[int, dict] = {}       # state index -> trail, depth, tried actions, budget
        self.path: list[dict] = []            # state-changing actions since the last cold start
        self.colds = 0
        self.round, self.rounds, self.rows = 1, 3, 2
        self.filled: set[int] = set()
        self.deadline = 0.0
        self.prime()

    # ------------------------------------------------------------ feedback
    def prime(self):
        """What already ran before the exploration: not counted as its gain."""
        s = self.r.session
        if s is not None:
            self.seen_hits |= set(s.hits)
            self.seen_probes |= {e["id"] for e in list(s.probe_log)}

    def gain(self, action: dict | None, trail: list) -> tuple[int, int]:
        s = self.r.session
        try:
            self.r.collect_hits()
        except Exception:
            pass
        new_h = [h for h in list(s.hits) if h not in self.seen_hits]
        new_p = {e["id"] for e in list(s.probe_log)} - self.seen_probes
        self.seen_hits |= set(new_h)
        self.seen_probes |= new_p
        focus = self.d.current_focus() if new_h else None
        for h in new_h:
            self.finds.append({"hook": h, "t": time.time(), "after": (action or {}).get("label"),
                               "how": (action or {}).get("how"),
                               "trail": [f"{a['how']}:{a['label']}" for a in trail + ([action] if action else [])],
                               "depth": len(trail) + (1 if action else 0), "activity": focus,
                               "stack": s.hits[h].get("stack")})
        return len(new_h), len(new_p)

    # ------------------------------------------------------------ states
    def key(self, w: dict) -> frozenset:
        ks = set()
        for n in clickable_nodes(w.get("nodes") or [], self.pkg):
            if is_input(n):                               # what is typed into a field is not a new state
                ks.add("input@" + _coarse(n["bounds"]))
                continue
            lab = node_label(n) or self.nav._child_label(n, w["nodes"])
            ks.add(lab[:40] if lab else "@" + _coarse(n["bounds"]))
        return frozenset(ks)

    @staticmethod
    def same(a: frozenset, b: frozenset) -> bool:
        if not a and not b:
            return True
        return len(a & b) / max(1, len(a | b)) >= SAME

    def index(self, k: frozenset) -> int | None:
        return next((i for i, s in enumerate(self.states) if self.same(s, k)), None)

    # ------------------------------------------------------------ candidates
    def candidates(self, w: dict, limit: int) -> list[dict]:
        nodes = w["nodes"]
        tabs = bottom_nav(nodes, self.pkg)
        cl = [n for n in clickable_nodes(nodes, self.pkg) if not is_input(n)]
        # rows of one list: clickable nodes of the same class and size, >= 4 of them -> first two only
        groups: dict[tuple, list] = {}
        for n in cl:
            x1, y1, x2, y2 = bounds(n["bounds"])
            groups.setdefault((n.get("class"), (x2 - x1) // 8, (y2 - y1) // 8), []).append(n)
        skip, rows = set(), []
        for g in groups.values():
            if len(g) >= 4 and not any(n["bounds"] in tabs for n in g):
                g.sort(key=lambda n: (bounds(n["bounds"])[1], bounds(n["bounds"])[0]))
                skip |= {id(n) for n in g[self.rows:]}
                rows.append(g[0])
        out = []
        for n in cl:
            if id(n) in skip:
                continue
            lab = node_label(n) or self.nav._child_label(n, nodes)
            if DESTRUCTIVE.search(lab or "") or LEAVE.search(lab or ""):
                continue
            rid = n.get("resource-id", "")
            x1, y1, x2, y2 = bounds(n["bounds"])
            prio = 0 if rid.startswith(self.hot) else 1 if PROGRESS.search(lab or "") else 2 if n["bounds"] in tabs else 3
            if CLOSING.search(lab or ""):
                prio = 6
            out.append({"prio": prio, "how": "click", "label": (lab or "")[:40], "key": (lab[:40] if lab else "@" + _coarse(n["bounds"])),
                        "bounds": n["bounds"], "rid": rid, "y": y1, "x": x1})
        for n in rows[:1] + [n for n in cl if n.get("long-clickable") == "true" and id(n) not in skip][:1]:
            lab = node_label(n) or self.nav._child_label(n, nodes)
            if DESTRUCTIVE.search(lab or ""):
                continue
            x1, y1, x2, y2 = bounds(n["bounds"])
            out.append({"prio": 5, "how": "longclick", "label": (lab or "")[:40],
                        "key": "L:" + (lab[:40] if lab else "@" + _coarse(n["bounds"])), "bounds": n["bounds"],
                        "rid": n.get("resource-id", ""), "y": y1, "x": x1})
        out.sort(key=lambda a: (a["prio"], a["y"], a["x"]))
        seen, uniq = set(), []
        for a in out:
            if a["key"] not in seen:
                seen.add(a["key"])
                uniq.append(a)
        return uniq[:limit]

    def find(self, w: dict, a: dict) -> dict | None:
        cl = clickable_nodes(w["nodes"], self.pkg)
        if a["label"]:
            for n in cl:
                if (node_label(n) or self.nav._child_label(n, w["nodes"]))[:40] == a["label"]:
                    return n
        for n in cl:
            if n["bounds"] == a["bounds"]:
                return n
        if not a["label"]:
            c = a["key"].lstrip("L:").lstrip("@")
            for n in cl:
                if _coarse(n["bounds"]) == c:
                    return n
        return None

    # ------------------------------------------------------------ acting
    def observe(self) -> dict:
        self.cur = self.nav.where(label=None)
        return self.cur

    def act(self, n: dict, a: dict) -> dict:
        """Tap / long-press, a short settle, observe (the dump itself takes ~2.4 s more)."""
        r, nav = self.r, self.nav
        self.taps += 1
        how = "longclick" if a["how"] == "longclick" else "click"
        r.last_action = {"how": how, "page": r.cur_screen, "label": a["label"], "rid": n.get("resource-id"),
                         "why": "explore"}
        try:
            r.perform(n, how, nodes=self.cur["nodes"] if self.cur else None)
            if nav.trace:
                nav.trace.log("action", how=how, why="explore", bounds=n.get("bounds"), rid=n.get("resource-id"),
                              label=a["label"], on=r.cur_screen)
            time.sleep(EXPLORE_SETTLE)
            r.check_hit()
            self.cur = nav.where(label=None)
            r.cur_screen = self.cur["screen"]
        except Exception as e:                     # AppCrashed (check_hit) or a device error
            if type(e).__name__ != "AppCrashed":
                raise
            self.cur = {"foreground": False, "nodes": [], "screen": None, "crashed": True}
        return self.cur

    def fill_fields(self, w: dict, si: int) -> list[str]:
        """Once per state: a value in every empty text field that is not a search box (a form's buttons stay
        disabled or do nothing while its fields are empty), then the soft keyboard is closed."""
        if not self.fill or si in self.filled:
            return []
        self.filled.add(si)
        from .executor import INPUT_TEXT
        from .navigator import SEARCH
        done = []
        for n in w["nodes"]:
            if n.get("package") != self.pkg or not is_input(n) or n.get("enabled") == "false":
                continue
            if (n.get("text") or "").strip() and n.get("text") != n.get("hint"):
                continue
            hint = " ".join(filter(None, (n.get("hint"), n.get("content-desc"), n.get("resource-id")))).lower()
            if SEARCH.search(hint):
                continue
            val = next((v for k, v in INPUT_TEXT.items() if k in hint), "test")
            self.d.tap(*center(n))
            time.sleep(0.4)
            self.d.text(val)
            done.append(f"{hint[:20] or 'field'}={val}")
            if len(done) >= 6:
                break
        if done:
            time.sleep(0.4)
            if "mInputShown=true" in self.d.sh("dumpsys input_method | grep -o 'mInputShown=[a-z]*'", timeout=15):
                self.d.back()                         # closes the keyboard only
                time.sleep(0.6)
            self.observe()
        return done

    def cold(self) -> dict:
        """Cold start of the base page (force-stop + launch, app data kept)."""
        if time.time() > self.deadline - 12:
            raise Stop()
        self.colds += 1
        if self.home is not None:
            self.cur = self.home()
        else:
            self.r.relaunch()
            self.cur = self.nav.where(label=None)
        self.path = []
        return self.cur

    def replay(self, trail: list) -> bool:
        """Cold start, then the recorded actions that led to a state. False when one is not on screen."""
        w = self.cold()
        for a in trail:
            n = self.find(w, a) if w and w.get("foreground") else None
            if n is None:
                return False
            w = self.act(n, a)
            self.path.append(a)
        return bool(w and w.get("foreground"))

    # ------------------------------------------------------------ search
    def enter(self, w: dict) -> int:
        """Index of the state on screen; a new state gets its trail, its depth and its action budget."""
        k = self.key(w)
        si = self.index(k)
        if si is None:
            self.states.append(k)
            si = len(self.states) - 1
            depth = len(self.path)
            self.info[si] = {"trail": list(self.path), "depth": depth, "tried": set(), "done": depth > self.max_depth,
                             "too_deep": depth > self.max_depth,
                             "budget": self.root_actions if depth == 0 else self.state_actions, "used": 0, "cold": 0}
        else:
            # a known state reached by a shorter way (an onboarding moved on: the cold start now lands deeper in
            # the app): its trail and depth follow, and a state that was only too deep is open again
            st = self.info[si]
            if len(self.path) < st["depth"]:
                st["trail"], st["depth"] = list(self.path), len(self.path)
                st.pop("lost", None)
                if len(self.path) == 0:
                    st["budget"] = max(st["budget"], self.root_actions)
                if st.get("too_deep") and st["depth"] <= self.max_depth:
                    st["done"] = st["too_deep"] = False
            elif len(self.path) > st["depth"]:
                self.path = list(st["trail"])
        return si

    def next_action(self, si: int, w: dict) -> dict | None:
        st = self.info[si]
        if st["done"] or st["used"] >= st["budget"]:
            st["done"] = True
            return None
        for a in self.candidates(w, 40):
            if a["key"] not in st["tried"] and (si, a["key"]) not in self.dead:
                return a
        st["done"] = True
        return None

    def run(self, w0: dict | None, deadline: float, label: str = "") -> dict:
        """Explore from the page on screen until every state found is used up or `deadline`."""
        self.deadline = deadline
        self.prime()
        t0, taps0, finds0 = time.time(), self.taps, len(self.finds)
        self.cur = w0 or self.observe()
        self.path = []
        self.r.cur_hook = None                   # hits are collected, never raised
        idle = 0                                 # leaves in a row without a new action (lost: cold start)
        scrolled: set[int] = set()
        try:
            while time.time() < deadline - 6:
                w = self.cur
                if not w or not w.get("foreground"):
                    w = self.cold()
                    if not w.get("foreground"):
                        # a system screen stayed on top (settings, a permission page): HOME, start again
                        self.d.home()
                        time.sleep(1.0)
                        w = self.cold()
                        if not w.get("foreground"):
                            break
                si = self.enter(w)
                st = self.info[si]
                if not st["used"] and not st["done"]:
                    if self.fill_fields(w, si):
                        w = self.cur
                a = self.next_action(si, w)
                if a is None and st["depth"] == 0 and si not in scrolled:
                    # the page below the fold: one scroll; what appears is a state of its own (or the same one)
                    scrolled.add(si)
                    self.r.scroll_screen(w["nodes"])
                    time.sleep(1.2)
                    self.observe()
                    self.gain({"how": "scroll", "label": "page"}, self.path)
                    continue
                if a is None:
                    idle += 1
                    if self.path and idle <= 3:
                        self.d.back()
                        self.path.pop()
                        time.sleep(1.2)
                        self.observe()
                        continue
                    # at the base (or lost): go to a state that still has actions, by its recorded trail
                    idle = 0
                    todo = [i for i, x in self.info.items() if not x["done"] and i != si]
                    if not todo and self.round < self.rounds and time.time() < deadline - 45:
                        # every state found is used up and time is left: a deeper round (more actions per
                        # state, one level deeper, more rows of each list)
                        self.round += 1
                        self.max_depth += 1
                        self.rows += 2
                        for x in self.info.values():
                            if not x.get("lost") and x["depth"] <= self.max_depth:
                                x["done"], x["cold"], x["too_deep"] = False, 0, False
                                x["budget"] += self.root_actions if x["depth"] == 0 else self.state_actions
                        todo = [i for i, x in self.info.items() if not x["done"] and i != si]
                        if not self.info[si]["done"] and not self.path:
                            continue
                    if not todo:
                        break
                    j = min(todo, key=lambda i: self.info[i]["depth"])
                    if not self.replay(self.info[j]["trail"]) or self.enter(self.cur) != j:
                        self.info[j]["lost"] = self.info[j].get("lost", 0) + 1
                        if self.info[j]["lost"] >= 2 or not self.info[j]["trail"]:
                            self.info[j]["done"] = True       # cannot be reached again
                    continue
                n = self.find(w, a)
                st["tried"].add(a["key"])
                if n is None:
                    continue
                idle = 0
                w2 = self.act(n, a)
                st["used"] += 1
                gh, gp = self.gain(a, self.path)
                rec = {"state": si, "depth": st["depth"], "how": a["how"], "label": a["label"],
                       "rid": a["rid"] if a["rid"].startswith("cd-") else None, "prio": a["prio"],
                       "new_targets": gh, "new_probes": gp}
                self.steps.append(rec)
                if gh or gp:
                    st["budget"] = min(st["budget"] + 3, 3 * self.state_actions + self.root_actions)
                if w2.get("crashed") or not w2.get("foreground"):
                    rec["effect"] = "crash" if w2.get("crashed") else "left the app"
                    self.dead.add((si, a["key"]))
                    if w2.get("crashed"):
                        self.r.path_t0 = time.time()      # crashes before now are handled
                    continue
                k2 = self.key(w2)
                if self.same(k2, self.states[si]):
                    rec["effect"] = "none" if not (gh or gp) else "same state, code ran"
                    st["cold"] = 0 if (gh or gp) else st["cold"] + 1
                    if st["cold"] >= COLD and st["depth"] > 0:
                        st["done"] = True                 # a cold state (an editor's key row, a viewer's toolbar)
                    continue
                st["cold"] = 0
                j = self.index(k2)
                rec["effect"] = f"state {j}" if j is not None else "new state"
                self.path.append(a)                       # enter() keeps the shorter of this way and the known trail
        except (Stop, TimeoutError):
            pass
        out = {"label": label, "seconds": round(time.time() - t0, 1), "actions": self.taps - taps0,
               "rounds": self.round, "states": len(self.states), "states_open": sum(1 for x in self.info.values() if not x["done"]),
               "new_targets": len(self.finds) - finds0, "cold_starts": self.colds}
        logger.info(f"[explore] {label}: {out['actions']} actions, {out['states']} states "
                    f"({out['states_open']} not finished), +{out['new_targets']} target(s) in {out['seconds']:.0f}s")
        return out
