"""Where am I, and how do I get to page X - page by page. App-independent.

Page identity (most reliable first):
  1. the agent's scan: screens whose handler lambdas are live (score = sum of 1/df of the hit
     handlers; a handler no other screen has decides) -> route; the app shell is tracked apart
     (it is visible on top of other pages), so `screen` is the first real page
  2. a screen-root id cd-s-<screen_id> in the uiautomator dump -> route
  3. no tag: the screen whose v8 `fingerprint.texts` are on the screen (>= 2 texts, >= half of them)
  4. nothing static matches: a structural signature of the dump ("u-<hash>")

Moving (goto): cheapest path over the page graph (inputs.static_nav_edges + learned edges), ONE
hop at a time, re-planning after each hop:
  widget / shell  the action's widget, found by its injected id (handler lambda -> semantics node),
                  its `candidates`, or its text; shell edges start from any page showing the shell
  auto            the page moves on by itself (wait)
  back            press back
  deep-link       the adb command of the deep link (any page)
  route           compass knows A leads to B but not by which widget: explore toward B
  learned         every action the runner performed, with the page it led to (saved per app)
If the graph has no route: explore one untried action of the page (labels similar to the goal
first). Loop guard: an action is tried at most twice per page and path, and A->B->A->B
oscillation stops the exploration of that pair.

Every observation and action goes to the path's Trace (steps.jsonl + numbered dumps/screenshots).

--llm (llm_guide.Guide): at the stuck points of goto - no plan, a `route` edge, an input wall - the
guide picks one action first; explore_one stays the fallback when it gives up or its budget is spent.
"""
from __future__ import annotations

import hashlib
import os
import heapq
import json
import re
import time
from collections import deque
from pathlib import Path

from loguru import logger

from . import inputs
from .device import bounds, center

WORD = re.compile(r"[a-z]{3,}")
SETTLE = 2.5
# exploration never presses these: they change app data (GymSesh "Clone" made a new split per tap)
# or end the session; a path that needs them names them in its own actions
DESTRUCTIVE = re.compile(r"\b(clone|copy|duplicate|delete|remove|erase|reset|clear|discard|archive|uninstall|"
                         r"sign ?out|log ?out|wipe|format|restore|import|export)\b", re.I)
# first-run wizards / onboarding / consent screens: the way forward (Neo-Store "Setup: Settings … Next")
PROGRESS = re.compile(r"^\s*(next|continue|done|finish|get started|start|skip|ok|okay|got it|agree|accept|"
                      r"let'?s go|allow|i understand|proceed|confirm)\b", re.I)
OUTSIDE = ("com.android.intentresolver", "com.android.documentsui", "com.google.android.documentsui",
           "com.android.providers.media", "com.google.android.providers.media", "com.android.chrome",
           "com.android.settings", "com.android.vending", "com.google.android.GoogleCamera", "com.android.camera",
           "com.google.android.apps.photos", "com.android.shell", "com.google.android.gms",
           "com.google.android.photopicker", "com.android.photopicker", "com.google.android.tts",
           "com.android.systemui")          # notification shade pulled down by a swipe: back closes it
CLOSING = re.compile(r"\b(close|cancel|dismiss|back|navigate up|exit|quit|no thanks|not now)\b", re.I)


def words(s: str) -> set[str]:
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s or "")
    return set(WORD.findall(s.lower())) - {"page", "screen", "route", "key", "com", "app", "feature", "the", "and", "kt"}


def node_label(n: dict) -> str:
    return (n.get("text") or n.get("content-desc") or "").strip()


def is_input(n: dict) -> bool:
    return "EditText" in n.get("class", "")


def ui_signature(nodes: list[dict], pkg: str) -> str:
    """Structure of the page without positions and without what was typed into fields (typing
    into an email field made every keystroke a 'new page' and defeated the loop guard)."""
    parts = sorted({(n.get("class", "").rsplit(".", 1)[-1],
                     n.get("resource-id", "") if not n.get("resource-id", "").startswith("cd-") else "",
                     "" if is_input(n) else n.get("text", "")[:30])
                    for n in nodes if n.get("package") == pkg and (n.get("text") or n.get("resource-id"))})
    return "u-" + hashlib.sha1(json.dumps(parts[:80]).encode()).hexdigest()[:8]


def clickable_nodes(nodes: list[dict], pkg: str) -> list[dict]:
    out = []
    for n in nodes:
        if n.get("package") != pkg or n.get("enabled") == "false":
            continue
        if n.get("clickable") == "true" or n.get("long-clickable") == "true" or n.get("checkable") == "true":
            x1, y1, x2, y2 = bounds(n["bounds"])
            if x2 - x1 > 4 and y2 - y1 > 4:
                out.append(n)
    return out


def bottom_nav(nodes: list[dict], pkg: str) -> set[str]:
    """Bounds of the items of a bottom navigation bar: >= 3 clickable nodes of the app in the lowest
    18 % of the screen, on one row (same top/bottom), side by side, of similar width. Tabs are
    cheap, reversible hops to the app's top-level pages (GymSesh: Today / Library / Log / Stats /
    Settings were not in the static page graph at all)."""
    cl = clickable_nodes(nodes, pkg)
    if not cl:
        return set()
    H = max(bounds(n["bounds"])[3] for n in nodes if n.get("bounds")) or 1
    rows: dict[tuple, list] = {}
    for n in cl:
        b = bounds(n["bounds"])
        if b[1] >= H * 0.82:
            rows.setdefault((b[1] // 12, b[3] // 12), []).append(b)
    out = set()
    for bs in rows.values():
        if len(bs) >= 3:
            ws = [b[2] - b[0] for b in bs]
            if max(ws) <= 1.6 * min(ws):
                out |= {f"[{b[0]},{b[1]}][{b[2]},{b[3]}]" for b in bs}
    return out


def inside_pt(pt, n) -> bool:
    x1, y1, x2, y2 = bounds(n["bounds"])
    return x1 <= pt[0] <= x2 and y1 <= pt[1] <= y2


class Trace:
    """Per-path debug log: steps.jsonl + NN_<label>.xml/.png for every observation."""

    def __init__(self, runner, pdir: Path, shots: bool = True):
        self.r, self.pdir, self.shots = runner, pdir, shots
        self.n = 0
        self.t0 = time.time()
        pdir.mkdir(parents=True, exist_ok=True)
        self.f = open(pdir / "steps.jsonl", "a")
        # one app-wide log of every step of every path, in run order
        self.app_f = open(runner.app.out_dir / f"{runner.app.stem}-steps.jsonl", "a")
        self.where = str(pdir.relative_to(runner.app.out_dir)) if pdir.is_relative_to(runner.app.out_dir) else pdir.name

    def log(self, kind: str, **data):
        rec = {"t": round(time.time() - self.t0, 2), "kind": kind, **data}
        sess = self.r.session
        if sess is not None:
            rec["probes"] = sorted(sess.probes_since(self.r.path_t0))
        line = json.dumps(rec, ensure_ascii=False, default=str)
        self.f.write(line + "\n")
        self.f.flush()
        self.app_f.write(json.dumps({"wall": time.strftime("%H:%M:%S"), "at": self.where, **rec},
                                    ensure_ascii=False, default=str) + "\n")
        self.app_f.flush()
        logger.debug(f"    {kind} " + json.dumps({k: v for k, v in data.items() if k not in ('nodes',)}, default=str)[:220])

    def snap_name(self, label: str) -> str:
        self.n += 1
        return f"{self.n:02d}_{re.sub(r'[^A-Za-z0-9_-]+', '_', label)[:40]}"

    def close(self):
        self.f.close()
        self.app_f.close()


class Wall(Exception):
    """D2: on the way to `goal` the app holds on a page that asks for user input (an editable field)
    and no static / learned edge leads on. The path is interrupted, never typed through."""

    def __init__(self, page: str | None, goal: str, inputs_: int):
        super().__init__(f"input page {page} on the way to {goal}")
        self.page, self.goal, self.inputs = page, goal, inputs_


SEARCH = re.compile(r"\b(search|filter|find|query)\b", re.I)
SUBMIT = re.compile(r"^\s*(log ?in|sign ?in|sign ?up|register|create account|submit|continue|verify|send( code)?|"
                    r"next|confirm|reset password|join)\b", re.I)


def input_count(nodes: list[dict], pkg: str) -> int:
    """How many fields make this page an input wall (0 = not a wall). A form, not a search box:
    a password field, >= 2 non-search fields, or one non-search field + a submit-like button.
    (GymSesh Library has one search field above its exercise list: that is not a wall.)"""
    if bottom_nav(nodes, pkg):
        return 0                               # a page with tabs can always be left: not a gate
    # only empty fields gate a page (Workout home: 3 pre-filled weight fields in a training list)
    fields = [n for n in nodes if n.get("package") == pkg and is_input(n) and n.get("enabled") != "false"
              and (not (n.get("text") or "").strip() or n.get("text") == n.get("hint"))]
    if not fields:
        return 0
    if any(n.get("password") == "true" for n in fields):
        return len(fields)
    real = [n for n in fields if not SEARCH.search(" ".join(filter(None, (n.get("hint"), n.get("text"),
                                                                           n.get("content-desc"), n.get("resource-id")))))]
    if len(real) >= 2:
        return len(real)
    if len(real) == 1 and any(SUBMIT.search(node_label(m) or "") for m in nodes
                              if m.get("package") == pkg and m.get("clickable") == "true" or
                              (m.get("package") == pkg and node_label(m) and SUBMIT.search(node_label(m)) and m.get("clickable") != "true")):
        return 1
    return 0


class LoopGuard:
    def __init__(self, max_per_action: int = 2):
        self.count: dict[tuple, int] = {}
        self.history: list[str] = []
        self.max = max_per_action
        self.blocked: set[tuple] = set()

    def allow(self, screen: str | None, key: str) -> bool:
        k = (screen, key)
        return k not in self.blocked and self.count.get(k, 0) < self.max

    def used(self, screen: str | None, key: str):
        k = (screen, key)
        self.count[k] = self.count.get(k, 0) + 1

    def visit(self, screen: str | None) -> bool:
        """Record a page; True if we are oscillating (A,B,A,B)."""
        self.history.append(screen or "?")
        h = self.history[-4:]
        return len(h) == 4 and h[0] == h[2] and h[1] == h[3] and h[0] != h[1]


class Navigator:
    def __init__(self, runner):
        self.r = runner
        self.action_trail = []
        self._reveal_tried = set()
        self.app = runner.app
        self.d = runner.device
        self.pkg = runner.app.pkg
        self.tag2route = {s["tag"]: s["route"] for s in runner.screens}
        self.fingerprints = {s["route"]: [t for t in s.get("texts") or [] if len(t) > 1] for s in runner.screens
                             if not s["route"].startswith("<")}
        self.static = inputs.static_nav_edges(runner.app)
        # screens static leaves without identity: route -> last route segment as a label key
        self.identityless = {}
        for s in runner.screens:
            r = s["route"]
            if r.startswith("<") or s["matchers"] or s.get("texts"):
                continue
            seg = [x for x in re.split(r"[/.]", r) if x and not x.startswith("{")]
            key = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", seg[-1]).replace("_", " ").strip().lower() if seg else ""
            if len(key) >= 4:
                self.identityless[r] = key
        self.shell_pages = inputs.shell_visible_pages(runner.app)
        self.has_pages = any(not s["route"].startswith(("<", "?")) for s in runner.screens)
        # v7: page identity from the app's own navigation back stack (static 14 `nav_runtime.controllers`)
        nc = runner.cfg.get("nav") or {}
        self.nav_on = bool(nc.get("controllers") or nc.get("nav3")) and inputs.env_on("CD_NAVSTATE")
        self.assist_on = self.nav_on and inputs.env_on("CD_ASSIST")
        self.known_routes = [r for r in runner.app.screens if not r.startswith(("<", "?"))]
        self._route_base: dict[str, list[str]] = {}
        for r in self.known_routes:
            self._route_base.setdefault(re.split(r"[/?]", r)[0], []).append(r)
        self.nav_stats = {"calls": 0, "known": 0, "unknown": 0, "none": 0, "ms": 0.0, "assist_ok": 0, "assist_fail": 0}
        self.assisted: set[str] = set()          # routes entered by an assisted jump in this app run
        self.assist_dead: set[str] = set()
        self.ui_failed: set[str] = set()          # routes the UI search did not reach but an assisted jump did
        self.llm_routes: set[str] = set()         # v9: routes the LLM guide was asked to navigate to
        self.last_nav: dict | None = None
        self.open_texts = inputs.open_texts(runner.app)
        self.preds: dict[str, set[str]] = {}
        for a, es in self.static.items():
            for e in es:
                if a != "*" and e["kind"] != "back":
                    self.preds.setdefault(e["to"], set()).add(a)
        self.prev_nodes: set[str] = set()
        self.learned: dict[str, dict[str, dict]] = {}
        self.file = runner.app.out_dir / f"{runner.app.stem}-utg.json"
        if self.file.exists():
            try:
                self.learned = json.loads(self.file.read_text()).get("learned", {})
            except Exception:
                pass
        self.trace: Trace | None = None
        self.guard = LoopGuard()
        self.walls: dict[tuple, str] = {}
        self.trail: list[str] = []
        self.dead_edges: set[tuple] = set()      # edges that failed in a way that cannot change (deep links)
        self.dead_cmds: set[str] = set()
        self.no_effect: set[tuple] = set()       # (page, action) explore clicks that changed nothing
        self.sig_alias: dict[str, str] = {}      # signature of an unidentified page -> route (learned)
        self.llm_at: set[tuple] = set()          # (screen, goal) the LLM guide confirmed (AT_GOAL, checked)
        self.tab_hops = 0
        self._picker_n = 0
        self.seen_routes: set[str] = set()      # routes identified at runtime (tag / fingerprint / route words)
        sh = (runner.app.screens.get(inputs.SHELL) or {}).get("handlers") or []
        self.shell_plan = [{"prefix": "cd-sh", "matchers": [{k: h[k] for k in ("class", "dotted", "class_id", "id_field")}
                                                             for h in sh]}] if sh else []
        self._plan: list[dict] = []
        self._plan_pid = None

    def save(self):
        self.file.write_text(json.dumps({"static": self.static, "learned": self.learned}, indent=1, default=str))

    # ------------------------------------------------------------ observe
    def _route_words(self, nodes: list[dict]) -> str | None:
        """Last resort for screens static gives no identity at all (no handlers, no fingerprint
        texts): the last segment of the route name shown as a label (Owl courses/featured:
        "FEATURED" tab / title). Only when exactly one such screen matches."""
        labels = {node_label(n).strip().lower() for n in nodes if n.get("package") == self.pkg and node_label(n)}
        hits = []
        for route, key in self.identityless.items():
            if key and key in labels:
                hits.append(route)
        return hits[0] if len(hits) == 1 else None

    def _fingerprint(self, nodes: list[dict]) -> str | None:
        labels = {node_label(n) for n in nodes if n.get("package") == self.pkg and node_label(n)}
        best = None
        for route, texts in self.fingerprints.items():
            if not texts:
                continue
            k = sum(1 for t in texts if t in labels)
            if k >= 2 and k * 2 >= len(texts) and (best is None or k > best[1]):
                best = (route, k)
        return best[0] if best else None

    def where(self, label: str | None = None, dismiss: bool = True) -> dict:
        if self.r.tagging and self.r.session.main_pid != self._plan_pid:
            self.set_widgets(self._plan)         # a new app process has an empty widget plan
        scan = self.r.session.rpc("scan") or {} if self.r.tagging else {}
        name = self.trace.snap_name(label) if (label and self.trace) else None
        nodes = self.d.dump(self.trace.pdir / f"{name}.xml" if name else None)
        if name and self.trace.shots and not label.startswith("after_"):
            self.d.screencap(self.trace.pdir / f"{name}.png")
        fg = any(n.get("package") == self.pkg for n in nodes)
        if dismiss and nodes and (not fg or any(n.get("package") in ("com.android.permissioncontroller", "android") for n in nodes)):
            done = self.d.dismiss_system_dialogs(nodes, self.pkg)
            if done:
                if self.trace:
                    self.trace.log("dialog", pressed=done)
                time.sleep(1.0)
                return self.where(label, dismiss=False)
        if fg:
            self._picker_n = 0
        if dismiss and nodes and not fg and "documentsui" in nodes[0].get("package", "") and self._picker_n < 5:
            self._picker_n += 1
            # the system folder / file picker (LocalPlayer "Choose folder"): confirm the folder it
            # offers ("Use this folder", then "Allow") so the app's setup can finish; else back
            ok = [n for n in nodes if n.get("clickable") == "true" and n.get("enabled") != "false"
                  and re.match(r"^\s*(use this folder|allow|select)\s*$", node_label(n) or "", re.I)]
            if not ok and any(re.search(r"can.t use this folder", n.get("text") or "", re.I) for n in nodes):
                # opened at the storage root, which Android refuses ("Can't use this folder"):
                # open a media folder first (Music, else Download), then confirm it
                for want in ("Music", "Download"):
                    sub = [n for n in nodes if (n.get("text") or "").strip() == want]
                    if sub:
                        self.d.tap(*center(sub[0]))
                        if self.trace:
                            self.trace.log("picker", pressed=f"open {want}")
                        time.sleep(1.5)
                        return self.where(label, dismiss=True)
            if ok:
                self.d.tap(*center(ok[0]))
                if self.trace:
                    self.trace.log("picker", pressed=node_label(ok[0]))
                time.sleep(1.5)
                return self.where(label, dismiss=True)
        if dismiss and nodes and not fg and nodes[0].get("package", "").startswith(OUTSIDE):
            # the app handed off to a system / other app screen (share sheet, file or photo picker,
            # browser, settings): one back returns to the app (WikiReader opened the chooser)
            if self.trace:
                self.trace.log("outside", package=nodes[0].get("package"), pressed="back")
            self.d.back()
            time.sleep(1.5)
            return self.where(label, dismiss=False)
        routes = []
        for sc in (scan or {}).get("screens") or []:
            r = self.tag2route.get(sc["tag"])
            if r and (sc.get("uniq") or sc is scan["screens"][0]) and r not in routes:
                routes.append(r)
        for n in nodes:
            r = self.tag2route.get(n.get("resource-id", ""))
            if r and r not in routes:
                routes.append(r)
        source = "tag" if routes else None
        real = [r for r in routes if not r.startswith("<")]
        if not real and fg:
            alias = self.sig_alias.get(ui_signature(nodes, self.pkg))
            if alias:
                routes.append(alias)
                real = [alias]
                source = source or "learned-signature"
        if not real and fg and self.identityless:
            rw = self._route_words(nodes)
            if rw:
                routes.append(rw)
                real = [rw]
                source = source or "route-words"
        if not real and fg:
            fp = self._fingerprint(nodes)
            if fp:
                routes.append(fp)
                real = [fp]
                source = source or "fingerprint"
        ns = self.nav_state() if (fg and self.nav_on) else None
        if ns and ns["tops"]:
            # v7: the route on top of the live back stack is the page (a tag / fingerprint can name another page)
            known = [t["route"] for t in ns["tops"] if t["known"]]
            if known:
                routes = known + [r for r in routes if r.startswith("<")]
                real = known
                source = "navstack"
            elif not real:
                real = []
                source = "navstack-unknown"
        screen = real[0] if real else (ui_signature(nodes, self.pkg) if fg else None)
        if ns and ns["tops"] and source == "navstack-unknown":
            screen = "nav:" + ns["tops"][0]["route"]       # a page static does not know, with a stable name
        if source in ("tag", "fingerprint", "route-words", "navstack"):
            self.seen_routes.update(r for r in routes if not r.startswith("<"))
        if screen and (not self.trail or self.trail[-1] != screen):
            self.trail.append(screen)          # pages since the last launch (back edges)
        shell_visible = any(n.get("resource-id", "").startswith("cd-sh-") for n in nodes)
        w = {"screen": screen, "routes": routes, "foreground": fg, "nodes": nodes, "scan": scan, "shell_visible": shell_visible,
             "source": source or ("signature" if fg else "outside"), "snap": name,
             "nav_stack": [e["route"] for e in ns["stack"]] if ns else None}
        if self.trace and label:
            self.trace.log("observe", label=label, screen=screen, routes=routes, foreground=fg, snap=name, source=w["source"],
                           shell_visible=shell_visible,
                           scan_screens=[(s["tag"], s["score"], s.get("uniq")) for s in (scan or {}).get("screens") or []][:4])
        return w

    # ------------------------------------------------------------ v7: navigation back stack
    def _entry_route(self, e: dict) -> dict | None:
        """One back stack entry -> {route, known, nav}. `dest` holds the String fields of its destination object
        (route, sometimes a label); an entry without it falls back to the strings found below it."""
        nav = e.get("nav")
        cands = list(e.get("dest") or []) or [x[1] for x in e.get("strings") or []]
        if not cands:
            return None
        for c in cands:
            if c in self.runner_routes:
                return {"route": c, "known": True, "nav": nav}
        for c in cands:
            hit = self._route_base.get(re.split(r"[/?]", c)[0]) or []
            if len(hit) == 1:
                return {"route": hit[0], "known": True, "nav": nav}
        if e.get("dest") is None:
            return None
        raw = next((c for c in cands if " " not in c), cands[0])
        return {"route": raw, "known": False, "nav": nav}

    @property
    def runner_routes(self) -> set:
        if not hasattr(self, "_rr"):
            self._rr = set(self.known_routes)
        return self._rr

    def nav_state(self, force: bool = False) -> dict | None:
        """The live back stack(s): {"hosts": [...], "stack": entries of the main controller (bottom first),
        "tops": the top page of every controller, main one first}. None when the app has no controller."""
        # no live controller several times in a row (a Navigation 3 app, or an activity without a NavHost): the heap
        # scan is not free, so it is repeated only every 8 s
        pid = self.r.session.main_pid
        if getattr(self, "_none_pid", None) != pid or not hasattr(self, "_none_run"):   # pid None on the first call
            self._none_pid, self._none_run, self._none_at = pid, 0, 0.0
        if self._none_run >= 4 and not force and time.time() - self._none_at < 8:
            self.nav_stats["skipped"] = self.nav_stats.get("skipped", 0) + 1
            return None
        t0 = time.time()
        st = self.r.session.rpc("navstate", force, default=None, timeout=15)
        self._none_at = time.time()
        self._none_run = self._none_run + 1 if not (isinstance(st, list) and st) else 0
        self.nav_stats["calls"] += 1
        self.nav_stats["ms"] += (time.time() - t0) * 1000
        if not isinstance(st, list) or not st:
            self.nav_stats["none"] += 1
            return None
        hosts = []
        for h in st:
            best = None
            for s in h.get("stacks") or []:
                ents = [self._entry_route(e) for e in s["entries"]]
                good = [x for x in ents if x]
                score = (sum(1 for e in s["entries"] if e.get("dest") is not None), len(good), -s.get("depth", 0))
                if good and (best is None or score > best[0]):
                    best = (score, good)
            if best:
                pages = [x for x in best[1] if x.get("nav") != "navigation"] or best[1]
                hosts.append({"host": h["host"], "entries": pages, "nav3": bool(h.get("nav3")), "order": len(hosts)})
        if not hosts:
            self.nav_stats["none"] += 1
            return None
        # v8: Navigation 3 back stacks come newest first from the agent (the inner NavDisplay that recomposed
        # last is the page on screen): they go first, in that order; NavControllers by stack length
        hosts.sort(key=lambda x: (0, x["order"]) if x["nav3"] else (1, -len(x["entries"])))
        tops = [x["entries"][-1] for x in hosts]
        tops.sort(key=lambda t: not t["known"])
        self.nav_stats["known" if tops[0]["known"] else "unknown"] += 1
        self.last_nav = {"hosts": hosts, "stack": hosts[0]["entries"], "tops": tops}
        return self.last_nav

    def live_routes(self) -> list[str]:
        """Route patterns of the live navigation graphs (read once per app process)."""
        pid = self.r.session.main_pid
        if getattr(self, "_live_pid", None) != pid or not getattr(self, "_live", None):
            res = self.r.session.rpc("navroutes", default=None, timeout=40)
            out = []
            for item in res if isinstance(res, list) else []:
                nav, strs = item[0], item[1]
                if nav == "navigation" or not strs:
                    continue
                known = next((x for x in strs if x in self.runner_routes), None)
                out.append(known or next((x for x in strs if " " not in x), strs[0]))
            self._live, self._live_pid = list(dict.fromkeys(out)), pid
            if self.trace:
                self.trace.log("live-routes", n=len(self._live), routes=self._live[:60])
        return self._live

    def assist(self, route: str, why: str = "") -> dict | None:
        """Assisted entry: call the app's own controller `navigate` for `route` (the agent tries the navigate
        shapes R8 kept), then observe. Returns the observation when the page is shown, else None. This shows
        that the page's code runs once the page is open; it does not prove a user path to the page."""
        if not self.assist_on or route in self.assist_dead or route.startswith(("<", "?")):
            return None
        ns = self.nav_state(force=True)
        if not ns:
            return None
        # the route as the live graph has it: its pattern may carry arguments static does not list
        # (`explore_folder_screen/{folderUid}`); every argument gets the value 1
        live = self.live_routes()
        pattern = route
        if live and route not in live:
            same = [x for x in live if re.split(r"[/?]", x)[0] == re.split(r"[/?]", route)[0]]
            if len(same) == 1:
                pattern = same[0]
            elif not same:
                self.assist_dead.add(route)
                self.nav_stats["assist_fail"] += 1
                if self.trace:
                    self.trace.log("assist", route=route, result="not a route of the live graph", why=why)
                return None
        target = re.sub(r"\{[^}]*\}", "1", pattern)
        comp = (self.app.screens.get(route) or {}).get("component") or {}
        rc = comp.get("destination_class")
        rc = rc[1:-1].replace("/", ".") if isinstance(rc, str) and rc.startswith("L") and rc.endswith(";") else None
        if rc is None:          # v8: a route static has no screen for (a nested NavDisplay's start key): its key class
            rc = next((c for c, r in ((self.r.cfg.get("nav") or {}).get("keys") or {}).items() if r == route), None)
        tried = []
        # a target that runs while the jump is in progress is collected before the caller hears of the jump: the
        # flag is set first and taken back when the jump does not enter the page
        prev_flag = getattr(self.r, "assisted_now", None)
        self.r.assisted_now = route
        # v8: a Navigation 3 route of a nested NavDisplay (Pomodoro `Screen.Stats.LastWeek`) can only be added once
        # that NavDisplay is on screen: its start key (a sibling route of another host) is opened first
        if any(h.get("nav3") for h in ns["hosts"]) and not getattr(self, "_n3_parent_try", False):
            parent = self._nav3_parent(route)
            on_stack = {e["route"] for h in ns["hosts"] for e in h["entries"]}
            if parent and parent not in on_stack and parent not in self.assist_dead:
                self._n3_parent_try = True
                try:
                    if self.assist(parent, why=f"Navigation 3: open {self._short(parent)} before {self._short(route)}"):
                        prev_flag = parent          # the app is now on a jumped-to page, also if the next step fails
                finally:
                    self._n3_parent_try = False
                    self.r.assisted_now = route
                ns = self.nav_state(force=True) or ns
        n3_done = False
        for h in ns["hosts"][:3]:
            if h.get("nav3"):
                if n3_done:                # v8: the agent picks the Navigation 3 list itself: one try only
                    continue
                n3_done = True
            res = self.r.session.rpc("navgoto", h["host"], target, rc, pattern, default=None, timeout=25) or {}
            tried.append(res.get("ok") or res.get("error") or "no answer")
            time.sleep(SETTLE)
            try:
                self.r.check_hit()
            except Exception as ex:
                if type(ex).__name__ == "AppCrashed":
                    self.assist_dead.add(route)
                    if self.trace:
                        self.trace.log("assist", route=route, result="app crashed", tried=tried)
                raise
            w = self.where(label="after_assist")
            self.r.cur_screen = w["screen"]
            if self.on(w, route):
                self.assisted.add(route)
                self.nav_stats["assist_ok"] += 1
                if self.trace:
                    self.trace.log("assist", route=route, result="entered", how=res.get("ok"), why=why)
                logger.info(f"[nav] assisted entry: {self._short(route)} by {res.get('ok')}")
                return w
        self.r.assisted_now = prev_flag
        self.assist_dead.add(route)
        self.nav_stats["assist_fail"] += 1
        if self.trace:
            self.trace.log("assist", route=route, result="not entered", tried=tried, why=why)
        logger.info(f"[nav] assisted entry failed: {self._short(route)} ({'; '.join(str(t)[:60] for t in tried)})")
        return None

    def _nav3_parent(self, route: str) -> str | None:
        """v8: the start key of the nested NavDisplay that holds `route`: a Navigation 3 host start key that is a
        sibling of the route (same enclosing name: `Screen.Stats.Main` for `Screen.Stats.LastWeek`)."""
        enc = lambda r: r.rsplit(".", 1)[0] if "." in r and not r.startswith("type:") else None  # noqa: E731
        e = enc(route)
        if e is None:
            return None
        for h in ((self.app.summary or {}).get("nav_runtime") or {}).get("navigation3_hosts") or []:
            sk = h.get("start_key")
            if sk and sk != route and enc(sk) == e:
                return sk
        return None

    def pass_first_run(self, w: dict, goal: str, max_taps: int = 6) -> dict:
        """A first-run page (welcome / onboarding / consent) that static does not know sits before the start
        page: press its forward button (Start, Next, Skip, Continue ...) until a known page shows."""
        taps = 0
        while taps < max_taps and w.get("foreground") and not self.on(w, goal) and w.get("source") in ("navstack-unknown", "signature"):
            fw = [n for n in clickable_nodes(w["nodes"], self.pkg)
                  if PROGRESS.search(node_label(n) or self._child_label(n, w["nodes"]) or "")]
            if not fw:
                break
            self._nodes = w["nodes"]
            lab = node_label(fw[0]) or self._child_label(fw[0], w["nodes"])
            before = w["screen"]
            w = self.act(fw[0], "click", why=f"first-run page: '{lab[:20]}'")
            taps += 1
            if w["screen"] == before and taps >= 3:
                break
        if taps and self.trace:
            self.trace.log("first-run", taps=taps, now=w.get("screen"))
        return w

    def accept_at(self, w: dict, route: str):
        """--llm AT_GOAL (checked by Guide.check_at_goal): this screen is `route` from now on. An
        unidentified page also gets a signature alias, so later paths know it without asking."""
        self.llm_at.add((w["screen"], route))
        if w.get("source") == "signature" and not route.startswith(("<", "?")):
            self.sig_alias[w["screen"]] = route
            w["routes"].append(route)
            w["source"] = "learned-signature"
        if self.trace:
            self.trace.log("llm-at-goal", screen=w["screen"], goal=route)

    def on(self, w: dict, route: str) -> bool:
        if w.get("foreground") and (w.get("screen"), route) in self.llm_at:
            return True
        if route.startswith("?"):
            # a `?…` pseudo-page: static does not know which page it is; whatever app page is
            # showing (C31: AmaRadio walls on unreachable `?Leu2.invoke@…` goals)
            return bool(w["foreground"])
        if route.startswith(inputs.ACTIVITY):
            # static 13: the content of another activity: its tag, or that activity in the foreground
            if route in w["routes"]:
                return True
            if not w.get("foreground"):
                return False
            if "_focus" not in w:
                w["_focus"] = self.d.current_focus()
            act = inputs.activity_of(route)
            return w["_focus"].endswith("/" + act) or (act.startswith(self.pkg) and w["_focus"].endswith("/" + act[len(self.pkg):]))
        if route == inputs.SHELL:
            # the shell is "on" only when one of its own widgets (a tab / drawer item holding a shell
            # handler) is visible. Neo-Store: the shell root was tagged during the setup wizard,
            # which has no tabs, and every app-shell trigger was then tried on the wizard.
            if w.get("shell_visible"):
                return True
            if not self.has_pages:
                # static 13: an app without navigation destinations is its shell (every widget of the
                # launcher activity is a shell component): the app in the foreground is the shell
                return bool(w["foreground"])
            if self.r.tagging and self.shell_plan:
                return bool(w.get("shell_visible"))
            return route in w["routes"] or bool(w["foreground"])
        return route in w["routes"]

    # ------------------------------------------------------------ act
    def claim(self, before: dict, after: dict, route: str) -> bool:
        """A hop / open action meant to reach `route` led to a new page that nothing identifies
        (no tag, no fingerprint): take it as `route` and remember its signature (ToyApp: static has
        no handlers and no texts for home / settings / detail)."""
        if not route or route.startswith("<") or not after["foreground"] or after["source"] != "signature" \
                or after["screen"] == before.get("screen"):
            return False
        self.sig_alias[after["screen"]] = route
        after["routes"].append(route)
        after["source"] = "learned-signature"
        if self.trace:
            self.trace.log("claim-page", signature=after["screen"], route=route)
        return True

    def act(self, n: dict, how: str = "click", why: str = "", event: str | None = None, widget: str | None = None,
            value: str | None = None) -> dict:
        """Perform an action, wait SETTLE, observe. Returns the new `where`."""
        before = self.r.cur_screen
        self.r.last_action = {"how": event if how == "click" else how, "page": before, "label": node_label(n),
                              "rid": n.get("resource-id"), "why": why}
        done = self.r.perform(n, event if how == "click" else how, widget, value=value, nodes=self._nodes)
        if self.trace:
            self.trace.log("action", how=done, why=why, at=list(getattr(self.r, "last_tap", center(n))), bounds=n.get("bounds"),
                           rid=n.get("resource-id"), label=node_label(n) or self._child_label(n, self._nodes), on=before)
        te = {"how": done, "label": node_label(n) or self._child_label(n, self._nodes or []), "rid": n.get("resource-id"),
              "bounds": n.get("bounds"), "page_before": before, "page_after": None, "why": why[:80]}
        self.action_trail.append(te)
        time.sleep(SETTLE)
        self.r.check_hit()
        w = self.where(label=f"after_{done}")
        self.r.cur_screen = w["screen"]
        te["page_after"] = w["screen"]
        if getattr(self.r, "guide", None) and not why.startswith("llm:"):
            self.r.guide.now = None            # the driver's own action: a later hit is not the guide's
            self.r.guide.note(before, f"{done} \"{(node_label(n) or self._child_label(n, self._nodes))[:30]}\" ({why[:50]})", w["screen"])
        return w

    def act_global(self, how: str, why: str = "", cmd: str | None = None) -> dict:
        """An action that is not on a node: back, home+resume, a deep-link adb command."""
        self.r.last_action = {"how": how, "page": self.r.cur_screen, "why": why, "cmd": cmd}
        if how == "back":
            if self.trail:
                self.trail.pop()               # back stack: the page we leave is no longer behind us
            self.d.back()
        elif how == "resume":
            self.d.home()
            time.sleep(1.5)
            self.d.launch(self.pkg)            # monkey LAUNCHER: brings the existing task back (resume)
        elif how == "adb" and cmd:
            self.d.sh(cmd, timeout=30)
        if self.trace:
            self.trace.log("action", how=how, why=why, cmd=cmd, on=self.r.cur_screen)
        te = {"how": how, "cmd": cmd, "page_before": self.r.cur_screen, "page_after": None, "why": why[:80]}
        self.action_trail.append(te)
        time.sleep(SETTLE)
        self.r.check_hit()
        w = self.where(label=f"after_{how}")
        self.r.cur_screen = w["screen"]
        te["page_after"] = w["screen"]
        if getattr(self.r, "guide", None) and not why.startswith("llm:"):
            self.r.guide.now = None
            self.r.guide.note(self.r.last_action.get("page"), f"{how} ({why[:50]})", w["screen"])
        return w

    _nodes: list[dict] = []
    action_trail: list = []        # concrete actions since the last launch (replayable step recipes)

    def replay(self, route: list[dict], deadline: float) -> dict | None:
        """Re-run a recorded action sequence (a step recipe) from the start page: each node is found
        again by resource-id, then label, then bounds. Returns the last observation, None when a
        recorded node is not on screen."""
        w = self.where(label="replay_start")
        for te in route:
            if time.time() > deadline:
                return None
            if te.get("how") in ("back", "resume", "adb"):
                w = self.act_global(te["how"], why=f"recipe: {te.get('why', '')}"[:80], cmd=te.get("cmd"))
                continue
            n = self._find_learned(w["nodes"], te)
            if n is None:
                self.trace and self.trace.log("replay-miss", page=w["screen"], want=te)
                logger.info(f"[step]   recipe replay: '{te.get('label')}' {te.get('rid') or ''} not on {self._short(w['screen'])}")
                return None
            self._nodes = w["nodes"]
            w = self.act(n, "click" if te.get("how") in (None, "click", "tap") else te["how"], why=f"recipe: {te.get('why', '')}"[:80])
        return w

    def _child_label(self, n: dict, nodes: list[dict]) -> str:
        box = bounds(n["bounds"])
        for m in nodes:
            if node_label(m) and m is not n:
                x1, y1, x2, y2 = bounds(m["bounds"])
                if x1 >= box[0] and y1 >= box[1] and x2 <= box[2] and y2 <= box[3]:
                    return node_label(m)
        return ""

    def key_of(self, n: dict, nodes: list[dict]) -> str:
        """Stable identity of an action on a page: label + bounds. Generic cd-a- ids carry an
        ordinal that depends on Java.choose order, so they are NOT stable between scans (dooz:
        the same tab got -5, then -2); app-set resource-ids are."""
        rid = n.get("resource-id", "")
        if rid and not rid.startswith("cd-"):
            return rid
        return f"{node_label(n) or self._child_label(n, nodes)}@{n['bounds']}"

    def learn(self, frm: str | None, action: dict, to: str | None):
        if not frm or not to or frm == to:
            return
        key = action.get("key") or json.dumps(action, sort_keys=True)
        e = self.learned.setdefault(frm, {}).setdefault(key, {"action": action, "to": to, "n": 0})
        e["to"], e["n"] = to, e["n"] + 1

    # ------------------------------------------------------------ widget by handler
    @staticmethod
    def _order(hs: list[dict], ordinal: int | None) -> list[dict]:
        """Holders in screen order (top-left first); the static `ordinal` (k-th widget with the same
        handler on the page) first. Injected suffixes follow Java.choose order, not the layout."""
        hs = sorted(hs, key=lambda n: (bounds(n["bounds"])[1], bounds(n["bounds"])[0]))
        if ordinal is not None and 0 < ordinal < len(hs):
            hs = [hs[ordinal]] + hs[:ordinal] + hs[ordinal + 1:]
        return hs

    @staticmethod
    def widget_plan(alts: list[dict], prefix: str) -> list[dict]:
        return [{"prefix": f"{prefix}-a{j}", "matchers": al["matchers"]} for j, al in enumerate(alts) if al["matchers"]]

    # ------------------------------------------------------------ navigation log (who opens what)
    def _short(self, route: str | None) -> str:
        return (route or "?").rsplit(".", 1)[-1].rsplit("/", 1)[-1]

    def describe_alts(self, alts: list[dict]) -> list[str]:
        """The static components that should open the next page, readable: handler class (+ R8
        class-id case), its original name from mapping.txt (R8Full), its texts."""
        if not hasattr(self, "_mp"):
            self._mp = None
            if self.app.mapping and Path(self.app.mapping).exists():
                from .mapping import Mapping
                self._mp = Mapping(Path(self.app.mapping))
        out = []
        for al in alts:
            ms = []
            for m in al["matchers"][:3]:
                d = m.get("dotted") or "?"
                orig = self._mp.cls.get(d) if self._mp else None
                ms.append(d + (f"#case{m['class_id']}" if m.get("class_id") is not None else "") + (f" ({orig})" if orig and orig != d else ""))
            if len(al["matchers"]) > 3:
                ms.append(f"+{len(al['matchers']) - 3} more")
            out.append(f"{al['via']}: " + (", ".join(ms) or "no handler") + (f" text={al['texts'][:3]}" if al["texts"] else ""))
        return out

    def nav_log(self, kind: str, frm: str | None, to: str | None, goal: str | None, edge: str,
                alts: list[dict] | None = None, info: dict | None = None, hs: list[dict] | None = None,
                note: str | None = None):
        """One line per navigation decision: current destination -> next destination (goal), the
        component static analysis says opens it, how many holders the agent tagged, how many the
        dump shows, and what is tapped. run.log (INFO) + the visit trace (`nav`)."""
        info = info or {}
        comp = self.describe_alts(alts) if alts else []
        n = (hs or [None])[0]
        tapped = None
        if n is not None:
            tapped = {"label": (node_label(n) or self._child_label(n, self._nodes or []))[:40],
                      "rid": n.get("resource-id"), "bounds": n.get("bounds")}
        rec = {"nav": kind, "on": frm, "next": to, "goal": goal, "edge": edge, "component": comp,
               "agent_tagged": info.get("agent_tagged"), "in_dump": len(hs) if hs is not None else None,
               "found_by": info.get("by"), "via": info.get("via"), "tapped": tapped, "note": note}
        if self.trace:
            self.trace.log("nav", **rec)
        logger.info(f"[nav] {kind}: on {self._short(frm)} -> next {self._short(to)}"
                    + (f" (goal {self._short(goal)})" if goal and goal != to else "") + f" | edge {edge}"
                    + (f" | component {' || '.join(comp)}" if comp else " | component: none known")
                    + (f" | agent tagged {info.get('agent_tagged')}" if alts else "")
                    + (f" | in dump {len(hs)}{' by ' + str(info.get('by')) if hs and info.get('by') else ''}" if hs is not None else "")
                    + (f" | tap '{tapped['label']}' {tapped['rid'] or ''} {tapped['bounds']}" if tapped else (" | NOT FOUND" if hs is not None and alts else ""))
                    + (f" | {note}" if note else ""))

    def set_widgets(self, plan: list[dict]):
        """Tell the agent which handler holders to tag; an observation after this call shows them.
        The shell's handlers (cd-sh-*) are always part of the plan (shell visibility)."""
        self._plan = list(plan)
        if self.r.tagging:
            self.r.session.rpc("set_widgets", plan + self.shell_plan)
            self._plan_pid = self.r.session.main_pid
        self.plan_on_agent = {p["prefix"] for p in plan}

    plan_on_agent: set = set()

    def find_widget(self, alts: list[dict], prefix: str, scrolls: int = 2, label: str = "find",
                    w0: dict | None = None) -> tuple[list[dict], dict, dict]:
        """Tag the holders of every alternative (<prefix>-a<j>-<x>) and return the holders of the
        first alternative that is on screen (by id, else by text), scrolling if needed. w0: an
        observation taken after these widgets were already sent to the agent (saves one dump)."""
        info = {"scrolls": 0, "by": None, "via": None}
        plan = self.widget_plan(alts, prefix)
        if w0 is not None and not ({p["prefix"] for p in plan} <= self.plan_on_agent):
            w0 = None
        if w0 is None and plan:
            self.set_widgets(plan)
        w = None
        for k in range(scrolls + 1):
            if k == 0 and w0 is not None:
                w = w0
                info["reused_observation"] = True
            else:
                w = self.where(label=f"{label}{k}" if k == 0 else None)
            sw = (w.get("scan") or {}).get("widgets") or {}
            info["agent_tagged"] = {f"a{j}": sw.get(f"{prefix}-a{j}") for j, al in enumerate(alts) if al["matchers"]}
            for j, al in enumerate(alts):
                p = f"{prefix}-a{j}-"
                hs = [n for n in w["nodes"] if n.get("resource-id", "").startswith(p)]
                if hs:
                    info.update(by="id", via=al["via"])
                    return self._order(hs, al.get("ordinal")), w, info
            for al in alts:
                for t in al["texts"]:
                    c = [n for n in w["nodes"] if n.get("package") == self.pkg and node_label(n) == t]
                    if c:
                        cl = [m for m in clickable_nodes(w["nodes"], self.pkg) if inside_pt(center(c[0]), m)]
                        info.update(by=f"text:{t}", via=al["via"])
                        return [cl[-1] if cl else c[0]], w, info
            self.r.check_hit()
            if k < scrolls:
                self.r.scroll_screen(w["nodes"])
                info["scrolls"] += 1
                time.sleep(1.0)
        for _ in range(info["scrolls"]):
            self.r.scroll_screen(w["nodes"], up=True)
        if info["scrolls"]:
            time.sleep(0.8)
        tagged = any((v or 0) > 0 for v in (info.get("agent_tagged") or {}).values())
        memo = (w.get("screen"), prefix)
        if not getattr(self, "_revealing", False) and plan and memo not in self._reveal_tried:
            # the component is not on screen. tagged: it is composed off screen (a Material navigation
            # drawer keeps its items composed while closed - Snaptick: Calendar / This week); not tagged:
            # it may sit in a container composed only when open (GoodTime: Stats / Settings / About in
            # the "Open app menu" bottom sheet). Open it (menu / drawer button; an edge swipe only when
            # tagged) and look again - once per page and component per app run.
            self._reveal_tried.add(memo)
            # no edge swipe: from x≈0 it is the system back gesture (gesture navigation) - it left
            # the app on its start page and the next swipe opened the launcher's Google feed (GoodTime)
            r = self._reveal_drawer(alts, prefix, label, w, swipe=False)
            if r is not None:
                return r
        return [], w, info

    DRAWER_BTN = re.compile(r"open navigation|navigation drawer|^menu$|open menu|app menu|drawer|hamburger|more options|^more$|overflow", re.I)
    _reveal_tried: set = set()

    def _reveal_drawer(self, alts, prefix, label, w, swipe: bool = True):
        nodes = w["nodes"]
        btn = next((n for n in clickable_nodes(nodes, self.pkg)
                    if self.DRAWER_BTN.search(node_label(n) or self._child_label(n, nodes) or "")), None)
        if btn is None and not swipe:
            return None
        self._revealing = True
        try:
            if btn is not None:
                self._nodes = nodes
                self.act(btn, "click", why="reveal: open the navigation drawer (tagged holder off screen)")
                how = f"drawer button '{node_label(btn) or self._child_label(btn, nodes)}'"
            else:
                W, H = self.d.screen_size()
                self.d.swipe(4, H // 2, int(W * 0.7), H // 2, 300)
                time.sleep(SETTLE)
                how = "edge swipe"
            hs, w2, info2 = self.find_widget(alts, prefix, scrolls=0, label=f"{label}_reveal")
            logger.info(f"[nav]   tagged holder not on screen; {how}: {'found ' + str(len(hs)) if hs else 'still not visible'}")
            if hs:
                info2["revealed_by"] = how
                return hs, w2, info2
            self.d.back()                           # close what was opened (drawer / menu)
            time.sleep(SETTLE)
        except Exception as e:
            logger.debug(f"reveal failed: {e}")
        finally:
            self._revealing = False
        return None

    # ------------------------------------------------------------ plan over the page graph
    def _neighbours(self, page: str):
        for e in self.static.get(page, []):
            if e["kind"] == "back" and e["to"] not in self.trail[:-1]:
                continue                       # back only returns to a page we actually came from
            yield e["to"], e["kind"], e
        for e in self.static.get("*", []):
            yield e["to"], e["kind"], e
        for key, e in self.learned.get(page, {}).items():
            yield e["to"], "learned", e

    def goal_words(self, route: str, hints: list[str] | None = None, depth: int = 3) -> set[str]:
        """Words of the goal page, of the widgets that open it (v8 action/layout texts), and of the
        pages that lead to it (so that on the home page 'Settings' scores for a goal reached from
        settings_page)."""
        ws = set(words(route.rsplit(".", 1)[-1])) | {x for t in hints or [] for x in words(t)}
        ws |= {x for t in self.open_texts.get(route, []) for x in words(t)}
        frontier, seen = {route}, {route}
        for _ in range(depth):
            nxt = set()
            for r in frontier:
                for p in self.preds.get(r, ()):
                    if p not in seen and not p.startswith(("?", "<")):
                        seen.add(p)
                        nxt.add(p)
                        ws |= words(p.rsplit(".", 1)[-1])
                        ws |= {x for t in self.open_texts.get(p, []) for x in words(t)}
            frontier = nxt
        return ws

    @staticmethod
    def hop_key(u, v, kind, e) -> tuple:
        what = e.get("alts") and [a["matchers"] for a in e["alts"]] or e.get("adb") or e.get("action") or kind
        return (u, v, kind, json.dumps(what, sort_keys=True, default=str))

    def plan(self, starts: list[str], goal: str, blocked: set) -> list[tuple] | None:
        """Cheapest hop sequence (edge costs: inputs.EDGE_COST, learned = 1)."""
        dist = {s: 0.0 for s in starts}
        prev: dict[str, tuple | None] = {s: None for s in starts}
        pq = [(0.0, i, s) for i, s in enumerate(starts)]
        heapq.heapify(pq)
        cnt = len(pq)
        while pq:
            d0, _, u = heapq.heappop(pq)
            if d0 > dist.get(u, 1e18):
                continue
            if u == goal:
                out, v = [], goal
                while prev[v] is not None:
                    u2, kind, e, hk = prev[v]
                    out.append((u2, v, (kind, e), hk))
                    v = u2
                return out[::-1]
            for v, kind, e in self._neighbours(u):
                hk = self.hop_key(u, v, kind, e)
                if hk in blocked or (kind == "deep-link" and self.hop_key("*", v, kind, e) in self.dead_edges):
                    continue
                c = 1.0 if kind == "learned" else inputs.EDGE_COST.get(kind, 3.0)
                if d0 + c < dist.get(v, 1e18):
                    dist[v] = d0 + c
                    prev[v] = (u, kind, e, hk)
                    cnt += 1
                    heapq.heappush(pq, (d0 + c, cnt, v))
        return None

    def starts_of(self, w: dict) -> list[str]:
        st = [r for r in w["routes"] if r != inputs.SHELL] or ([w["screen"]] if w["screen"] else [])
        if self.r.tagging and self.shell_plan:
            # the shell is a start only when its own widgets are on screen: the static shell-visible
            # edges are assumptions (GoodTime onboarding, Neo-Store setup wizard have no tabs)
            if w.get("shell_visible"):
                st.append(inputs.SHELL)
        elif w["foreground"] and inputs.SHELL not in st and (inputs.SHELL in self.static) and \
                (any(r in self.shell_pages for r in st) or not any(not r.startswith("<") for r in st)):
            st.append(inputs.SHELL)            # no tagging: shell assumed visible (shell-visible edges)
        return st

    def llm_last(self) -> bool:
        """v9: with an assisted jump available, the LLM guide navigates only after the UI search AND the jump
        failed (CD_LLM_NAV=first restores the v2 order: the guide inside every UI search). A jump is free and
        fast; a guided navigation costs calls and a large part of the visit (Habitized: 6 calls and 40 s for a
        page the jump opens in 5 s). What the jump cannot do is what the guide is for: pages that need real
        data (an item to create and open), logins, first-run pages."""
        return bool(getattr(self.r, "guide", None)) and self.assist_on and os.environ.get("CD_LLM_NAV", "last") != "first"

    def goto(self, route: str, deadline: float, hints: list[str] | None = None, max_hops: int = 14,
             explore: bool = True, allowed: set | None = None, llm: bool | None = None) -> dict:
        """Get to page `route`, one hop at a time, re-planning after every hop.
        explore=False: only edges with a known action (widget, shell, back, deep link, learned).
        allowed: pages of the path itself, where input fields are expected (no wall check there).
        D2: on an input page (an editable field) that is not the goal and not in `allowed`, one
        planned non-exploring hop is followed; otherwise Wall is raised (no typing, no exploring)."""
        goal_words = self.goal_words(route, hints)
        self.tab_hops = 0
        self._wall_back = False
        blocked: set = set()
        route_tries: dict[tuple, int] = {}
        wall_hops: dict[str, int] = {}
        allowed = set(allowed or ())
        guide = getattr(self.r, "guide", None)
        # --llm: the guide is asked at the stuck points below (no plan / route edge / wall); its
        # actions are extra hops on top of max_hops
        # llm: True = with the guide, False = without, None = with it unless it is kept for last (llm_last)
        use_llm = bool(guide and guide.available() and llm is not False and (llm or not self.llm_last()))
        gs = guide.session("goto", route) if use_llm else None
        if not use_llm:
            guide = None
        w = self.where(label=f"goto_{route.rsplit('.', 1)[-1].rsplit('/', 1)[-1]}")
        lat0 = guide.latency if guide else 0.0
        for hop_n in range(max_hops + (gs.budget if gs else 0)):
            # time spent waiting for the model is not navigation time (at most 45 s extra)
            credit = min(45.0, guide.latency - lat0) if guide else 0.0
            if self.on(w, route) or time.time() > deadline + credit:
                return w
            n_in = input_count(w["nodes"], self.pkg) if w["foreground"] else 0
            on_wall = n_in > 0 and w["screen"] not in allowed and not any(r in allowed for r in w["routes"] if not r.startswith("<"))
            if on_wall and gs and w["screen"] in gs.entered and (w["screen"], route) not in self.walls:
                # a form the guide itself opened (June: "New Journal" -> Editor on the way to the
                # shell) is never a cached wall: the guide fills it in when the goal needs data, else
                # it is left with back (#169: that one wall failed 14 paths at their first hop)
                w2 = gs.step(w, why=f"your last action opened a form ({n_in} empty field(s)) that is not on the path: "
                                    f"fill it in and save only if the goal needs data (see guards), else BACK") \
                    if gs.can() else None
                if w2 is None:
                    self.trace.log("llm-form-back", page=w["screen"], goal=route)
                    gs.entered.discard(w["screen"])
                    gs.forget(w["screen"])
                    w = self.act_global("back", why=f"leave the form {w['screen']} the guide opened")
                    if not w["foreground"]:
                        self.r.relaunch()
                        w = self.where(label="relaunched_after_form_back")
                else:
                    w = w2
                continue
            if on_wall and gs and gs.can() and ((w["screen"], route) in self.walls or wall_hops.get(w["screen"], 0) >= 2):
                w2 = gs.step(w, why=f"input page ({n_in} empty field(s)) on the way to the goal; no known edge leads on: "
                                    f"fill it in and submit, or leave it")
                if w2 is not None:
                    w = w2
                    continue
            if on_wall:
                if (w["screen"], route) in self.walls:
                    raise Wall(w["screen"], route, n_in)
                wall_hops[w["screen"]] = wall_hops.get(w["screen"], 0) + 1
                if wall_hops[w["screen"]] == 2 and not getattr(self, "_wall_back", False):
                    # one back press as an exit before declaring a wall (June: the app auto-opens its
                    # Editor at start; home is right behind it). Back neither types nor submits.
                    self._wall_back = True
                    self.trace.log("wall-back", page=w["screen"], goal=route)
                    w = self.act_global("back", why=f"leave input page {w['screen']} toward {route}")
                    if not w["foreground"]:
                        self.r.relaunch()
                        w = self.where(label="relaunched_after_wall_back")
                    continue
                if wall_hops[w["screen"]] > 2:
                    self.walls[(w["screen"], route)] = "input page"
                    self.trace.log("wall", page=w["screen"], goal=route, inputs=n_in)
                    raise Wall(w["screen"], route, n_in)
            if not w["foreground"]:
                self.trace.log("relaunch", reason="app not in foreground")
                if guide:
                    guide.note(None, "the app was not in the foreground", res="app relaunched")
                self.r.relaunch()
                w = self.where(label="relaunched")
                continue
            if self.guard.visit(w["screen"]):
                self.trace.log("loop", reason="oscillating between two pages", history=self.guard.history[-4:])
                a, b = self.guard.history[-2:]
                self.guard.blocked |= {(a, k) for (s, k) in self.guard.count if s == a} | {(b, k) for (s, k) in self.guard.count if s == b}
                self.r.relaunch()
                self.guard.history.clear()         # a fresh start: the old A,B,A,B must not fire again
                w = self.where(label="relaunched_after_loop")
                continue
            starts = self.starts_of(w)
            no_explore = on_wall or not explore
            plan = self.plan(starts, route, blocked | (self._route_hops(starts) if no_explore else set())) if starts else None
            if plan and no_explore and plan[0][2][0] == "route":
                plan = None
            if plan:
                frm, to, (kind, e), hk = plan[0]
                before_hop = w
                if kind in ("widget", "shell"):
                    prefix = "cd-n-" + inputs.short_hash(hk[3], 6)
                    hs, w2, info = self.find_widget(e["alts"], prefix, scrolls=2, label="hop_find")
                    self.trace.log("hop", frm=frm, to=to, edge=kind, holders=len(hs), **info)
                    self.nav_log("hop", frm, to, route, kind, e["alts"], info, hs)
                    if not hs:
                        blocked.add(hk)
                        if guide:
                            guide.note(w2["screen"], f"{kind} hop to {to.rsplit('.', 1)[-1]}: its widget is not on screen")
                        if kind == "shell":            # no tab here: none of the shell's hops can work now
                            blocked |= {self.hop_key(inputs.SHELL, v, k2, e2) for v, k2, e2 in self._neighbours(inputs.SHELL)}
                        w = w2
                        continue
                    self._nodes = w2["nodes"]
                    w = self.act(hs[0], "click", why=f"{kind} hop {frm} -> {to}", event=e.get("gesture"))
                elif kind == "auto":
                    self.trace.log("hop", frm=frm, to=to, via="auto (wait)")
                    self.nav_log("hop", frm, to, route, "auto", note="the page moves on by itself: wait")
                    blocked.add(hk)
                    time.sleep(SETTLE)
                    self.r.check_hit()
                    w = self.where(label="after_wait")
                elif kind == "back":
                    self.trace.log("hop", frm=frm, to=to, via="back")
                    self.nav_log("hop", frm, to, route, "back", note="system back")
                    w = self.act_global("back", why=f"back hop {frm} -> {to}")
                elif kind == "deep-link":
                    self.trace.log("hop", frm=frm, to=to, via="deep-link", adb=e["adb"])
                    self.nav_log("hop", frm, to, route, "deep-link", note=e["adb"][0] if e["adb"] else None)
                    for c in e["adb"][:1]:
                        w = self.act_global("adb", why=f"deep link -> {to}", cmd=c)
                    if not self.on(w, to):
                        # a deep link that does not land is dead for the whole app run (Habitized: the
                        # same `am start -d …` was retried from every page until the budget ran out)
                        self.dead_edges.add(self.hop_key("*", to, kind, e))
                elif kind == "route":
                    route_tries[hk] = route_tries.get(hk, 0) + 1
                    if route_tries[hk] > 3:
                        blocked.add(hk)
                        continue
                    self.trace.log("hop", frm=frm, to=to, via="route-edge (explore)", attempt=route_tries[hk])
                    self.nav_log("hop", frm, to, route, "route (no widget in static)", note=f"explore, attempt {route_tries[hk]}")
                    w2 = gs.step(w, why=f"static analysis says page {frm.rsplit('.', 1)[-1]} leads to {to.rsplit('.', 1)[-1]}"
                                        f"{'' if to == route else ' (on the way to the goal)'}, but not by which widget") \
                        if gs and gs.can() else None
                    if w2 is None:
                        w2 = self.explore_one(w, words(to.rsplit(".", 1)[-1]) | goal_words, why=f"route hop {frm} -> {to}")
                    if w2 is None:
                        blocked.add(hk)
                        continue
                    w = w2
                    continue
                else:
                    a = e["action"]
                    n = self._find_learned(w["nodes"], a)
                    self.trace.log("hop", frm=frm, to=to, via="learned", action=a, found=n is not None)
                    self.nav_log("hop", frm, to, route, "learned (seen at runtime)", hs=[n] if n is not None else [],
                                 note=f"learned action '{a.get('label')}'")
                    if n is None:
                        blocked.add(hk)
                        continue
                    w = self.act(n, a.get("how", "click"), why=f"learned hop {frm} -> {to}")
                if not self.on(w, to) and w["screen"] != to and kind in ("widget", "shell", "deep-link") \
                        and self.claim(before_hop, w, to):
                    pass
                elif not self.on(w, to) and w["screen"] != to:
                    blocked.add(hk)
                    self.trace.log("hop-miss", expected=to, got=w["screen"])
                continue
            # no route in the graph: explore one untried action of this page
            if gs and gs.can():
                why = ("no known page-graph edge leads to the goal from here" if w["source"] not in ("signature", "outside")
                       else "this page is not in the static page map (dialog, onboarding, setup or an unknown page)")
                w2 = gs.step(w, why=why + (" (only the app's own state opens the goal)" if not explore else ""))
                if w2 is not None:
                    w = w2
                    continue
            if no_explore:
                if on_wall:
                    self.walls[(w["screen"], route)] = "input page"
                    self.trace.log("wall", page=w["screen"], goal=route, inputs=n_in)
                    raise Wall(w["screen"], route, n_in)
                self.trace.log("no-plan", page=w["screen"], goal=route, explore=False)
                return w
            # a page without a bottom bar that we explored into (a detail / list page): only a
            # candidate that matches the goal is worth a tap; otherwise go back (GymSesh: tapping
            # split cards on `splits` never leads to exercise_detail, which is under Library)
            dead_end_mode = hop_n > 0 and not bottom_nav(w["nodes"], self.pkg)
            self.nav_log("explore", w["screen"], None, route, "none (no page-graph edge from here)",
                         note="tapping the best-matching untried action")
            w2 = self.explore_one(w, goal_words, why=f"explore toward {route}", min_sim=0.5 if dead_end_mode else None)
            if w2 is not None and not self.on(w2, route) and route not in self.seen_routes \
                    and w["source"] not in ("signature", "outside") and any(not r.startswith("<") for r in w["routes"]):
                # explored from a known page onto a new unidentified page while the goal has never
                # been identified in this app run (Wiggles: home -> pet card -> details)
                self.claim(w, w2, route)
            if w2 is None:
                self.trace.log("dead-end", page=w["screen"], reason="nothing matches the goal here" if dead_end_mode else "no untried action")
                if len(self.trail) <= 1 or w["screen"] == self.trail[0]:
                    # the start page: back would leave the app (LibreSudoku: launcher, then a
                    # relaunch, again and again). Nothing more to try from here.
                    self.trace.log("dead-end-start", page=w["screen"], goal=route)
                    return w
                if self.trail:
                    self.trail.pop()
                self.d.back()
                time.sleep(SETTLE)
                w = self.where(label="after_back")
                continue
            w = w2
        return w

    def _route_hops(self, starts: list[str]) -> set:
        """hop keys of every `route` (explore-only) edge: blocked when exploring is not allowed."""
        out = set()
        seen, todo = set(), list(starts)
        while todo:
            u = todo.pop()
            if u in seen:
                continue
            seen.add(u)
            for v, kind, e in self._neighbours(u):
                if kind == "route":
                    out.add(self.hop_key(u, v, kind, e))
                todo.append(v)
        return out

    def _find_learned(self, nodes: list[dict], a: dict) -> dict | None:
        if a.get("rid"):
            for n in nodes:
                if n.get("resource-id") == a["rid"]:
                    return n
        lab = a.get("label")
        if lab:
            for n in clickable_nodes(nodes, self.pkg):
                if node_label(n) == lab or self._child_label(n, nodes) == lab:
                    return n
        if a.get("bounds"):
            for n in clickable_nodes(nodes, self.pkg):
                if n["bounds"] == a["bounds"]:
                    return n
        return None

    def explore_one(self, w: dict, goal_words: set[str], why: str = "explore", min_sim: float | None = None) -> dict | None:
        """One untried action of the current page, best label match first; learns the edge.
        Bottom-navigation items rank before page content (tabs are cheap and reversible).
        min_sim: return None (the caller presses back) when no candidate scores at least this."""
        page = w["screen"]
        nodes = w["nodes"]
        self._nodes = nodes
        tabs = bottom_nav(nodes, self.pkg)
        cands = []
        for n in clickable_nodes(nodes, self.pkg):
            if is_input(n):
                continue                       # typing does not navigate (guards fill fields)
            key = self.key_of(n, nodes)
            lab0 = node_label(n) or self._child_label(n, nodes)
            fwd = bool(PROGRESS.search(lab0))
            # forward buttons of pagers / wizards need several taps (GoodTime onboarding: 3 pages,
            # one "Finish" arrow): up to 6 presses instead of the usual 2
            if (fwd and self.guard.count.get((page, key), 0) >= 6) or (not fwd and not self.guard.allow(page, key)) \
                    or not self.guard.allow(page, "@" + n["bounds"]) \
                    or (page, key) in self.no_effect or (page, "@" + n["bounds"]) in self.no_effect:
                continue
            lab = node_label(n) or self._child_label(n, nodes)
            if DESTRUCTIVE.search(lab):
                continue
            sim = len(words(lab) & goal_words)
            if PROGRESS.search(lab):
                sim += 3                       # move a wizard / onboarding forward before trying its options
            if n["bounds"] in tabs and self.tab_hops == 0:
                # a bottom-bar tab: a top-level page, one tap, reversible. Only before the first tab
                # of this navigation: on the tab's page its content goes first (GymSesh: Library ->
                # Today -> Library ... ping-pong)
                sim += 2
            if CLOSING.search(lab):
                sim -= 2                       # closing a drawer / dialog undoes the last action
            if self.prev_nodes and key not in self.prev_nodes:
                sim += 0.5                     # appeared after the last action (drawer, menu, dialog)
            tried = self.guard.count.get((page, key), 0)
            cands.append((-sim, tried, len(cands), n, key, lab))
        if not cands:
            return None
        cands.sort(key=lambda c: c[:3])
        if min_sim is not None and -cands[0][0] < min_sim:
            return None
        _, _, _, n, key, lab = cands[0]
        self.guard.used(page, key)
        self.prev_nodes = {self.key_of(m, nodes) for m in clickable_nodes(nodes, self.pkg)}
        if n["bounds"] in tabs:
            self.tab_hops += 1
        logger.info(f"[nav]   explore tap on {self._short(page)}: '{lab[:40]}' {n.get('resource-id') or ''} {n['bounds']} "
                    f"(goal-word score {-cands[0][0]:g}{', bottom-bar tab' if n['bounds'] in tabs else ''}; {why})")
        w2 = self.act(n, "click", why=why)
        if not w2["foreground"]:
            # the click closed the app (Breezy Weather: "I understand, I will make the changes"
            # finishes the activity): an exit, never pressed again in this app run
            self.no_effect |= {(page, key), (page, "@" + n["bounds"])}
            self.trace.log("exit-click", page=page, label=lab)
        if w2["screen"] == page and ui_signature(w2["nodes"], self.pkg) == ui_signature(nodes, self.pkg):
            # nothing changed (same page AND same structure: a sheet / dialog / new content on the
            # same route is a change - Snaptick HomeScreen): this position is spent on this page,
            # whatever its label becomes
            # (Gopher's wrap toggle flips "No-wrap — tap to wrap" / "Wrapping on — …" every tap),
            # and for the rest of the app run (WikiReader: the same 6 icons in every visit)
            self.guard.count[(page, "@" + n["bounds"])] = self.guard.max
            self.no_effect |= {(page, key), (page, "@" + n["bounds"])}
        rid = n.get("resource-id", "")
        self.learn(page, {"key": key, "rid": rid if (rid and not rid.startswith("cd-")) else None, "label": lab,
                          "bounds": n["bounds"], "how": "click"}, w2["screen"])
        return w2
