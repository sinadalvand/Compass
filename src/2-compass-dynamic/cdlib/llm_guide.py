"""Optional LLM guide (--llm): where the deterministic driver is stuck, ask Claude what to do on the screen.

Off by default; compass-dynamic runs exactly as before without --llm. With --llm the results go to
out/2-compass-dynamic-llm/<dyn version>/<tag>/... (same layout as out/2-compass-dynamic) so both can be compared.

Inspired by the legacy PHIL agent (legacy/gaps/run/phil.py): one structured answer per call on an indexed list
of the screen's interactable nodes, a small budget, stop as soon as a target hook fires. What differs:
  PHIL                                      this guide
  asked whenever a replay step fails        asked only at three stuck points (below), after the free means
  goal = target class + method              goal in words a UI user can act on (page / trigger / needs / hints)
  the whole static path, raw, every call    the app's page map once, in the cached system prompt
  every clickable node with class and id    labelled nodes only, repeated rows folded, no coordinates
  no feedback but "invalid index"           what each action changed + how far each target's call chain ran
  15 calls per stuck step, no memory        budgets per goal / page / app, replay of answers that worked,
                                            give-up memory, environment blockers end the guide for the app
  one action per call                       up to 4 steps per call on one screen (a form = one call)

When it is asked (never instead of something the driver knows):
  NAVIGATE (goto)   no page-graph edge leads to the goal from here (unknown page, dialog, onboarding, login),
                    static knows page A leads to B but not by which widget, or an input page blocks the way
  PAGE (v9)         the page was entered, the driver's routine + exploration + triggers ran, and targets of
                    the page still did not run: one session for ALL open targets of the page
  TRIGGER           (only when page sessions are off) one failed widget trigger

What it is told (plain text; the stable parts are cached):
  system   rules + the app's static page map + optional operator notes for this APK (<apk stem>.md / <pkg>.md:
           instructions, credentials; --llm-notes)
  user     NAVIGATE: WHY, GOAL, PATH, NOW, ELEMENTS, TEXTS, HISTORY
           PAGE:     TARGETS (cached per session: readable name, trigger, needs, hints), then NOW, ELEMENTS,
                     TEXTS, RESULT (what the last action changed, call-chain progress per target), HISTORY
  answer   {action, index, text, then[<=3 more steps on the same screen], target, expect, reason}

Every action is performed through the navigator (same tap point / trace / hit checks). Each call is logged to
<app out>/<stem>-llm.jsonl (situation, prompt, answer, tokens, cost, latency, what every step changed, chain
progress, targets hit). A target hit during a guide action carries `llm` (situation, call number, action) in its
record; totals go into <stem>-run-meta.json ("llm").
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from typing import Literal

from loguru import logger

from . import inputs
from .device import bounds, center

MODEL = "claude-sonnet-5-5"
# USD / MTok list prices (estimate only); cache_write = 5-minute TTL (1.25x input)
PRICES = {"claude-sonnet-5-5": {"in": 2.0, "out": 10.0, "cache_read": 0.10, "cache_write": 2.5},
          "claude-opus-5-5": {"in": 4.0, "out": 20.0, "cache_read": 0.20, "cache_write": 5.0}}
PRICE = PRICES[MODEL]

RULES = """You guide an automated Android GUI test driver. The driver replays paths that static analysis found in
an app: pages to open, then a trigger (a UI action) that makes a target method run. Hooks in the app report
when a target runs. You are asked only where the driver's own means failed. Choose the next UI action on the
current screen; you are asked again after it.

Each request has:
  WHY       why you are asked
  GOAL      (NAVIGATE task) the page to reach. Route names come from the app's navigation code and are
            meaningful; most class and method names are obfuscated and are left out.
  TARGETS   (PAGE task) code of the open page that has not run yet: a readable name when there is one, the
            trigger static analysis expects, SHOWS (texts the code on the way to it puts on screen: a widget
            with such a text is the place to act), NEEDS (conditions found in the code, as codes below) and
            hints (readable names on the way to it)
  NOW       the current page
  ELEMENTS  interactable nodes, top to bottom: [index] "label" (type, hint) {flags}. Flags: tab, edit (text
            field), on / off (switch, checkbox), scroll, long (long-press only), selected, new (appeared after
            the last action)
  TEXTS     other visible text
  RESULT    (PAGE task) what your last action changed, and per target how far execution got along its static
            call chain (k/n; "ran" = done)
  HISTORY   recent actions and what they led to

NAVIGATE task
- Move toward the GOAL. Onboarding, setup wizards, intro pagers, consent, what's-new, rate-us and promo
  dialogs: go forward (Next / Continue / Get started / Skip / Allow / OK / Not now / Got it).
- Look for pages in bottom tabs, the drawer (Open navigation / menu), the overflow menu (More options) and
  top-bar icons. SCROLL_DOWN when the widget may be below.
- AT_GOAL when the current screen already is the goal page (its title, tabs or content match). The goal "the
  app's main screen" is the top-level screen with the bottom bar / drawer / main top bar.
- A form on the way: fill it in and submit only when the goal needs it (login, required setup, data the goal
  needs); otherwise BACK.

PAGE task
- The page is open and the driver already tapped what it knows. Find the app state that makes a TARGET run.
- Read the target: a widget name (Slider, DropdownMenu, AlertDialog, DatePicker, BottomSheet, Pager, LazyGrid
  ...) says which UI must appear; SHOWS texts say where: open the dialog, menu, sheet, tab or item that has
  them. NEEDS codes say what is missing:
    LIST   a list must have items: create one first (Add / + / New, fill the form, save)
    ITEM   an item of a list must be opened, selected or long-pressed (maybe not the first one)
    STATE  a UI state must be set: a switch, checkbox, expanded menu, shown dialog or typed text
    MODE   a mode / option must be selected: a tab, chip, menu entry or setting
    DATA   data must exist or be selected: an item, a saved value, a result of an action
    TEXT   text must be typed into a field
  A readable condition (Translation.getTransliterations non-null) is given as it is.
- Use RESULT: an action after which a chain advanced is the right direction (continue there: confirm the
  dialog, take the next step). An action with no effect is not repeated. A chain at n-1 of n means the code
  right next to the target already runs: only the target's own last condition is missing (the NEEDS code
  marked with "!"): vary that one thing (another option, the other state, an empty / filled value, an item).
- You may leave the page for a moment to create data and come back.
- Put the number of the target you aim at in `target` (-1 when general).

Both
- Forms: TYPE plausible test data (name "Test", email test@example.com, password Passw0rd!, number 42, url
  https://example.com), then press the submit / save button. TYPE replaces what is in the field (an empty
  text clears it, e.g. a search filter that hides a list) and does not press Enter.
- `then`: up to 3 more steps for the SAME screen, done right after the first one without asking you again
  (fill several fields and press Save in one answer). Only steps that are valid on this screen; leave it
  empty when the first step changes the screen.
- Never pick destructive or session-ending actions (delete, remove, reset, clear data, sign out, uninstall,
  buy / subscribe / pay, share to another app) unless the goal or a target itself is that action.
- Do not repeat an action HISTORY shows had no effect. BACK leaves a dialog or a wrong page. "app closed" in
  HISTORY means the action left the app: never repeat it. WAIT only while something is loading.
- OPERATOR NOTES, when present below, come from the person running the test for this app (credentials,
  how to pass a login or setup, what to avoid). Follow them; type the values they give exactly.
- GIVE_UP when the goal needs things you cannot provide (a real account without credentials in the notes,
  network content, payment, camera, Google Play services, another app) or nothing sensible is left to try.
- SWIPE_LEFT / SWIPE_RIGHT drag across the element `index` (a pager, a slider, a row that can be swiped away,
  a carousel; -1 = across the screen).
- index is an ELEMENTS index (CLICK, LONG_CLICK, TYPE, SWIPE_*; -1 otherwise). reason: under 20 words. expect:
  what should be on screen after the action, under 12 words."""


try:                                   # pydantic ships with the anthropic SDK; the module must
    from pydantic import BaseModel, Field   # import without it when --llm is off

    class Step(BaseModel):
        action: Literal["CLICK", "LONG_CLICK", "TYPE", "SWIPE_LEFT", "SWIPE_RIGHT", "SCROLL_DOWN", "SCROLL_UP", "BACK"]
        index: int = Field(description="ELEMENTS index for CLICK / LONG_CLICK / TYPE, else -1")
        text: str = Field(description="text to type for TYPE, else empty")

    class UIAction(BaseModel):
        action: Literal["CLICK", "LONG_CLICK", "TYPE", "SWIPE_LEFT", "SWIPE_RIGHT", "SCROLL_DOWN", "SCROLL_UP", "BACK", "WAIT",
                        "AT_GOAL", "GIVE_UP"]
        index: int = Field(description="ELEMENTS index for CLICK / LONG_CLICK / TYPE / SWIPE_*, else -1")
        text: str = Field(description="text to type for TYPE, else empty")
        then: list[Step] = Field(description="up to 3 more steps on the SAME screen, else []")
        target: int = Field(description="PAGE task: number of the target aimed at, else -1")
        expect: str = Field(description="what should be on screen after the action, under 12 words")
        reason: str = Field(description="why this action, under 20 words")
except ImportError:                    # pragma: no cover
    UIAction = Step = None


def load_key() -> str | None:
    """ANTHROPIC_API_KEY from the environment, else from the repo's .env (never logged)."""
    k = os.environ.get("ANTHROPIC_API_KEY")
    if k:
        return k.strip()
    env = inputs.ROOT / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            m = re.match(r"\s*(?:export\s+)?ANTHROPIC_API_KEY\s*=\s*['\"]?([^'\"\s#]+)", line)
            if m:
                return m.group(1)
    return None


def short_cls(n: dict) -> str:
    return (n.get("class") or "").rsplit(".", 1)[-1] or "View"


def clip(s: str | None, k: int) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= k else s[: k - 1] + "…"


ROUTE_OK = re.compile(r"^[\w.$/{}<>?:-]+$")        # static sometimes leaves parse errors as route names

# static "texts" that are no use to a reader of the screen: permission names, class names, smali,
# test tags (permission names: "android.permission.ACCESS_…"; June Home: "fab_badge_swap")
JUNK_TEXT = re.compile(r"^android\.permission\.|;->|^L[\w/$]+;|^[a-z][\w$]*(\.[\w$]+){2,}$|^[a-z0-9]+(_[a-z0-9]+)+$")
# a dialog that says the device lacks Google Play services: nothing in the app can get past it
PLAY_BLOCK = re.compile(r"google play", re.I)
PLAY_WHY = re.compile(r"enable|services|update|install|unavailable|not supported|isn.t|won.t|missing|something went wrong", re.I)


def clean_texts(texts, k: int) -> list[str]:
    out = []
    for t in texts or []:
        t = (t or "").strip()
        if len(t) > 1 and not JUNK_TEXT.search(t) and t not in out:
            out.append(t)
        if len(out) >= k:
            break
    return out


def plain_guard(b: dict) -> str | None:
    """A static blocker in words a UI user can act on (None = not worth telling: always true in
    the UI, e.g. a non-null parameter)."""
    c = b.get("condition") or b.get("variable") or ""
    if str(b.get("needs")) == "non-empty":
        s = "a list must have at least one item (create one if it is empty)"
    elif re.search(r"parameter #\d+ .*!= null", c) or "ViewModelStoreOwner" in c:
        return None
    elif "position in a loop" in c:
        s = "an item that is not the first of a list (needs 2+ items)"
    elif "captured by the lambda" in c and "flag" in c:
        s = "an app flag / setting must be on (a switch or option that enables it)"
    elif "!= null" in c or "== null" in c:
        s = "some data must exist or be selected (an item, a saved value)"
    else:
        s = clip(re.sub(r"L([\w/$]+/)?([\w$]+);", r"\2", c), 70)
    if b.get("user_input"):
        s += " [user input: type something]"
    return s


def short_route(r: str | None) -> str:
    """Readable route: `com.apps.x.main.OnboardingDest` -> OnboardingDest; `?Lx/y;...` -> unknown."""
    if not r:
        return "?"
    if r.startswith("u-"):
        return "unknown page"
    if r.startswith("?"):
        return "a page static analysis could not name"
    if "/" in r or "{" in r:
        return r
    return r.rsplit(".", 1)[-1]


# ---------------------------------------------------------------- readable names (v9)
# R8 leaves few names a person wrote: framework / library classes, kept model classes, route names. Only those
# say something to the model; `Lr3;->a` is noise that costs tokens.
_SKIP_PART = re.compile(r"^(lambda|Lambda|ExternalSyntheticLambda|Companion|ComposableSingletons|Impl|Default|inlined|special|"
                        r"WhenMappings|DefaultImpls|Function\d*|invoke|invokeSuspend|access|values|valueOf|toString|equals|"
                        r"hashCode|getValue|setValue|component\d+|copy|get|set|run|call|apply|create)$")


def _human(part: str) -> bool:
    return len(part) >= 4 and not part.isdigit() and not _SKIP_PART.match(part) and bool(re.search(r"[aeiouy]", part, re.I)) \
        and not re.match(r"^[a-z]{1,3}\d+$", part)


def sem_name(sig: str | None) -> str | None:
    """`Lnet/x/Translation;->getTransliterations()..` -> `Translation.getTransliterations`; `Landroidx/compose/
    material3/SliderKt;->Slider(..)` -> `Slider`; `Ljj;->a(..)` -> None (obfuscated)."""
    if not sig:
        return None
    m = re.match(r"^L([^;]+);(?:->([^(\s]+))?", sig.split("@")[0])
    if not m or re.match(r"^(java|kotlin|kotlinx|dalvik|androidx/compose/runtime|androidx/compose/ui/platform|androidx/lifecycle|"
                         r"androidx/activity|androidx/collection)/", m.group(1)):
        return None
    cls = [x for x in m.group(1).rsplit("/", 1)[-1].split("$") if _human(x)]
    meth = (m.group(2) or "").split("$")[0]
    if meth.startswith("<"):
        meth = ""
    c = re.sub(r"Kt$", "", cls[-1]) if cls else None
    me = meth if _human(meth) else None
    if c and me:
        return me if me.lower() == c.lower() else f"{c}.{me}"
    return c or me


def sem_pkg(sig: str) -> str:
    """A short library hint for a readable target: `androidx.compose.material3`, `android.app`."""
    m = re.match(r"^L([^;]+)/[^/;]+;", sig)
    if not m:
        return ""
    parts = m.group(1).split("/")
    return ".".join(parts[:4]) if parts[0] in ("androidx", "android", "kotlinx", "com", "org", "io") else ""


_NOT_APP = re.compile(r"^L(java|kotlin|kotlinx|android|androidx|dalvik)/")


def guard_text(b: dict) -> str | None:
    """A static blocker as a need a UI user can act on: a code (LIST / ITEM / STATE / MODE / DATA / TEXT, explained
    once in the system prompt) or, when the names are readable app / model names, the condition itself."""
    cat, cond = b.get("category") or "", b.get("condition") or b.get("variable") or ""
    if re.search(r"parameter #\d+ .*!= null", cond) or "ViewModelStoreOwner" in cond or "Composer" in cond:
        return None
    ob = b.get("observe") or {}
    name = None
    if ob.get("class") and not _NOT_APP.match(ob["class"]):
        name = sem_name(f"{ob['class']}->{ob.get('field') or ob.get('method') or ''}(")
    exp = b.get("expected") or {}
    if "TextUtils" in (ob.get("class") or "") or "CharSequence" in cond:
        return "TEXT"
    if name and "." in name:
        if name == "Configuration.orientation":
            return None                            # the driver rotates the device itself
        want = "non-empty" if str(b.get("needs")) == "non-empty" else \
            ("= " + str(exp["equals"]) if "equals" in exp and re.match(r"^-?[\w.]{1,12}$", str(exp["equals"])) else
             ("non-null" if exp.get("value") == "non-null" else ""))
        return f"{name} {want}".strip()
    if b.get("resolve") == "input_text":
        return "TEXT"
    if str(b.get("needs")) == "non-empty" or cat == "emptiness":
        return "LIST"
    if cat == "loop-index" or "position in a loop" in cond:
        return "ITEM"
    if cat in ("enum-compare", "when"):
        return "MODE"
    if cat in ("state-property", "state") or "State/value read" in cond:
        return "STATE"
    if cat in ("null-check", "captured", "call-result", "field") or "null" in cond:
        return "DATA"
    return None


def find_notes(app, where: str | None) -> tuple[str | None, str | None]:
    """Operator notes for this APK (optional): `<apk stem>.md` or `<package>.md` in the notes folder (--llm-notes,
    default <repo>/app-notes), or `<apk path>.md` next to the APK. Free text: instructions, credentials."""
    from pathlib import Path
    cands = []
    for d in [Path(where)] if where else [inputs.ROOT / "app-notes"]:
        if d.is_file():
            cands.append(d)
        else:
            cands += [d / f"{app.stem}.md", d / f"{app.pkg}.md"]
    apk = getattr(app, "apk", None)
    if apk:
        cands += [Path(str(apk)).with_suffix(".md"), Path(str(apk)).parent / f"{app.pkg}.md"]
    for c in cands:
        try:
            if c.is_file():
                txt = c.read_text(errors="replace").strip()
                if txt:
                    return txt, str(c)
        except OSError:
            continue
    return None, None


class Guide:
    """One per app run (AppRunner.guide). Budgets: max_calls per app, per_goal per stuck navigation, per_page per
    page session."""

    def __init__(self, runner, model: str = MODEL, effort: str = "low", max_calls: int = 80, per_goal: int = 8,
                 shot: bool = False, auto_shot: bool = True, per_page: int = 10, page: bool = True, notes: str | None = None):
        self.r = runner
        self.model, self.effort, self.max_calls, self.per_goal, self.shot = model, effort, max_calls, per_goal, shot
        self.auto_shot = auto_shot             # a (downscaled) screenshot when NO element of the screen has a label
        self.per_page, self.page_on = per_page, page       # v9: page sessions (all open targets of an entered page)
        self.notes, self.notes_file = find_notes(runner.app, notes)
        self.now: dict | None = None           # the guide action being performed (attribution of target hits)
        self.by_kind: dict[str, dict] = {}     # situation -> calls / steps / changed / progress / hits / tokens
        self.hit_targets: list[dict] = []      # targets that ran during a guide action
        self.shots = 0
        # memory over the whole app run (without it the model is asked again and again on one dead dialog)
        self.gave_up_on: set[tuple] = set()     # (screen signature, goal) the model gave up on
        self.giveups_by_sig: dict[str, set] = {}
        self.dead_sigs: set[str] = set()        # screens given up on for 2+ goals: never asked again
        self.memo: dict[tuple, dict] = {}       # (signature, goal | "*") -> an answer that worked
        self.replayed = 0
        self.skipped = 0                         # asks skipped by the memory
        self.at_goal = {"accepted": 0, "rejected": 0}
        self.blocker: str | None = None          # an environment blocker (Google Play services)
        self.calls = 0
        self.errors = 0
        self.usage = {"input": 0, "output": 0, "cache_read": 0, "cache_write": 0}
        self.latency = 0.0
        self.actions: dict[str, int] = {}
        self.hits = 0                          # target hits that happened during a guide action
        self.off_reason: str | None = None
        self._client = None
        self._system: str | None = None
        self.log_file = runner.app.out_dir / f"{runner.app.stem}-llm.jsonl"
        self.recent: list[dict] = []          # last actions of the app run (driver + guide)

    # ------------------------------------------------------------ state
    @property
    def nav(self):
        return self.r.nav

    def available(self) -> bool:
        return self.off_reason is None and self.calls < self.max_calls

    def stats(self) -> dict:
        u = self.usage
        PRICE = PRICES.get(self.model, PRICES[MODEL])
        usd = (u["input"] * PRICE["in"] + u["output"] * PRICE["out"] + u["cache_read"] * PRICE["cache_read"]
               + u["cache_write"] * PRICE["cache_write"]) / 1e6
        return {"model": self.model, "effort": self.effort, "calls": self.calls, "errors": self.errors,
                "max_calls": self.max_calls, "per_goal": self.per_goal, "per_page": self.per_page, "page_sessions": self.page_on,
                "screenshot": self.shot, "screenshots_sent": self.shots, "notes_file": self.notes_file,
                "by_situation": self.by_kind, "targets_hit_during_llm_action": self.hit_targets,
                "tokens": dict(u), "usd_estimate": round(usd, 4), "latency_s": round(self.latency, 1),
                "actions": dict(self.actions), "hits_during_llm_action": self.hits, "off_reason": self.off_reason,
                "replayed": self.replayed, "skipped_by_memory": self.skipped, "at_goal": dict(self.at_goal),
                "dead_screens": len(self.dead_sigs), "blocker": self.blocker}

    def note(self, page: str | None, what: str, to: str | None = None, res: str | None = None):
        """An action / failed attempt of the driver, for HISTORY. res: the outcome in words
        ("app closed", "nothing changed"), else derived from `to`."""
        self.recent.append({"page": page, "what": what, "to": to, "res": res})
        del self.recent[:-10]

    def sig(self, w: dict) -> str:
        from .navigator import ui_signature
        return ui_signature(w["nodes"], self.r.app.pkg)

    def check_blocker(self, w: dict) -> str | None:
        """Google Play missing: nothing in the app gets past that dialog (e.g. the pairip Play
        license check of a sideloaded APK says "Check that Google Play is enabled")."""
        txt = " ".join(filter(None, ((n.get("text") or n.get("content-desc") or "") for n in w["nodes"])))
        if PLAY_BLOCK.search(txt) and PLAY_WHY.search(txt):
            return "the app needs Google Play (its Play license check or Play services), which this device does not have"
        return None

    def gave_up(self, w: dict, route: str | None):
        s = self.sig(w)
        self.gave_up_on.add((s, route))
        self.giveups_by_sig.setdefault(s, set()).add(route)
        if len(self.giveups_by_sig[s]) >= 2:
            self.dead_sigs.add(s)

    def client(self):
        if self._client is None:
            try:
                import anthropic
            except ImportError:
                self.off_reason = "anthropic SDK not installed"
                return None
            key = load_key()
            if not key:
                self.off_reason = "no ANTHROPIC_API_KEY (environment or .env)"
                return None
            self._client = anthropic.Anthropic(api_key=key, max_retries=2, timeout=60)
        return self._client

    # ------------------------------------------------------------ static context (cached system prompt)
    def system(self) -> str:
        if self._system is None:
            base = RULES + "\n\n" + self.app_map()
            self._system = base
            saved = base
            if self.notes:
                if len(self.notes) > 20000:
                    logger.warning(f"[llm] operator notes {self.notes_file} are {len(self.notes)} chars: sent in full")
                self._system = base + "\n\nOPERATOR NOTES for this app (from the person running the test):\n" + self.notes
                # notes may hold credentials: the log gets their file name and size, never their text
                saved = base + f"\n\nOPERATOR NOTES for this app: [{len(self.notes)} chars from {self.notes_file}; not logged]"
            try:   # the cached part of every request, saved once so the full request can be rebuilt
                (self.r.app.out_dir / f"{self.r.app.stem}-llm-system.txt").write_text(saved)
            except OSError:
                pass
        return self._system

    def mask(self, text: str | None) -> str | None:
        """A typed value that comes from the operator notes (a password) is not written to the logs."""
        if text and self.notes and len(text) >= 4 and text in self.notes:
            return "<from operator notes>"
        return text

    def count(self, kind: str, **inc):
        d = self.by_kind.setdefault(kind, {"calls": 0, "replays": 0, "steps": 0, "changed": 0, "progress": 0, "hits": 0,
                                           "gave_up": 0, "input": 0, "output": 0, "cache_read": 0, "cache_write": 0})
        for k, v in inc.items():
            d[k] = d.get(k, 0) + v

    def usd(self, tok: dict) -> float:
        P = PRICES.get(self.model, PRICES[MODEL])
        return round((tok.get("input", 0) * P["in"] + tok.get("output", 0) * P["out"] + tok.get("cache_read", 0) * P["cache_read"]
                      + tok.get("cache_write", 0) * P["cache_write"]) / 1e6, 6)

    def app_map(self, max_pages: int = 60, max_edges: int = 60) -> str:
        """Static page map, short route names. Edge kinds: widget = a known widget, shell = a tab /
        drawer item, route = static knows the link but not the widget, deep-link = an intent."""
        app = self.r.app
        lines = [f"APP {app.pkg}", "Pages known from static analysis (page: some texts shown on it):"]
        for s in self.r.screens[:max_pages]:
            if not ROUTE_OK.match(s["route"]) or s["route"].startswith("<"):
                continue
            t = ", ".join(f'"{clip(x, 30)}"' for x in clean_texts(s.get("texts"), 6))
            lines.append(f"  {short_route(s['route'])}" + (f": {t}" if t else ""))
        lines.append("Navigation (from -> to [how]; widget = known widget, shell = tab / drawer item, "
                     "route = linked but the widget is unknown):")
        k = 0
        for frm, es in (self.nav.static if self.nav else {}).items():
            tos = []
            for e in es:
                if e["kind"] == "back" or not ROUTE_OK.match(e["to"]):
                    continue
                txt = [t for t in (e.get("texts") or []) if t][:2] or \
                      [t for al in (e.get("alts") or []) for t in al.get("texts") or []][:2]
                tos.append(f"{short_route(e['to'])} [{e['kind']}" + (" " + "/".join(f'"{clip(t, 24)}"' for t in txt) if txt else "") + "]")
            if tos and k < max_edges and (frm in ("*", inputs.SHELL) or ROUTE_OK.match(frm)):
                f = "any page" if frm == "*" else ("app shell (tabs / drawer)" if frm == inputs.SHELL else short_route(frm))
                lines.append(f"  {f} -> " + ", ".join(dict.fromkeys(tos)))
                k += 1
        return "\n".join(lines)

    # ------------------------------------------------------------ goal / path text
    def path_text(self, route: str | None, w: dict) -> list[str]:
        p = getattr(self.r, "cur_path_obj", None)
        if not p:
            return []
        out = []
        pages = [st["screen"] for st in p.get("_steps") or []]
        here = w.get("screen")
        marks = []
        for i, pg in enumerate(pages):
            m = short_route(pg) if not pg.startswith("<") else ("app shell" if pg == inputs.SHELL else pg)
            if self.nav and self.nav.on(w, pg):
                m += " (HERE)"
            if pg == route:
                m += " (GOAL)"
            marks.append(m)
        out.append("PATH: launch -> " + " -> ".join(marks) + " -> trigger")
        if here and not any(self.nav.on(w, pg) for pg in pages):
            out.append(f"  the current page is not on the path")
        return out

    def trigger_text(self, p: dict) -> list[str]:
        trig = p.get("_trigger") or {}
        st = (p.get("_steps") or [{}])[-1]
        acts = st.get("actions") or []
        a = acts[-1] if acts else {}
        alts = inputs.alternatives(self.r.app, a) if a else []
        texts = sorted({t for al in alts for t in al.get("texts") or [] if t})[:4]
        w = a.get("widget") or trig.get("widget")
        s = f"TRIGGER on {short_route(st.get('screen'))}: {(a.get('gesture') or trig.get('gesture') or 'show the page')}"
        if w:
            s += f" a {w}"
        if texts:
            s += " labelled " + " / ".join(f'"{clip(t, 30)}"' for t in texts)
        if a.get("purpose"):
            s += f" (purpose: {clip(a.get('purpose'), 60)})"
        if trig.get("runs_when"):
            s += f"; runs when: {clip(str(trig.get('runs_when')), 80)}"
        out = [s]
        before = [x for x in acts[:-1] if x.get("purpose") or x.get("text")]
        if before:
            out.append("  before it on that page: " + "; ".join(
                f"{x.get('gesture') or x.get('action')} {clip(x.get('text') or '', 20)} ({clip(x.get('purpose') or '', 40)})"
                for x in before[:4]))
        g = self.guards(p)
        if g:
            out.append("  guards: " + "; ".join(g))
        return out

    @staticmethod
    def guards(p: dict, k: int = 4) -> list[str]:
        out = []
        for b in p.get("blockers") or []:
            if not b.get("blocking", True):
                continue
            s = plain_guard(b)
            if s and s not in out:
                out.append(s)
            if len(out) >= k:
                break
        return out

    # ------------------------------------------------------------ screen text
    def elements(self, nodes: list[dict], prev_keys: set[str]) -> tuple[list[dict], list[str], list[str]]:
        pkg = self.r.app.pkg
        nav = self.nav
        from .navigator import bottom_nav, is_input, node_label
        tabs = bottom_nav(nodes, pkg)
        els, lines, used = [], [], set()
        cand = []
        for n in nodes:
            if n.get("package") != pkg or n.get("enabled") == "false" or not n.get("bounds"):
                continue
            x1, y1, x2, y2 = bounds(n["bounds"])
            if x2 - x1 <= 4 or y2 - y1 <= 4:
                continue
            inter = n.get("clickable") == "true" or n.get("long-clickable") == "true" or n.get("checkable") == "true" \
                or n.get("scrollable") == "true" or is_input(n)
            if inter:
                cand.append(n)
        cand.sort(key=lambda n: (bounds(n["bounds"])[1], bounds(n["bounds"])[0]))
        try:
            W, H = self.r.device.screen_size()
        except Exception:
            W, H = 1080, 2400
        rows: dict[tuple, int] = {}
        for n in cand[:60]:
            lab = node_label(n) or nav._child_label(n, nodes)
            used.add(lab)
            fl = []
            if n["bounds"] in tabs:
                fl.append("tab")
            if is_input(n):
                fl.append("edit")
            elif n.get("checkable") == "true":
                fl.append("on" if n.get("checked") == "true" else "off")
            if n.get("scrollable") == "true" and n.get("clickable") != "true":
                fl.append("scroll")
            if n.get("long-clickable") == "true" and n.get("clickable") != "true":
                fl.append("long")
            if n.get("selected") == "true":
                fl.append("selected")
            key = nav.key_of(n, nodes)
            if prev_keys and key not in prev_keys:
                fl.append("new")
            extra = []
            if n.get("hint") and n.get("hint") != n.get("text"):
                extra.append(f'hint "{clip(n["hint"], 30)}"')
            rid = n.get("resource-id") or ""
            if rid and not rid.startswith("cd-"):
                extra.append("id " + rid.rsplit("/", 1)[-1])
            x1, y1, x2, y2 = bounds(n["bounds"])
            if not lab:
                # an icon button without a description: its kind and where it is (3 words, not coordinates)
                cx, cy = (x1 + x2) / 2, (y1 + y2) / 2
                extra.insert(0, short_cls(n) + " " + ("top" if cy < H * 0.2 else "bottom" if cy > H * 0.8 else "middle")
                             + "-" + ("left" if cx < W * 0.33 else "right" if cx > W * 0.67 else "center"))
            # v9: rows of one list (same class and horizontal extent) are folded after the 4th: the model needs
            # to know the list is there, not every row
            rk = (short_cls(n), x1, x2, bool(fl and "tab" in fl))
            rows[rk] = rows.get(rk, 0) + 1
            line = f"[{len(els)}]" + (f' "{clip(lab, 50)}"' if lab else "") \
                + (f" ({', '.join(extra)})" if extra else "") + (f" {{{','.join(fl)}}}" if fl else "")
            els.append(n)
            if rows[rk] <= 4 or "new" in fl or "edit" in fl or "tab" in fl:
                lines.append(line)
            elif rows[rk] == 5:
                lines.append(f"    ... more rows like these (indexes from {len(els) - 1}; pick one of the shown ones)")
        texts = []
        for n in nodes:
            if n.get("package") != pkg:
                continue
            lab = node_label(n)
            if lab and lab not in used and lab not in texts:
                texts.append(clip(lab, 40))
            if len(texts) >= 25:
                break
        return els, lines, texts

    # ------------------------------------------------------------ one call
    def ask(self, w: dict, why: str, goal: list[str], session: "Session") -> tuple[object | None, list[dict], dict]:
        nodes = w["nodes"]
        els, lines, texts = self.elements(nodes, session.prev_keys)
        here = w.get("screen")
        known = w.get("source") not in ("signature", "outside", None)
        now = f"NOW: {short_route(here) if known else 'unknown page (no static page matches)'}"
        if w.get("source"):
            now += f" [identified by {w['source']}]"
        fp = clean_texts(self.nav.fingerprints.get(here), 5) if known else []
        if fp:
            now += "; static texts of this page: " + ", ".join(f'"{clip(t, 25)}"' for t in fp)
        if w.get("shell_visible"):
            now += "; the app's main navigation (shell) is visible"
        hist = []
        for h in self.recent[-8:]:
            to = h.get("to")
            if h.get("res"):
                res = f" -> {h['res']}"
            else:
                res = "" if to is None else (" -> same page" if to == h.get("page") else f" -> {short_route(to)}")
            hist.append(f"  on {short_route(h.get('page'))}: {h['what']}{res}")
        parts = [f"WHY: {why}", *goal, *self.path_text(session.route, w), now,
                 "ELEMENTS:", *(lines or ["  (none - nothing interactable from the app)"])]
        if texts:
            parts.append("TEXTS: " + " | ".join(texts))
        if hist:
            parts += ["HISTORY (oldest first):", *hist]
        if session.answers:
            parts.append("YOUR EARLIER ANSWERS FOR THIS GOAL: " + "; ".join(session.answers[-4:]))
        user = "\n".join(parts)
        content: list[dict] = []
        from .navigator import node_label as _nl
        rec_shot = self.add_shot(content, els, w)
        content.append({"type": "text", "text": user})
        rec = {"t": time.strftime("%H:%M:%S"), "path": getattr(self.r, "cur_path", None), "kind": session.kind,
               "goal_route": session.route, "page": here, "why": why, "prompt": user, "elements": len(els),
               "screenshot": bool(rec_shot)}
        dec = self._call(content, rec)
        return dec, els, rec

    def add_shot(self, content: list[dict], els: list[dict], w: dict) -> bool:
        """A screenshot costs about as much as 5 text-only calls (#168: 3,500 tokens against 600), so it is sent
        only when the text says nothing: an app screen whose interactable nodes all lack a label (a canvas, a
        game board, icon-only toolbars). Downscaled to 768 px on its long side (sips, macOS)."""
        from .navigator import node_label as _nl
        labelled = sum(1 for n in els if _nl(n) or self.nav._child_label(n, w["nodes"]))
        if not (self.shot or (self.auto_shot and els and labelled == 0)):
            return False
        png = self.r.out / ".llm_shot.png"
        try:
            self.r.device.screencap(png)
            import subprocess as sp
            sp.run(["sips", "-Z", "768", str(png)], capture_output=True, timeout=20)
            content.append({"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                        "data": base64.b64encode(png.read_bytes()).decode()}})
            self.shots += 1
            return True
        except Exception as e:                 # a screenshot is optional
            logger.debug(f"llm screenshot failed: {e}")
            return False

    def _call(self, content: list[dict], rec: dict):
        import anthropic
        c = self.client()
        if c is None:
            rec["error"] = self.off_reason
            return None
        self.calls += 1
        t0 = time.time()
        resp = None
        for attempt in range(2):
            try:
                resp = c.beta.messages.parse(
                    model=self.model, max_tokens=2000,
                    betas=["server-side-fallback-2026-07-01"], fallbacks="default",
                    output_config={"effort": self.effort},
                    system=[{"type": "text", "text": self.system(), "cache_control": {"type": "ephemeral"}}],
                    messages=[{"role": "user", "content": content}],
                    output_format=UIAction)
                break
            except anthropic.AuthenticationError as e:
                self.off_reason = f"authentication failed ({e.status_code})"
                rec["error"] = self.off_reason
                break
            except anthropic.APIStatusError as e:
                rec["error"] = f"HTTP {e.status_code}: {str(e)[:160]}"
                if e.status_code == 429 or e.status_code >= 500:
                    time.sleep(4)
                    continue
                break
            except anthropic.APIConnectionError as e:
                rec["error"] = f"connection: {str(e)[:160]}"
                time.sleep(3)
                continue
            except Exception as e:                  # a parse error etc. must not stop the run
                rec["error"] = f"{type(e).__name__}: {str(e)[:160]}"
                break
        dt = time.time() - t0
        self.latency += dt
        rec["latency_s"] = round(dt, 2)
        if resp is None:
            self.errors += 1
            return None
        rec.pop("error", None)
        u = resp.usage
        tok = {"input": u.input_tokens or 0, "output": u.output_tokens or 0,
               "cache_read": getattr(u, "cache_read_input_tokens", 0) or 0,
               "cache_write": getattr(u, "cache_creation_input_tokens", 0) or 0}
        for k, v in tok.items():
            self.usage[k] += v
        rec["usage"] = tok
        rec["usd"] = self.usd(tok)
        rec["call"] = self.calls
        self.count(rec.get("kind") or "?", calls=1, **tok)
        rec["served_by"] = getattr(resp, "model", None)
        rec["stop_reason"] = resp.stop_reason
        if resp.stop_reason == "refusal":
            self.errors += 1
            rec["error"] = "refusal"
            return None
        dec = getattr(resp, "parsed_output", None)
        if dec is None:
            self.errors += 1
            rec["error"] = "no parsed output"
        return dec

    # ------------------------------------------------------------ performing an answer
    def do(self, w: dict, n: dict | None, act: str, text: str, why2: str) -> dict:
        """One step through the navigator (same tap point, trace and hit checks as the driver's own actions)."""
        from .navigator import SETTLE
        nav = self.nav
        nav._nodes = w["nodes"]
        if act == "CLICK":
            return nav.act(n, "click", why=why2)
        if act == "LONG_CLICK":
            return nav.act(n, "longclick", why=why2)
        if act == "TYPE":
            return nav.act(n, "click", why=why2, event="llm_text", value=text or "")
        if act in ("SWIPE_LEFT", "SWIPE_RIGHT"):
            # across the element (a pager page, a slider, a row that can be swiped away), or the screen's middle
            x1, y1, x2, y2 = bounds(n["bounds"]) if n is not None and n.get("bounds") else (0, 0, *self.r.device.screen_size())
            y = (y1 + y2) // 2
            a, b = x1 + (x2 - x1) * 4 // 5, x1 + (x2 - x1) // 5
            if act == "SWIPE_RIGHT":
                a, b = b, a
            self.r.last_action = {"how": act.lower(), "page": self.r.cur_screen, "label": "", "rid": None, "why": why2}
            self.r.device.swipe(a, y, b, y, 350)
            if nav.trace:
                nav.trace.log("action", how=act.lower(), why=why2, at=[a, y], on=self.r.cur_screen)
            time.sleep(1.5)
            self.r.check_hit()
            return nav.where(label="after_llm_swipe")
        if act in ("SCROLL_DOWN", "SCROLL_UP"):
            self.r.scroll_screen(w["nodes"], up=act == "SCROLL_UP")
            time.sleep(1.2)
            self.r.check_hit()
            return nav.where(label="after_llm_scroll")
        if act == "BACK":
            return nav.act_global("back", why=why2)
        time.sleep(SETTLE * 2)                     # WAIT
        self.r.check_hit()
        return nav.where(label="after_llm_wait")

    def refind(self, old: dict, nodes_old: list[dict], nodes_new: list[dict]) -> dict | None:
        """The node of an earlier dump on the current one (a `then` step: typing moved the layout or changed
        a field's text). A text field by its position among the fields, anything else by its stable key."""
        from .navigator import is_input
        pkg, nav = self.r.app.pkg, self.nav
        if is_input(old):
            order = lambda ns: sorted((m for m in ns if m.get("package") == pkg and is_input(m) and m.get("bounds")),  # noqa: E731
                                      key=lambda m: (bounds(m["bounds"])[1], bounds(m["bounds"])[0]))
            a, b = order(nodes_old), order(nodes_new)
            k = next((i for i, m in enumerate(a) if m.get("bounds") == old.get("bounds")), None)
            return b[k] if k is not None and k < len(b) and len(a) == len(b) else None
        key = nav.key_of(old, nodes_old)
        lab = key.split("@")[0]
        hit = [m for m in nodes_new if m.get("package") == pkg and m.get("bounds") and nav.key_of(m, nodes_new) == key]
        if not hit and lab:                        # same label, moved (the keyboard opened)
            hit = [m for m in nodes_new if m.get("package") == pkg and m.get("bounds")
                   and nav.key_of(m, nodes_new).split("@")[0] == lab]
        return hit[0] if len(hit) == 1 else None

    def follow(self, w: dict, w2: dict, els: list[dict], dec, why2: str) -> tuple[dict, list[dict]]:
        """The `then` steps of an answer, while the app stays on the same page. Returns the last observation and
        what each step did. A step whose element is gone ends the list (the model is asked again)."""
        out = []
        page = w["screen"]
        # a page without a route identity is named by its node signature, which typing can change (SyncedAuth: a
        # 3-field form took 4 calls): there the steps go on as long as their element is found again
        loose = w.get("source") in ("signature", "learned-signature", "outside", None) \
            or str(page or "u-").startswith(("u-", "nav:", "?"))
        for st in list(getattr(dec, "then", None) or [])[:3]:
            if not w2.get("foreground") or (w2["screen"] != page and not loose):
                out.append({"action": st.action, "skipped": "the screen changed"})
                break
            n = None
            if st.action in ("CLICK", "LONG_CLICK", "TYPE") or (st.action.startswith("SWIPE") and st.index >= 0):
                old = els[st.index] if 0 <= st.index < len(els) else None
                n = self.refind(old, w["nodes"], w2["nodes"]) if old is not None else None
                if n is None:
                    out.append({"action": st.action, "index": st.index, "skipped": "element not found again"})
                    break
            from .navigator import node_label
            lab = (node_label(n) or self.nav._child_label(n, w2["nodes"])) if n is not None else ""
            self.actions[st.action] = self.actions.get(st.action, 0) + 1
            w3 = self.do(w2, n, st.action, st.text, why2)
            out.append({"action": st.action, "index": st.index, "label": lab, "text": self.mask(st.text) if st.action == "TYPE" else "",
                        "page": w3["screen"], "left_app": not w3["foreground"]})
            self.note(page, f"[llm] {st.action.lower()}" + (f' "{clip(lab, 30)}"' if lab else "")
                      + (f' text "{clip(self.mask(st.text), 20)}"' if st.action == "TYPE" else ""), w3["screen"],
                      res="app closed (the action left the app)" if not w3["foreground"] else None)
            w2 = w3
        return w2, out

    def logged(self, dec) -> dict:
        d = dec.model_dump()
        if d.get("action") == "TYPE":
            d["text"] = self.mask(d.get("text"))
        for st in d.get("then") or []:
            if st.get("action") == "TYPE":
                st["text"] = self.mask(st.get("text"))
        return d

    def page_session(self, screen: str, items: list[dict], chain, reached, home, t_visit: float) -> "PageSession":
        return PageSession(self, screen, items, chain, reached, home, t_visit, self.per_page)

    def write(self, rec: dict):
        try:
            with open(self.log_file, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------ sessions
    def session(self, kind: str, route: str | None, goal: list[str] | None = None, budget: int | None = None) -> "Session":
        return Session(self, kind, route, goal, budget if budget is not None else self.per_goal)

    def goto_goal(self, route: str) -> list[str]:
        if route == inputs.SHELL:
            g = ["GOAL: reach the app's main screen (the app shell: the top-level page with the bottom bar, "
                 "navigation drawer or main top bar shared by the main tabs). If it is showing now, answer AT_GOAL."]
        else:
            g = [f"GOAL: reach page {short_route(route)}" + (f" (route {route})" if short_route(route) != route else "")
                 + ". If the screen already shows it, answer AT_GOAL."]
        fp = clean_texts(self.nav.fingerprints.get(route), 6)
        if fp:
            g.append("  it shows texts like: " + ", ".join(f'"{clip(t, 25)}"' for t in fp))
        ot = [t for t in (self.nav.open_texts.get(route) or []) if t][:4]
        if ot:
            g.append("  widgets that open it are labelled: " + ", ".join(f'"{clip(t, 25)}"' for t in ot))
        p = getattr(self.r, "cur_path_obj", None)
        if p:
            g += ["  then, at the end of the path:"] + ["  " + x for x in self.trigger_text(p)]
        return g

    def check_at_goal(self, w: dict, route: str | None) -> tuple[bool, str]:
        """The model says the screen is the goal. Accepted when nothing on the screen contradicts it:
        not a form; for a static route, the page is unidentified (signature) or its labels show the
        route's name or a fingerprint text; a page identified by a Compose tag as ANOTHER route is
        never taken (#169: Read You Feeds was an unknown signature; June Home = the shell)."""
        nav = self.nav
        from .navigator import input_count, node_label, words
        if route is None or not w.get("foreground"):
            return False, "no goal / app not in the foreground"
        if input_count(w["nodes"], self.r.app.pkg) > 0:
            return False, "the screen is a form, not the goal"
        if route == inputs.SHELL or route.startswith("?"):
            return True, "main screen"
        labels = {node_label(n).strip().lower() for n in w["nodes"] if n.get("package") == self.r.app.pkg and node_label(n)}
        name = words(short_route(route))
        lab_words = set().union(*(words(x) for x in labels)) if labels else set()
        fp = {t.lower() for t in (nav.fingerprints.get(route) or [])}
        if name and name <= lab_words:
            return True, f"the screen shows the page name ({' '.join(sorted(name))})"
        if fp & labels:
            return True, "the screen shows a text static analysis knows for the goal"
        if w.get("source") in ("signature", "learned-signature"):
            return True, "unidentified page; taken on the model's word"
        return False, f"the page is identified as {short_route(w.get('screen'))} ({w.get('source')})"

    def rescue_trigger(self, path: dict, route: str, reason: str, deadline: float) -> int:
        """The trigger failed: up to per_goal guided actions. Returns the number performed (a hit of
        the target raises Reached through the navigator's hit check)."""
        if not self.available():
            return 0
        goal = [f"GOAL: make the target run. The driver performed the trigger and the target did NOT run "
                f"(driver verdict: {clip(reason, 140)})."] + self.trigger_text(path)
        s = self.session("trigger", route, goal)
        n = 0
        while s.can() and time.time() < deadline - 8:
            w = self.nav.where(label="llm_trigger")
            if not w["foreground"]:
                self.r.relaunch()
                continue
            w2 = s.step(w, why="the trigger did not make the target run; find what is missing on this page "
                               "(data, a different widget, a menu, a dialog button)")
            if w2 is None:
                break
            n += 1
        return n


class Session:
    """The guide's actions toward one goal (one goto / one trigger rescue)."""

    def __init__(self, guide: Guide, kind: str, route: str | None, goal: list[str] | None, budget: int):
        self.g, self.kind, self.route, self.budget = guide, kind, route, budget
        self.goal = goal
        self.used = 0
        self.replays = 0
        self.gave_up = False
        self.answers: list[str] = []
        self.prev_keys: set[str] = set()
        self.entered: set[str] = set()
        self.came_from: dict[str, list] = {}       # page the guide opened -> memo keys of the answer that opened it

    def forget(self, page: str):
        """The answer that opened `page` led to a dead end (a form left with back): not replayed."""
        for k in self.came_from.pop(page, []):
            self.g.memo.pop(k, None)

    # answers that worked are replayed on the same screen without a call: per goal, and for an
    # unidentified page (a dialog / onboarding) for any goal
    def _remember(self, w: dict, sig: str, dec, lab: str, good: bool):
        g = self.g
        keys = [(sig, self.route)] + ([(sig, "*")] if w.get("source") == "signature" else [])
        for k in keys:
            if good:
                g.memo[k] = {"dec": dec.model_dump(), "label": lab}
            else:
                g.memo.pop(k, None)

    def _replay(self, w: dict, sig: str):
        g = self.g
        m = g.memo.get((sig, self.route)) or g.memo.get((sig, "*"))
        if not m or UIAction is None:
            return None, [], {}
        els, _, _ = g.elements(w["nodes"], self.prev_keys)
        d = dict(m["dec"])
        if d["action"] in ("CLICK", "LONG_CLICK"):
            from .navigator import node_label
            if not m["label"]:
                return None, [], {}
            idx = [i for i, n in enumerate(els) if (node_label(n) or g.nav._child_label(n, w["nodes"])) == m["label"]]
            if not idx:
                return None, [], {}
            d["index"] = idx[0]
        d["then"] = []                             # a replayed answer is its first step only (indexes are stale)
        d.setdefault("target", -1)
        g.replayed += 1
        rec = {"t": time.strftime("%H:%M:%S"), "path": getattr(g.r, "cur_path", None), "kind": self.kind,
               "goal_route": self.route, "page": w["screen"], "why": "replay of an answer that worked on this screen",
               "replayed": True, "elements": len(els), "latency_s": 0}
        return UIAction(**d), els, rec

    def can(self) -> bool:
        return not self.gave_up and self.used < self.budget and self.replays < 12 and self.g.available()

    def step(self, w: dict, why: str) -> dict | None:
        """Ask, perform the answer, return the new observation; None = nothing done (gave up,
        no budget, an error or an invalid answer) -> the caller falls back to its heuristic."""
        if not self.can() or not w.get("foreground"):
            return None
        g, nav = self.g, self.g.nav
        sig = g.sig(w)
        if sig in g.dead_sigs or (sig, self.route) in g.gave_up_on:
            g.skipped += 1                          # the model already gave up here: do not ask again
            self.gave_up = True
            if nav.trace:
                nav.trace.log("llm-skip", llm_for=self.kind, goal=self.route, reason="gave up on this screen before")
            return None
        blk = g.check_blocker(w)
        if blk:
            g.blocker = g.off_reason = blk          # the guide stops for this app
            g.write({"t": time.strftime("%H:%M:%S"), "path": getattr(g.r, "cur_path", None), "kind": self.kind,
                     "goal_route": self.route, "page": w["screen"], "why": why, "outcome": f"blocker: {blk}"})
            if nav.trace:
                nav.trace.log("llm-blocker", reason=blk)
            return None
        goal = self.goal if self.goal is not None else g.goto_goal(self.route)
        dec, els, rec = self._replay(w, sig)
        if dec is None:
            self.used += 1                          # a replayed answer costs no call: it does not use the budget
            dec, els, rec = g.ask(w, why, goal, self)
        else:
            self.replays += 1
        page = w["screen"]
        if nav.trace:
            nav.trace.log("llm", llm_for=self.kind, goal=self.route, why=why, decision=dec.model_dump() if dec else None,
                          error=rec.get("error"), latency=rec.get("latency_s"), usage=rec.get("usage"))
        if dec is None:
            g.write(rec)
            self.gave_up = rec.get("error") in ("refusal",) or g.off_reason is not None
            return None
        rec["decision"] = g.logged(dec)
        act = dec.action
        g.actions[act] = g.actions.get(act, 0) + 1
        if rec.get("replayed"):
            g.count(self.kind, replays=1)
        self.answers.append(f"{act}{'' if dec.index < 0 else ' [' + str(dec.index) + ']'} {clip(g.mask(dec.text), 20)} ({clip(dec.reason, 50)})")
        self.prev_keys = {nav.key_of(m, w["nodes"]) for m in els}
        from .navigator import SETTLE, node_label, ui_signature
        nav._nodes = w["nodes"]
        n = els[dec.index] if 0 <= dec.index < len(els) else None
        try:
            if act == "GIVE_UP":
                self.gave_up = True
                g.gave_up(w, self.route)
                g.count(self.kind, gave_up=1)
                rec["outcome"] = "gave up"
                return None
            if act == "AT_GOAL":
                ok, how = g.check_at_goal(w, self.route) if self.kind == "goto" else (False, "not a goto")
                g.at_goal["accepted" if ok else "rejected"] += 1
                rec["outcome"] = {"at_goal": ok, "check": how}
                if ok:
                    nav.accept_at(w, self.route)
                    g.note(page, "[llm] at goal", self.route, res=f"accepted as {short_route(self.route)}")
                else:
                    g.note(page, "[llm] at goal", None, res=f"rejected: {how}")
                return w
            if act in ("CLICK", "LONG_CLICK", "TYPE") and n is None:
                rec["outcome"] = f"invalid index {dec.index} ({len(els)} elements)"
                g.errors += 1
                return None
            lab = (node_label(n) or nav._child_label(n, w["nodes"])) if n is not None else ""
            why2 = f"llm: {clip(dec.reason, 80)}"
            g.now = {"kind": self.kind, "call": g.calls, "goal": self.route,
                     "action": f"{act} {clip(lab, 30)}".strip()}       # a target that runs now is the guide's doing
            w2 = g.do(w, n, act, dec.text, why2)
            g.r.cur_screen = w2["screen"]
            changed = w2["screen"] != page or ui_signature(w2["nodes"], g.r.app.pkg) != ui_signature(w["nodes"], g.r.app.pkg)
            left = not w2["foreground"]
            rec["outcome"] = {"page": w2["screen"], "changed": changed, "left_app": left}
            g.count(self.kind, steps=1, changed=int(changed))
            res = "app closed (the action left the app)" if left else (None if changed else "nothing changed")
            g.note(page, f"[llm] {act.lower()}" + (f' "{clip(lab, 30)}"' if lab else "") + (f' text "{clip(g.mask(dec.text), 20)}"' if act == "TYPE" else ""),
                   w2["screen"] if changed else page, res=res)
            if getattr(dec, "then", None) and not left and act in ("CLICK", "LONG_CLICK", "TYPE", "SWIPE_LEFT", "SWIPE_RIGHT",
                                                                    "SCROLL_DOWN", "SCROLL_UP"):
                w2, more = g.follow(w, w2, els, dec, why2)      # the rest of a one-screen answer (a form)
                rec["outcome"]["then"] = more
                g.count(self.kind, steps=sum(1 for x in more if not x.get("skipped")))
                g.r.cur_screen = w2["screen"]
            if act == "BACK" and page in self.entered:
                self.forget(page)                   # leaving a form it opened: that detour was no good
            self._remember(w, sig, dec, lab, good=changed and not left and act not in ("WAIT", "TYPE"))
            if w2["foreground"] and w2["screen"] != page:
                self.entered.add(w2["screen"])      # pages the guide itself opened (no walls cached there)
                self.came_from[w2["screen"]] = [(sig, self.route)] + ([(sig, "*")] if w.get("source") == "signature" else [])
            if act == "CLICK" and n is not None and w2["foreground"] and w2["screen"] != page:
                rid = n.get("resource-id", "")
                nav.learn(page, {"key": nav.key_of(n, w["nodes"]), "rid": rid if (rid and not rid.startswith("cd-")) else None,
                                 "label": lab, "bounds": n["bounds"], "how": "click"}, w2["screen"])
            return w2
        except Exception as e:
            if type(e).__name__ == "Reached":
                g.hits += 1
                rec["outcome"] = "target hit"
            raise
        finally:
            rec.setdefault("outcome", "interrupted")
            g.write(rec)


class PageSession:
    """v9: ONE guided session for all targets of an entered page that did not run after the driver's routine,
    exploration and triggers. The model sees the targets once (cached block), then per call the screen and what
    its last action changed: the page, and how far each target's static call chain ran (hook probes)."""

    kind = "page"
    WAIT_KIND = {"composition": "runs when its part of the page is shown",
                 "lambda": "runs in a callback (after a UI event or a result)",
                 "effect": "runs in a side effect when a state changes",
                 "ui-event-unresolved": "runs on a UI event static analysis could not tie to a widget"}

    def __init__(self, guide: Guide, screen: str, items: list[dict], chain, reached, home, t_visit: float, budget: int):
        self.g, self.screen, self.route = guide, screen, screen
        self.chain_fn, self.reached_fn, self.home = chain, reached, home
        self.t_visit, self.budget, self.used = t_visit, budget, 0
        self.prev_keys: set[str] = set()
        self.answers: list[str] = []
        self.targets = self._targets(items)
        self.block = self._block()
        self.depth = {t["n"]: self._depth(t) for t in self.targets}
        self.last: str | None = None
        self.info = {"targets": len(self.targets), "calls": 0, "steps": 0, "hits": [], "progress_steps": 0,
                     "changed_steps": 0, "ended": None}

    # ------------------------------------------------------------ what the targets are, in words
    def _targets(self, items: list[dict], cap: int = 12) -> list[dict]:
        by: dict[int, list[dict]] = {}
        for it in items:
            by.setdefault(it["i"], []).append(it)
        out = []
        for i, its in by.items():
            its.sort(key=lambda it: (it["p"].get("dyn_cost") or 0, it["p"].get("rank") or 0))
            out.append({"i": i, "t": its[0]["t"], "items": its, "name": sem_name(its[0]["t"])})
        # targets with a readable name first (they say most), then the cheapest paths
        out.sort(key=lambda t: (t["name"] is None, t["items"][0]["p"].get("dyn_cost") or 0))
        out = out[:cap]
        for n, t in enumerate(out, 1):
            t["n"] = n
        return out

    def _trigger(self, p: dict) -> str:
        g = self.g
        st = (p.get("_steps") or [{}])[-1]
        acts = st.get("actions") or p.get("actions") or [{}]
        a = acts[-1]
        ges = (a.get("gesture") or "wait").lower()
        if ges in ("wait", "resume", "launch"):
            return self.WAIT_KIND.get(inputs.trigger_kind(p) or "", "runs while the page is shown")
        alts = inputs.alternatives(g.r.app, a) if a else []
        texts = sorted({t for al in alts for t in al.get("texts") or [] if t and not JUNK_TEXT.search(t)})[:3]
        w = a.get("widget") or a.get("container")
        w = w if w and re.match(r"^[A-Z][A-Za-z]{3,}$", str(w)) else None      # `Lcu;->N` is not a name
        s = f"{ges} " + (f"the {w}" if w else ("the list" if ges == "scroll" else "a widget"))
        if texts:
            s += " labelled " + " / ".join(f'"{clip(t, 28)}"' for t in texts)
        return s

    def _describe(self, t: dict) -> str:
        g = self.g
        p = t["items"][0]["p"]
        parts = [self._trigger(p)]
        needs, rel, last = [], [], []
        for it in t["items"][:2]:
            for b in it["p"].get("blockers") or []:
                if not b.get("blocking", True) or b.get("resolve") == "wait":
                    continue
                s = guard_text(b)
                if s and (b.get("controls") == "target" or "target" in str(b.get("stage"))) and s not in last:
                    last.append(s)                 # the condition right in front of the target
                if s and s not in needs:
                    needs.append(s)
                for e in b.get("enabled_by") or []:
                    for al in inputs.alternatives(g.r.app, {"component_id": e.get("component_id")}) or []:
                        for x in al.get("texts") or []:
                            if x and not JUNK_TEXT.search(x) and x not in rel:
                                rel.append(x)
        shows = []
        for it in t["items"][:3]:
            for x in it["p"].get("texts") or []:               # static 16: texts the code on the way shows
                if x not in shows:
                    shows.append(x)
        if shows:
            parts.append("SHOWS: " + ", ".join(f'"{clip(x, 28)}"' for x in shows[:5]))
        if needs:
            needs = [x + "!" for x in last] + [x for x in needs if x not in last]
            parts.append("NEEDS: " + ", ".join(needs[:4]))
        if rel:
            parts.append("widgets that may enable it: " + ", ".join(f'"{clip(x, 24)}"' for x in rel[:4]))
        hints = []
        for sgn in inputs.chain_sigs(p)[1:10]:
            h = sem_name(sgn)
            if h and h != t["name"] and h not in hints:
                hints.append(h)
        if hints:
            parts.append("hints: " + ", ".join(hints[:4]))
        return "; ".join(parts)

    def _block(self) -> str:
        scr = "the app's main screen" if self.screen == inputs.SHELL or self.screen.startswith("<") else f"page {short_route(self.screen)}"
        lines = [f"TASK: PAGE. {scr[0].upper() + scr[1:]} is open. The driver's own taps, scrolls and exploration did not "
                 f"run these TARGETS:"]
        same: dict[str, list[dict]] = {}
        for t in self.targets:
            same.setdefault(self._describe(t), []).append(t)
        for desc, ts in same.items():
            names = []
            for t in ts:
                pk = sem_pkg(t["t"])
                names.append(f"#{t['n']} " + ((t["name"] + (f" ({pk})" if pk else "")) if t["name"] else "app code"))
            lines.append("  " + ", ".join(names) + ": " + desc)
        return "\n".join(lines)

    def _depth(self, t: dict) -> tuple[int, int]:
        """Best (units that ran, chain length) over the target's paths, from the visit's probes."""
        best = (0, 0)
        for it in t["items"][:4]:
            try:
                c = self.chain_fn(it)
            except Exception:
                c = None
            if not c or not c.get("length"):
                continue
            k = c.get("deepest_hit_index")
            ran = c["length"] - k if k is not None else 0
            if best[1] == 0 or ran / c["length"] > best[0] / best[1]:
                best = (ran, c["length"])
        return best

    # ------------------------------------------------------------ one call
    def step(self, w: dict, open_t: list[dict]) -> bool | None:
        """Ask, perform. True = something changed or advanced, False = no effect, None = stop."""
        g, nav = self.g, self.g.nav
        from .navigator import node_label, ui_signature
        els, lines, texts = g.elements(w["nodes"], self.prev_keys)
        here = w.get("screen")
        known = w.get("source") not in ("signature", "outside", None)
        now = f"NOW: {short_route(here) if known else 'unknown page'}" + ("" if g.nav.on(w, self.screen) else " (not the target page)")
        hist = []
        for h in g.recent[-6:]:
            res = f" -> {h['res']}" if h.get("res") else ("" if h.get("to") is None else
                                                          (" -> same page" if h["to"] == h.get("page") else f" -> {short_route(h['to'])}"))
            hist.append(f"  on {short_route(h.get('page'))}: {h['what']}{res}")
        chain = ", ".join(f"#{t['n']} {self.depth[t['n']][0]}/{self.depth[t['n']][1]}" for t in open_t if self.depth[t["n"]][1])
        parts = [now, "ELEMENTS:", *(lines or ["  (none - nothing interactable from the app)"])]
        if texts:
            parts.append("TEXTS: " + " | ".join(texts[:18]))
        if self.last:
            parts.append("RESULT of your last action: " + self.last)
        parts.append("OPEN: " + " ".join(f"#{t['n']}" for t in open_t) + (f"; call chains so far: {chain}" if chain else "")
                     + f"; {self.budget - self.used} call(s) left")
        if hist:
            parts += ["HISTORY (oldest first):", *hist]
        if self.answers:
            parts.append("YOUR EARLIER ANSWERS: " + "; ".join(self.answers[-5:]))
        user = "\n".join(parts)
        content: list[dict] = [{"type": "text", "text": self.block, "cache_control": {"type": "ephemeral"}}]
        shot = g.add_shot(content, els, w)
        content.append({"type": "text", "text": user})
        rec = {"t": time.strftime("%H:%M:%S"), "path": getattr(g.r, "cur_path", None), "kind": "page", "goal_route": self.screen,
               "page": here, "why": "targets of the open page did not run", "prompt": user, "elements": len(els),
               "screenshot": shot, "open_targets": [t["t"] for t in open_t]}
        if self.used == 0:
            rec["targets_block"] = self.block
        self.used += 1
        self.info["calls"] += 1
        dec = g._call(content, rec)
        if nav.trace:
            nav.trace.log("llm", llm_for="page", goal=self.screen, decision=g.logged(dec) if dec else None, error=rec.get("error"),
                          latency=rec.get("latency_s"), usage=rec.get("usage"))
        if dec is None:
            g.write(rec)
            return None
        rec["decision"] = g.logged(dec)
        act = dec.action
        g.actions[act] = g.actions.get(act, 0) + 1
        self.answers.append(f"{act}{'' if dec.index < 0 else ' [' + str(dec.index) + ']'} {clip(g.mask(dec.text), 16)} ({clip(dec.reason, 40)})")
        self.prev_keys = {nav.key_of(m, w["nodes"]) for m in els}
        n = els[dec.index] if 0 <= dec.index < len(els) else None
        try:
            if act == "GIVE_UP":
                g.count("page", gave_up=1)
                rec["outcome"] = "gave up"
                self.info["ended"] = "the model gave up: " + clip(dec.reason, 80)
                return None
            if act == "AT_GOAL" or (act in ("CLICK", "LONG_CLICK", "TYPE") and n is None):
                rec["outcome"] = "invalid answer for a page task" if act == "AT_GOAL" else f"invalid index {dec.index} ({len(els)} elements)"
                g.errors += 1
                self.last = rec["outcome"] + "; pick an ELEMENTS index or GIVE_UP"
                return False
            lab = (node_label(n) or nav._child_label(n, w["nodes"])) if n is not None else ""
            why2 = f"llm: {clip(dec.reason, 80)}"
            tsig = next((t["t"] for t in self.targets if t["n"] == dec.target), None)
            g.now = {"kind": "page", "call": g.calls, "goal": self.screen, "action": f"{act} {clip(lab, 30)}".strip(), "aimed_at": tsig}
            was = {t["n"] for t in self.targets if self.reached_fn(t["i"])}
            w2 = g.do(w, n, act, dec.text, why2)
            more = []
            if dec.then and w2["foreground"] and act in ("CLICK", "LONG_CLICK", "TYPE", "SWIPE_LEFT", "SWIPE_RIGHT",
                                                         "SCROLL_DOWN", "SCROLL_UP"):
                w2, more = g.follow(w, w2, els, dec, why2)
            g.r.wait_hit(0.8)                      # a hook message may still be on its way
            g.r.cur_screen = w2["screen"]
            changed = w2["screen"] != here or ui_signature(w2["nodes"], g.r.app.pkg) != ui_signature(w["nodes"], g.r.app.pkg)
            left = not w2["foreground"]
            hits = [t for t in self.targets if t["n"] not in was and self.reached_fn(t["i"])]
            moved = []
            for t in self.targets:
                if self.reached_fn(t["i"]):
                    continue
                d = self._depth(t)
                if d[1] and d[0] > self.depth[t["n"]][0]:
                    moved.append(f"#{t['n']} call chain {self.depth[t['n']][0]}/{d[1]} -> {d[0]}/{d[1]}")
                self.depth[t["n"]] = d
            progress = bool(hits or moved)
            steps = 1 + sum(1 for x in more if not x.get("skipped"))
            self.info["steps"] += steps
            self.info["progress_steps"] += int(progress)
            self.info["changed_steps"] += int(changed)
            self.info["hits"] += [t["t"] for t in hits]
            g.count("page", steps=steps, changed=int(changed), progress=int(progress))
            what = "app closed (the action left the app)" if left else \
                (f"now on {short_route(w2['screen'])}" if w2["screen"] != here else ("the screen changed" if changed else "nothing visible changed"))
            self.last = what + ("; " + "; ".join(f"#{t['n']} RAN" for t in hits) if hits else "") \
                + ("; " + "; ".join(moved) if moved else ("" if hits else "; no call chain advanced"))
            rec["outcome"] = {"page": w2["screen"], "changed": changed, "left_app": left, "then": more, "progress": progress,
                              "hits": [t["t"] for t in hits], "chain_advanced": moved}
            g.note(here, f"[llm] {act.lower()}" + (f' "{clip(lab, 30)}"' if lab else "")
                   + (f' text "{clip(g.mask(dec.text), 20)}"' if act == "TYPE" else ""), w2["screen"] if changed else here,
                   res=("app closed (the action left the app)" if left else None if changed else "nothing changed"))
            return progress or changed
        finally:
            rec.setdefault("outcome", "interrupted")
            g.write(rec)

    # ------------------------------------------------------------ the session
    def run(self, deadline: float) -> dict:
        g, nav, r = self.g, self.g.nav, self.g.r
        idle = 0
        try:
            while self.used < self.budget and g.available():
                if time.time() > deadline - 10:
                    self.info["ended"] = "visit time"
                    break
                open_t = [t for t in self.targets if not self.reached_fn(t["i"])]
                if not open_t:
                    self.info["ended"] = "every target ran"
                    break
                w = nav.where(label="llm_page")
                if not w["foreground"]:
                    g.note(None, "the app was not in the foreground", res="app relaunched, page reopened")
                    w = self.home()
                    if not w.get("foreground"):
                        self.info["ended"] = "app not in the foreground"
                        break
                blk = g.check_blocker(w)
                if blk:
                    g.blocker = g.off_reason = blk
                    self.info["ended"] = "blocker: " + blk
                    break
                res = self.step(w, open_t)
                if res is None:
                    self.info["ended"] = self.info["ended"] or "no answer"
                    break
                idle = 0 if res else idle + 1
                if idle >= 3:
                    self.info["ended"] = "3 answers in a row without effect"
                    break
            else:
                self.info["ended"] = "call budget"
        finally:
            g.now = None
        self.info["open_after"] = sum(1 for t in self.targets if not self.reached_fn(t["i"]))
        return self.info
