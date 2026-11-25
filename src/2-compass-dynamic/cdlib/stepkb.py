"""Step ledger: what happened at every step of every path, and how a step was passed.

A step is (page, component): `P|<component_id>` for an action on page P (`P|m:<hash>` when the
action has only a handler matcher, `P|t:<text>` when it has only a text), `P|@arrive` for reaching
page P, `P|<comp>|trigger` for the final action (logged only: its success is the target's own hit).

  attempts[key]  every try: target, path, step, try number, outcome, reason, what was observed
  passes[key]    how the step was passed (first + latest): the concrete actions since launch that
                 brought the app to the page (`route`), the actions on the page (`on_page`), the
                 page it led to, by which target / path, whether the LLM helped
  pending[key]   paths that failed (or were parked) at this key: retried when the key is passed

Saved as <stem>-steps.json after every path; a later run of the app loads it (`from_run`)."""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

ARRIVE = "@arrive"
OBS_FIELDS = ("screen", "identified_by", "signature", "agent_tagged", "in_dump", "found_by", "tapped", "guards", "llm_calls")


def _h(x) -> str:
    return hashlib.sha1(json.dumps(x, sort_keys=True, default=str).encode()).hexdigest()[:8]


def step_key(page: str | None, a: dict | None = None, trigger: bool = False) -> str:
    page = page or "?"
    if a is None:
        return f"{page}|{ARRIVE}"
    if a.get("component_id"):
        c = a["component_id"]
    elif a.get("match"):
        c = "m:" + _h([(m.get("class"), m.get("class_id")) for m in a["match"]])
    elif a.get("text"):
        t = a["text"] if isinstance(a["text"], str) else (a["text"] or [""])[0]
        c = "t:" + str(t)[:30]
    else:
        c = "g:" + str(a.get("gesture") or a.get("action") or "?")
    return f"{page}|{c}" + ("|trigger" if trigger else "")


def path_keys(path: dict) -> list[str]:
    """The static step keys of a path in order (arrival of each page, then its non-trigger actions)."""
    out = []
    S = path.get("_steps") or []
    for k, st in enumerate(S):
        out.append(step_key(st["screen"]))
        for ai, a in enumerate(st["actions"]):
            if not (k == len(S) - 1 and ai == len(st["actions"]) - 1):
                out.append(step_key(st["screen"], a))
    return out


def outcome_of(reason: str | None, status: str | None) -> str:
    r = (reason or "").lower()
    if status == "reached":
        return "passed"
    if status in ("timeout", "crash"):
        return status
    for needle, o in (("not reached", "page-not-reached"), ("wall", "wall"), ("entry-guard", "entry-guard"),
                      ("disabled", "disabled"), ("not found", "widget-not-found"), ("left page", "left-page"),
                      ("attempted 3 times", "no-progress"), ("target not executed", "trigger-no-hit")):
        if needle in r:
            return o
    return "failed"


class StepLedger:
    def __init__(self):
        self.attempts: dict[str, list[dict]] = {}
        self.passes: dict[str, dict] = {}
        self.pending: dict[str, list[dict]] = {}
        self.loaded_from: str | None = None

    # ------------------------------------------------------------ persistence
    def load(self, p: Path, from_run: bool = False) -> bool:
        if not p or not Path(p).exists():
            return False
        d = json.loads(Path(p).read_text())
        self.attempts = d.get("attempts") or {}
        self.passes = d.get("passes") or {}
        if from_run:                      # a previous run: its recipes are knowledge, its paths are not ours
            for v in self.passes.values():
                for r in (v.get("first"), v.get("latest")):
                    if r:
                        r["from_run"] = r.get("from_run") or str(p)
            self.pending = {}
        else:
            self.pending = d.get("pending") or {}
        self.loaded_from = str(p)
        return True

    def save(self, p: Path):
        Path(p).write_text(json.dumps({"version": 1, "saved": time.strftime("%Y-%m-%d %H:%M:%S"),
                                       "loaded_from": self.loaded_from, "attempts": self.attempts,
                                       "passes": self.passes, "pending": self.pending},
                                      indent=1, ensure_ascii=False, default=str))

    # ------------------------------------------------------------ attempts
    def last(self, key: str) -> dict | None:
        a = self.attempts.get(key)
        return a[-1] if a else None

    def diff(self, key: str, observed: dict) -> list[str] | None:
        """Fields that differ from the previous try of the same step; None = first try, [] = nothing changed."""
        prev = self.last(key)
        if prev is None:
            return None
        po = prev.get("observed") or {}
        return [f for f in OBS_FIELDS if po.get(f) != observed.get(f)]

    def record(self, key: str, target: str, path: str, step: int | None, outcome: str, reason: str | None,
               observed: dict) -> dict:
        changed = self.diff(key, observed)
        rec = {"target": target, "path": path, "step": step, "t": round(time.time(), 1),
               "try_n": len(self.attempts.get(key, [])) + 1, "outcome": outcome, "reason": reason,
               "observed": observed, "changed_vs_previous": changed}
        self.attempts.setdefault(key, []).append(rec)
        return rec

    NOT_A_STEP_FAILURE = ("passed", "timeout", "crash")   # budget / app death say nothing about the step

    def failures(self, key: str) -> int:
        return sum(1 for a in self.attempts.get(key, []) if a["outcome"] not in self.NOT_A_STEP_FAILURE)

    # ------------------------------------------------------------ passes / pending
    def mark_pass(self, key: str, recipe: dict) -> list[dict]:
        """Store how `key` was passed; returns the pending paths this pass may unblock (and clears
        them from pending: the caller queues them for a retry)."""
        recipe = dict(recipe, t=round(time.time(), 1))
        e = self.passes.setdefault(key, {"first": recipe, "latest": recipe, "n": 0})
        e["latest"] = recipe
        e["n"] += 1
        unblocked = [p for p in self.pending.pop(key, []) if (p.get("target"), p.get("path")) != recipe.get("by")]
        return [dict(p, unblocked_by=key, recipe_by=recipe.get("by")) for p in unblocked]

    def recipe(self, key: str) -> dict | None:
        e = self.passes.get(key)
        return e["latest"] if e else None

    def add_pending(self, key: str, target: str, tidx: int, path: str, parked: bool = False):
        lst = self.pending.setdefault(key, [])
        if not any(p["target"] == target and p["path"] == path for p in lst):
            lst.append({"target": target, "tidx": tidx, "path": path, "parked": parked, "t": round(time.time(), 1)})

    def blocking_key(self, path: dict, min_failures: int = 2) -> str | None:
        """The first static step of `path` that failed at least `min_failures` times and was never
        passed (a path that would very likely fail there too: parked until someone passes it)."""
        for k in path_keys(path):
            if k in self.passes:
                continue
            if self.failures(k) >= min_failures:
                return k
        return None

    def summary(self) -> dict:
        keys = set(self.attempts) | set(self.passes)
        failing = [k for k in keys if k not in self.passes and self.failures(k)]
        return {"keys": len(keys), "passed": len(self.passes), "failing": len(failing),
                "pending_paths": sum(len(v) for v in self.pending.values())}
