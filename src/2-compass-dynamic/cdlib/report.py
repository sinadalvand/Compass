"""Per-app outputs (results.csv, metrics.json, dyn-instr.json, ANALYSIS.md) and group aggregation.
Every number comes from <stem>-progress.jsonl (one line per finished target) + run-meta.json."""
from __future__ import annotations

import copy
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from . import inputs

FIELDS = ["tidx", "target", "original", "path", "rank", "dyn_cost", "path_type", "origin", "trigger_id", "trigger_kind",
          "screens", "pages", "caller_kind", "blocker_set_id", "unresolved_blockers", "mode", "visit", "status",
          "reached_mode", "failed_step", "reason", "phase", "hit_after", "seconds"]


def reason_class(r: str | None) -> str:
    if not r:
        return ""
    for k, pat in [("app-crash", r"^app died"), ("wall", r"^input page"), ("entry-guard", r"^entry-guard"), ("same-blocker-set", r"same blocker set"),
                   ("page-not-reached", r"^page .* not reached"), ("container-not-found", r"container not found"),
                   ("gesture-no-hit", r"^trigger (back|resume|scroll|pull_refresh|input_text) performed"), ("left-page", r"^left page"), ("widget-not-found", r"widget not found"),
                   ("widget-disabled", r"disabled"), ("explored-no-hit", r"explored"),
                   ("shown-no-hit", r"page shown"), ("acted-no-hit", r"trigger widget acted"),
                   ("stimuli-no-hit", r"generic stimuli"), ("budget", r"budget"), ("acted-no-hit", r"trigger performed")]:
        if re.search(pat, r):
            return k
    return "error: " + r.split(":")[0][:40]


def pct(a, b):
    return round(100.0 * a / b, 1) if b else None


def load_progress(out: Path, stem: str) -> list[dict]:
    p = out / f"{stem}-progress.jsonl"
    if not p.exists():
        return []
    by = {}
    for line in p.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            by[r["target"]] = r
    return sorted(by.values(), key=lambda r: r["tidx"])


def app_report(app: inputs.App) -> dict:
    out, stem = app.out_dir, app.stem
    mp = None
    if app.mapping:
        from .mapping import Mapping
        mp = Mapping(app.mapping)
    orig = (lambda t: mp.method(t)) if mp else (lambda t: "")
    prog = load_progress(out, stem)
    meta_p = out / f"{stem}-run-meta.json"
    meta = json.loads(meta_p.read_text()) if meta_p.exists() else {}
    ghits = meta.get("global_hits", {})
    rows = []
    dyn = copy.deepcopy(app.instr)                 # v8 document; dynamic blocks go into targets[t] / paths[i]
    tried_by_type, reached_by_type = Counter(), Counter()
    tried_by_kind, reached_by_kind = Counter(), Counter()
    tried_by_depth, reached_by_depth = Counter(), Counter()
    reasons, fail_steps, ranks = Counter(), Counter(), Counter()
    st = Counter()
    for r in prog:
        t = r["target"]
        status = r["status"]
        if status == "not-reached" and t in ghits:
            status = "opportunistic"
        if status == "reached" and r.get("reached_mode") == "opportunistic":
            status = "opportunistic"
        st[status] += 1
        dt = dyn["targets"][t]
        dt["dynamic"] = {"status": status, "by_path": r.get("by_path"), "seconds": r.get("seconds"),
                         "why_unhookable": r.get("why_unhookable")}
        done = {p["path"]: p for p in r.get("paths", [])}
        if r.get("by_path"):
            ranks[app.paths[t][r["by_path"]].get("rank", -1)] += 1
        for pname, p in app.paths[t].items():
            pr = done.get(pname)
            ptype = p.get("path_type")
            kind = inputs.trigger_kind(p)
            depth = (p.get("length") or {}).get("screens")
            dp = dt["paths"][p["_index"]]
            row = {"tidx": r["tidx"], "target": t, "original": orig(t), "path": pname, "rank": p.get("rank"),
                   "dyn_cost": p.get("dyn_cost"), "path_type": ptype, "origin": p.get("origin"),
                   "trigger_id": p.get("trigger_id"), "trigger_kind": kind, "screens": depth,
                   "pages": " > ".join(s["screen"] for s in p.get("_steps") or [])}
            if pr:
                row.update(status=pr["status"], failed_step=pr.get("failed_step"), reason=pr.get("reason"),
                           phase=pr.get("phase"), hit_after=pr.get("hit_after"), seconds=pr.get("seconds"),
                           caller_kind=pr.get("caller_kind"), blocker_set_id=pr.get("blocker_set_id"),
                           unresolved_blockers=pr.get("unresolved_blockers"), mode=pr.get("mode"), visit=pr.get("visit"),
                           reached_mode=pr.get("reached_mode"))
                tried_by_type[ptype] += 1
                tried_by_kind[kind] += 1
                tried_by_depth[depth] += 1
                if pr["status"] in ("skipped",):
                    tried_by_type[ptype] -= 1; tried_by_kind[kind] -= 1; tried_by_depth[depth] -= 1
                    reasons["skipped (same blocker set)"] += 1
                elif pr["status"] == "reached":
                    reached_by_type[ptype] += 1
                    reached_by_kind[kind] += 1
                    reached_by_depth[depth] += 1
                else:
                    reasons[reason_class(pr.get("reason")) or pr["status"]] += 1
                    if pr.get("failed_step") is not None:
                        fail_steps[pr["failed_step"]] += 1
                dp["dynamic"] = {k: pr.get(k) for k in ("status", "failed_step", "reason", "phase", "hit_after",
                                                        "seconds", "chain", "steps", "mode", "visit", "reached_mode",
                                                        "caller_kind")}
            elif not inputs.is_ui_path(p):
                row["status"] = "out of scope (no compose component)"
                dp["dynamic"] = {"status": row["status"]}
                rows.append(row)
                continue
            else:
                row["status"] = {"unhookable": "not-tried (unhookable)", "app-broken": "not-tried (app broken)"}.get(
                    r["status"], "not-tried")
                dp["dynamic"] = {"status": row["status"]}
            rows.append(row)
    ui_idx = set(inputs.ui_targets(app))
    names = list(app.paths)
    by_t = {r["target"]: r for r in prog}
    ui_list = []
    for i in sorted(ui_idx):
        t = names[i]
        r = by_t.get(t)
        best = None
        if r:
            for p in r.get("paths", []):
                c = (p.get("chain") or {}).get("deepest_hit_index")
                if c is not None and (best is None or c < best[0]):
                    best = (c, (p.get("chain") or {}).get("length"), p["path"])
        ui_list.append({"tidx": i, "target": t, "original": orig(t), "status": (r or {}).get("status", "not run"),
                        "reached_mode": (r or {}).get("reached_mode") or ("confirmed" if (r or {}).get("status") == "reached" else None),
                        "by_path": (r or {}).get("by_path"),
                        "phase": next((p.get("phase") for p in (r or {}).get("paths", []) if p["path"] == (r or {}).get("by_path")), None),
                        "paths_tried": len((r or {}).get("paths", [])), "ui_paths": len(inputs.ui_paths(app.paths[t])),
                        "closest_chain_hit": f"{best[0]} of {best[1]} ({best[2]})" if best else None,
                        "last_reason": next((p.get("reason") for p in reversed((r or {}).get("paths", [])) if p.get("reason")), None)})
    ui_reached = sum(1 for u in ui_list if u["status"] == "reached")
    ui_confirmed = sum(1 for u in ui_list if u["status"] == "reached" and u["reached_mode"] == "confirmed")
    visits = meta.get("visits") or []
    ui_hookable = sum(1 for u in ui_list if u["status"] not in ("unhookable",))
    n_targets = len(app.paths)
    with_paths = sum(1 for v in app.paths.values() if v)
    n_paths = sum(len(v) for v in app.paths.values())
    hookable = sum(1 for r in prog if r["hookable"])
    reached = st["reached"]
    tried = sum(tried_by_type.values())
    m = {
        "ui_targets": len(ui_list), "ui_targets_hookable": ui_hookable, "ui_targets_reached": ui_reached,
        "ui_reach_rate": pct(ui_reached, len(ui_list)), "ui_reach_rate_of_hookable": pct(ui_reached, ui_hookable),
        "ui_targets_reached_confirmed": ui_confirmed, "ui_targets_reached_opportunistic": ui_reached - ui_confirmed,
        "ui_reach_rate_confirmed": pct(ui_confirmed, len(ui_list)),
        "ui_targets_wall": sum(1 for u in ui_list if u["status"] == "wall"),
        "ui_targets_entry_guard": sum(1 for u in ui_list if u["status"] == "entry-guard"),
        "scheduler": meta.get("scheduler") or "target",
        "screens_needed": len({p["_steps"][-1]["screen"] for t in names for p in inputs.ui_paths(app.paths[t]).values()}),
        "screens_visited": sum(1 for v in visits if v.get("arrived")), "screen_visits": len(visits),
        "walls": meta.get("walls"), "first_hop_fail": meta.get("first_hop_fail"),
        "license_blocked": meta.get("license_blocked"), "install_error": meta.get("install_error"), "hooks_deferred": meta.get("hooks_deferred"),
        "probes_off": meta.get("probes_off"), "tagging_off": meta.get("tagging_off"),
        "ui_targets_not_tried_budget": sum(1 for u in ui_list if u["status"].startswith("not-tried") or u["status"] == "not run"),
        "static_instr": str(app.instr_path.relative_to(inputs.ROOT)), "instr_tool_version": app.instr.get("tool_version"),
        "app": app.label, "stem": app.stem, "set": app.set, "mode": app.mode, "package": app.pkg,
        "complete": len(prog) >= len(ui_idx),
        "targets": n_targets, "targets_with_paths": with_paths, "targets_done": len(prog),
        "targets_hookable": hookable, "targets_unhookable": st["unhookable"], "app_broken": bool(meta.get("app_broken")),
        "targets_reached": reached, "targets_opportunistic": st["opportunistic"], "targets_not_reached": st["not-reached"],
        "reach_rate_of_targets_with_paths": pct(reached, with_paths),
        "reach_rate_of_hookable": pct(reached, hookable),
        "reach_rate_incl_opportunistic": pct(reached + st["opportunistic"], with_paths),
        "paths": n_paths, "paths_tried": tried, "paths_reached": sum(reached_by_type.values()),
        "paths_not_tried": n_paths - tried,
        "path_precision_of_tried": pct(sum(reached_by_type.values()), tried),
        "by_path_type": {k: {"tried": tried_by_type[k], "reached": reached_by_type[k], "rate": pct(reached_by_type[k], tried_by_type[k])} for k in sorted(tried_by_type, key=str)},
        "by_trigger_kind": {k: {"tried": tried_by_kind[k], "reached": reached_by_kind[k], "rate": pct(reached_by_kind[k], tried_by_kind[k])} for k in sorted(tried_by_kind, key=str)},
        "by_screens": {str(k): {"tried": tried_by_depth[k], "reached": reached_by_depth[k], "rate": pct(reached_by_depth[k], tried_by_depth[k])} for k in sorted(tried_by_depth, key=lambda x: (x is None, x))},
        "reaching_path_rank": {str(k): v for k, v in sorted(ranks.items())},
        "fail_reasons": dict(reasons.most_common()), "failed_at_step": {str(k): v for k, v in sorted(fail_steps.items())},
        "seconds": meta.get("seconds"), "baseline": meta.get("baseline"), "crashes": meta.get("crashes"),
        "spawns": meta.get("spawns"), "relaunches": meta.get("relaunches"), "serial": meta.get("serial"),
        "hooks": meta.get("hooks"), "step_ledger": meta.get("step_ledger"), "steps_kb": meta.get("steps_kb"),
    }
    out.mkdir(parents=True, exist_ok=True)
    with open(out / f"{stem}-results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    (out / f"{stem}-metrics.json").write_text(json.dumps(m, indent=1))
    (out / f"{stem}-dyn-instr.json").write_text(json.dumps(dyn, indent=1, ensure_ascii=False))
    for r in prog:
        r["original"] = orig(r["target"])
    m["ui_target_list"] = ui_list
    (out / f"{stem}-metrics.json").write_text(json.dumps(m, indent=1))
    (out / "ANALYSIS.md").write_text(analysis_md(app, m, prog, meta))
    return m


def _table(d: dict, head: str) -> str:
    s = f"| {head} | tried | reached | rate % |\n|---|---|---|---|\n"
    for k, v in d.items():
        s += f"| {k} | {v['tried']} | {v['reached']} | {v['rate']} |\n"
    return s


def analysis_md(app, m, prog, meta) -> str:
    s = [f"# compass-dynamic — {app.pkg} ({app.stem})\n",
         f"`{app.set}/{app.mode}` · device `{m.get('serial')}` · run {meta.get('started')} → {meta.get('finished')} "
         f"({m.get('seconds')} s) · baseline launch: {m.get('baseline')}\n",
         "## UI-reachable targets (targets with a path through a Compose component)\n",
         f"**{m['ui_targets_reached']} / {m['ui_targets']} reached = {m['ui_reach_rate']} %** "
         f"(confirmed by one of its own paths: {m['ui_targets_reached_confirmed']}, opportunistic: {m['ui_targets_reached_opportunistic']}; "
         f"wall: {m['ui_targets_wall']}, entry-guard: {m['ui_targets_entry_guard']}; scheduler {m['scheduler']}, "
         f"screens visited {m['screens_visited']}/{m['screens_needed']}) "
         f"({m['ui_reach_rate_of_hookable']} % of the {m['ui_targets_hookable']} hookable; "
         f"{m['ui_targets_not_tried_budget']} not tried within the app budget)\n",
         "| # | reached? | by path (phase) | UI paths tried | closest call-chain hit (index of n, 0 = target) | last reason | target | original (mapping) |",
         "|---|---|---|---|---|---|---|---|",
         *[f"| {u['tidx']} | {('**yes** (' + (u['reached_mode'] or '') + ')') if u['status'] == 'reached' else u['status']} | {u['by_path'] or ''}{' (' + u['phase'] + ')' if u['phase'] else ''} | "
           f"{u['paths_tried']}/{u['ui_paths']} | {u['closest_chain_hit'] or ''} | {(u['last_reason'] or '')[:70]} | `{u['target'][:70]}` | {(u['original'] or '')[:90]} |"
           for u in m["ui_target_list"]],
         "",
         "## Headline (all targets of the seed)\n",
         "| metric | value |\n|---|---|",
         f"| targets (with static paths) | {m['targets']} ({m['targets_with_paths']}) |",
         f"| targets done | {m['targets_done']} |",
         f"| hookable / unhookable | {m['targets_hookable']} / {m['targets_unhookable']} |",
         f"| **reached via a static path** | **{m['targets_reached']}** ({m['reach_rate_of_targets_with_paths']} % of targets with paths, {m['reach_rate_of_hookable']} % of hookable) |",
         f"| reached only opportunistically (while running another target) | {m['targets_opportunistic']} |",
         f"| not reached | {m['targets_not_reached']} |",
         f"| paths: total / tried / reached / not tried | {m['paths']} / {m['paths_tried']} / {m['paths_reached']} / {m['paths_not_tried']} |",
         f"| precision of tried paths | {m['path_precision_of_tried']} % |",
         f"| app crashes seen by Frida / relaunches | {m['crashes']} / {m['relaunches']} |\n",
         "Paths stop at the first one that reaches the target (rank order), so *not tried* paths are mostly "
         "those after a hit or after the per-target budget.\n",
         "## By path type\n", _table(m["by_path_type"], "path type"),
         "## By trigger kind\n", _table(m["by_trigger_kind"], "trigger kind"),
         "## By number of screens\n", _table(m["by_screens"], "screens"),
         "## Why paths failed\n", "| reason | paths |\n|---|---|"]
    s += [f"| {k} | {v} |" for k, v in m["fail_reasons"].items()]
    s += ["", "## Targets\n", "| # | status | by path (phase) | paths tried | s | target | original (mapping) |\n|---|---|---|---|---|---|---|"]
    for r in prog:
        bp = r.get("by_path") or ""
        if bp:
            ph = next((p.get("phase") for p in r["paths"] if p["path"] == bp), "")
            bp += f" ({ph})"
        s.append(f"| {r['tidx']} | {r['status']} | {bp} | {len(r.get('paths', []))}/{r['n_paths']} | "
                 f"{r.get('seconds')} | `{r['target'][:90]}` | {r.get('original', '')[:110]} |")
    ev = Counter(e["event"] for e in meta.get("frida_events", []))
    s += ["", "## Frida events\n", ", ".join(f"{k}: {v}" for k, v in ev.items()) or "none", ""]
    if meta.get("step_ledger"):
        s += step_ledger_md(app, prog, meta)
    return "\n".join(s)


def aggregate(set_: str, mode: str) -> dict:
    base = inputs.DYN_OUT / set_ / mode
    rows = []
    for mp in sorted(base.glob("*/*/*-metrics.json")):
        m = json.loads(mp.read_text())
        rows.append(m)
    keys = ["package", "stem", "complete", "app_broken", "targets_with_paths", "targets_done", "targets_hookable",
            "targets_reached", "targets_opportunistic", "targets_not_reached", "reach_rate_of_targets_with_paths",
            "paths", "paths_tried", "paths_reached", "path_precision_of_tried", "seconds", "crashes"]
    base.mkdir(parents=True, exist_ok=True)
    with open(base / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    tot = defaultdict(int)
    by_type, by_kind = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])
    for m in rows:
        for k in ("targets_with_paths", "targets_done", "targets_hookable", "targets_reached", "targets_opportunistic",
                  "targets_not_reached", "paths", "paths_tried", "paths_reached"):
            tot[k] += m[k] or 0
        tot["apps_broken"] += int(bool(m["app_broken"]))
        for k, v in m["by_path_type"].items():
            by_type[k][0] += v["tried"]; by_type[k][1] += v["reached"]
        for k, v in m["by_trigger_kind"].items():
            by_kind[k][0] += v["tried"]; by_kind[k][1] += v["reached"]
    g = {"set": set_, "mode": mode, "apps": len(rows), "apps_complete": sum(bool(m["complete"]) for m in rows), **tot,
         "reach_rate_of_targets_with_paths": pct(tot["targets_reached"], tot["targets_with_paths"]),
         "reach_rate_of_done": pct(tot["targets_reached"], tot["targets_done"]),
         "reach_rate_incl_opportunistic_of_done": pct(tot["targets_reached"] + tot["targets_opportunistic"], tot["targets_done"]),
         "path_precision_of_tried": pct(tot["paths_reached"], tot["paths_tried"]),
         "by_path_type": {k: {"tried": a, "reached": b, "rate": pct(b, a)} for k, (a, b) in by_type.items()},
         "by_trigger_kind": {k: {"tried": a, "reached": b, "rate": pct(b, a)} for k, (a, b) in by_kind.items()}}
    (base / "metrics.json").write_text(json.dumps(g, indent=1))
    return g


def step_ledger_md(app, prog, meta) -> list[str]:
    """Per path: how far it got, where it failed, tries, LLM steps, pages never reached; per failing
    step: attempts, outcomes, whether anything changed between tries, a later pass and the retry."""
    import json as _j
    sl = meta["step_ledger"]
    short = lambda r: (r or "?").rsplit(".", 1)[-1][:40]
    s = ["\n## Step ledger\n",
         f"{sl.get('keys')} distinct steps (page + component), {sl.get('passed')} passed, {sl.get('failing')} failing only; "
         f"{sl.get('parked_paths')} path(s) parked, {sl.get('retried_paths')} retried, "
         f"{sl.get('reached_via_retry')} target(s) reached through a retry; ledger loaded from: {meta.get('steps_kb') or '-'}\n",
         "| target | path | status | passed up to (page) | failed at | step tries | LLM steps | never reached |",
         "|---|---|---|---|---|---|---|---|"]
    for r in prog:
        for p in r.get("paths") or []:
            pages = p.get("pages") or []
            top = p.get("passed_upto", -1)
            fk = p.get("failed_key") or ""
            s.append(f"| t{r['tidx']} | {p['path']}{' (retry of ' + p['retry_of'] + ')' if p.get('retry_of') else ''} | {p['status']} | "
                     f"{top if top is not None else '-'} ({short(pages[top]) if top is not None and 0 <= top < len(pages) else '-'}) | "
                     f"{('step ' + str(p.get('failed_step')) + ' `' + fk[-50:] + '`') if fk else '-'} | "
                     f"{p.get('step_tries') or '-'} | {p.get('llm_steps') or '-'} | "
                     f"{', '.join(short(x) for x in p.get('expected_not_reached') or []) or '-'} |")
    kb = app.out_dir / f"{app.stem}-steps.json"
    if kb.exists():
        d = _j.loads(kb.read_text())
        rows = []
        for key, att in (d.get("attempts") or {}).items():
            fails = [a for a in att if a["outcome"] != "passed"]
            if not fails:
                continue
            outs = sorted({a["outcome"] for a in fails})
            same = sum(1 for a in att if a.get("changed_vs_previous") == [])
            ps = (d.get("passes") or {}).get(key)
            rows.append((len(fails), f"| `{key[-60:]}` | {len(att)} | {len(fails)} | {', '.join(outs)} | {same} | "
                                     f"{('yes, by ' + str(ps['latest'].get('by'))) if ps else 'no'} |"))
        if rows:
            s += ["\n**Failing steps** (tries with nothing changed vs the previous try = the same situation repeated)\n",
                  "| step (page \\| component) | tries | failed | outcomes | unchanged tries | passed later? |",
                  "|---|---|---|---|---|---|"]
            s += [x for _, x in sorted(rows, key=lambda r: -r[0])]
    return s
