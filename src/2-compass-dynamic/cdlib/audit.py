"""Tool-problem audit of finished app runs (one campaign pass = one tag).

For every app with a metrics.json under v2/<tag>/<set>/<mode>/ it reports, from run.log,
run-meta.json, results.csv and the visit traces:
  errors      Python tracebacks / `error` path verdicts / agent errors
  crashes     app processes that died (Frida `detached` with a crash), frida-agent native crashes
  baseline    the APK does not start without Frida (app-broken)
  entry       per visit: arrived or not, and why (wall, entry-guard, page not reached, timeout)
  identity    how pages were identified (tag / fingerprint / signature) and how often the
              shell was visible
  clicks      explore clicks, the share that left the page unchanged, taps that hit a nested
              clickable, dialogs pressed (ANR!), relaunches
  budget      seconds used vs the app budget, targets left `not-tried (app budget)`
`summary()` returns one dict per app; `print_table()` prints the pass overview."""
from __future__ import annotations

import csv
import glob
import json
import os
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from . import inputs

B = lambda s: tuple(map(int, re.findall(r"\d+", s)))


def _inside(p, b):
    return b[0] <= p[0] <= b[2] and b[1] <= p[1] <= b[3]


def app_audit(d: Path) -> dict:
    stem = d.name
    m = json.loads(next(d.glob("*-metrics.json")).read_text())
    meta_p = d / f"{stem}-run-meta.json"
    meta = json.loads(meta_p.read_text()) if meta_p.exists() else {}
    log = (d / "run.log").read_text(errors="ignore") if (d / "run.log").exists() else ""
    rows = list(csv.DictReader(open(d / f"{stem}-results.csv"))) if (d / f"{stem}-results.csv").exists() else []
    a = {"app": m["package"], "ui": m["ui_targets"], "reached": m["ui_targets_reached"],
         "confirmed": m.get("ui_targets_reached_confirmed"), "opportunistic": m.get("ui_targets_reached_opportunistic"),
         "rate": m["ui_reach_rate"], "seconds": m.get("seconds"), "app_broken": m.get("app_broken"),
         "not_tried_budget": m.get("ui_targets_not_tried_budget"), "walls": m.get("ui_targets_wall"),
         "entry_guards": m.get("ui_targets_entry_guard"), "screens": f"{m.get('screens_visited')}/{m.get('screens_needed')}"}
    a["tracebacks"] = log.count("Traceback")
    a["path_errors"] = Counter((r.get("reason") or "")[:60] for r in rows if r.get("status") == "error")
    ev = meta.get("frida_events") or []
    a["agent_errors"] = Counter((e.get("where") or e.get("event")) for e in ev if e["event"] in ("agent-error", "script-error", "rpc-error"))
    a["crashes"] = meta.get("crashes") or 0
    a["frida_native"] = sum(1 for r in rows if "frida" in (r.get("reason") or ""))
    a["fail_reasons"] = Counter()
    for r in rows:
        if r.get("status") not in ("reached", "out of scope (no compose component)", "not-tried", "") and not r["status"].startswith("not-tried"):
            from .report import reason_class
            a["fail_reasons"][reason_class(r.get("reason")) or r["status"]] += 1
    # visits / traces
    ident, clicks, same, nested, taps, dialogs, relaunch = Counter(), Counter(), Counter(), 0, 0, Counter(), 0
    shell_seen = 0
    entries = Counter()
    for v in meta.get("visits") or []:
        entries["arrived" if v.get("arrived") else "not arrived"] += 1
    for f in glob.glob(str(d / "visits" / "*" / "*" / "steps.jsonl")):
        rows_ = [json.loads(l) for l in open(f)]
        snap = None
        for i, r in enumerate(rows_):
            k = r["kind"]
            if k == "observe":
                ident[r.get("source")] += 1
                shell_seen += bool(r.get("shell_visible"))
                if r.get("snap"):
                    snap = r["snap"]
            elif k == "dialog":
                dialogs[str(r.get("pressed"))] += 1
            elif k == "relaunch":
                relaunch += 1
            elif k == "action":
                w = r.get("why", "")
                c = ("explore" if "explore" in w else "trigger" if w.startswith("trigger") else
                     "hop" if "hop" in w else "routine" if "routine" in w else "step" if w.startswith("step") else "other")
                clicks[c] += 1
                nxt = next((x for x in rows_[i + 1:] if x["kind"] == "observe"), None)
                if nxt is not None and c == "explore":
                    same[nxt.get("screen") == r.get("on")] += 1
                if r.get("bounds") and snap and os.path.exists(os.path.join(os.path.dirname(f), snap + ".xml")):
                    taps += 1
                    try:
                        nodes = [n.attrib for n in ET.parse(os.path.join(os.path.dirname(f), snap + ".xml")).getroot().iter("node")]
                        b, pt = B(r["bounds"]), tuple(r.get("at") or (0, 0))
                        if any(n.get("clickable") == "true" and n.get("bounds") != r["bounds"] and _inside(pt, B(n["bounds"]))
                               and B(n["bounds"])[0] >= b[0] and B(n["bounds"])[1] >= b[1] and B(n["bounds"])[2] <= b[2]
                               and B(n["bounds"])[3] <= b[3] for n in nodes):
                            nested += 1
                    except ET.ParseError:
                        pass
    a.update(entries=dict(entries), identity=dict(ident), shell_visible_obs=shell_seen, clicks=dict(clicks),
             explore_no_change=same.get(True, 0), explore_total=sum(same.values()), nested_taps=f"{nested}/{taps}",
             dialogs=dict(dialogs), relaunches=relaunch)
    return a


def summary(tag: str, set_: str = "groundtruth/R8Full", mode: str = "fair") -> list[dict]:
    root, tag = inputs.root_of(tag)               # 'llm:<tag>' = the --llm pass of that tag
    base = root / tag / set_ / mode
    out = []
    for mp in sorted(base.glob("*/*/*-metrics.json")):
        try:
            out.append(app_audit(mp.parent))
        except Exception as e:                      # an audit must not stop on one broken app
            out.append({"app": mp.parent.parent.name, "audit_error": f"{type(e).__name__}: {e}"})
    return out


def print_table(rows: list[dict]):
    for a in rows:
        if "audit_error" in a:
            print(f"{a['app']}: AUDIT ERROR {a['audit_error']}")
            continue
        print(f"{a['app'][:34]:<34} {a['reached']:>3}/{a['ui']:<3} ({a['rate']}%) conf {a['confirmed']} opp {a['opportunistic']} "
              f"| {a['seconds']}s screens {a['screens']} entries {a['entries']} budget-left {a['not_tried_budget']} "
              f"| tb {a['tracebacks']} err {sum(a['path_errors'].values())} crash {a['crashes']} broken {a['app_broken']} "
              f"| explore {a['explore_no_change']}/{a['explore_total']} unchanged, nested {a['nested_taps']}, dialogs {a['dialogs']}, "
              f"relaunch {a['relaunches']} | id {a['identity']} | walls {a['walls']} eg {a['entry_guards']}")
        if a["path_errors"]:
            print("     path errors:", dict(a["path_errors"]))
        if a["agent_errors"]:
            print("     agent errors:", dict(a["agent_errors"]))
        print("     fail:", dict(a["fail_reasons"].most_common(6)))


def compare(tags: list[str], set_: str = "groundtruth/R8Full", mode: str = "fair"):
    """Per app, side by side: UI targets reached (confirmed) per pass, plus the explore clicks and
    screens visited of the last pass. Totals at the end."""
    data = {t: {a["app"]: a for a in summary(t, set_, mode) if "audit_error" not in a} for t in tags}
    apps = sorted(set().union(*[set(d) for d in data.values()]))
    tot = {t: [0, 0, 0] for t in tags}
    print(f"{'app':<38}" + "".join(f"{t:>18}" for t in tags))
    for x in apps:
        cells = []
        for t in tags:
            a = data[t].get(x)
            if a is None:
                cells.append(f"{'-':>18}")
                continue
            tot[t][0] += a["reached"] or 0
            tot[t][1] += a["confirmed"] or 0
            tot[t][2] += a["ui"] or 0
            cells.append(f"{str(a['reached']) + '/' + str(a['ui']) + ' (c' + str(a['confirmed']) + ')':>18}")
        print(f"{x[:38]:<38}" + "".join(cells))
    print(f"{'TOTAL':<38}" + "".join(f"{str(v[0]) + '/' + str(v[2]) + ' (c' + str(v[1]) + ')':>18}" for v in tot.values()))
    return tot
