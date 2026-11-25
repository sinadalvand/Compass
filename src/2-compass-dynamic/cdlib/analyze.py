"""Why each UI target of a pass was NOT reached: one report per app + an index.

For every unreached UI target the attempt that got furthest is chosen (an attempt that ran its
trigger beats one that reached the final page, beats one that stopped while entering) and
classified into ONE blocker:

  APP        app-broken / not installable: nothing ran
  BUDGET     not tried within the app budget
  ENTRY      the target's screen was never reached
     entry-guard   the first page is opened only by app state (auto / graph-start) that a fresh
                   start does not have
     wall          an input form on the way
     not-found     navigation ended elsewhere: (a) the screen is never identifiable at runtime
                   (static gives no handlers / texts, or its handlers never matched a node), or
                   (b) it is identifiable but no route to it was found
     timeout       ran out of time while entering
  TRIGGER    the screen was reached, the trigger ran, the target did not execute
     widget-missing  the trigger's handler is on no node on screen (static gives match /
                     candidates; the holder is not composed: list item without data, menu,
                     dialog, other tab state, or the static match is wrong)
     guarded         the page / widget was acted on but a condition on the path was not met
                     (unresolved blockers, needs data); the call-chain probes show how far
                     execution got
     explored        lambda / unresolved trigger: the page's actions were tried, no hit
  SKIPPED    same blocker set as an already failed path of the target (D7)
  OTHER      crash / error

Static evidence (from the v8 instr): handlers + fingerprint texts of the target screen; the
trigger action's match, component (widget, text, container) and candidates. Runtime evidence:
was the screen ever identified (tag / fingerprint / route words / learned), holders found,
chain depth, the visit trace."""
from __future__ import annotations

import collections
import glob
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from . import inputs

ORDER = {"trigger": 3, "routine": 3, "entry": 1, "entry (cached)": 0}


def _attempt_rank(p: dict) -> tuple:
    st = p.get("status")
    if st == "skipped":
        return (0, 0)
    reached_page = any(s.get("screen_verified") for s in p.get("steps") or []) or bool(p.get("entry"))
    ran_trigger = p.get("mode") == "trigger" and st in ("failed", "timeout")
    return (2 if ran_trigger else 1 if reached_page else 0, -(p.get("chain") or {}).get("deepest_hit_index", 99)
            if (p.get("chain") or {}).get("deepest_hit_index") is not None else -99)


def classify(r: dict) -> tuple[str, str, dict]:
    """target progress record -> (category, sub, best path record)"""
    st = r.get("status")
    if st in ("app-broken", "not-installable"):
        return "APP", st, {}
    if str(st).startswith("not-tried") and not r.get("paths"):
        return "BUDGET", "not tried (app budget)", {}
    paths = r.get("paths") or []
    if not paths:
        return "BUDGET", "no path decided", {}
    best = max(paths, key=_attempt_rank)
    if all(p.get("status") == "skipped" for p in paths):
        return "SKIPPED", "same blocker set", best
    real = [p for p in paths if p.get("status") != "skipped"]
    best = max(real, key=_attempt_rank)
    s, reason = best.get("status"), (best.get("reason") or "")
    if s == "entry-guard":
        return "ENTRY", "entry-guard", best
    if s == "wall":
        return "ENTRY", "wall", best
    if s == "crash" or reason.startswith("app died"):
        return "OTHER", "app crash", best
    if s == "error":
        return "OTHER", "tool error", best
    if best.get("mode", "").startswith("entry"):
        if s == "timeout":
            return "ENTRY", "timeout", best
        return "ENTRY", "not-found", best
    if s == "timeout":
        return "TRIGGER", "timeout", best
    if "not reached" in reason or reason.startswith("left page"):
        return "ENTRY", "not-found", best
    if "widget not found" in reason or "container not found" in reason:
        return "TRIGGER", "widget-missing", best
    if "explored" in reason:
        return "TRIGGER", "explored", best
    return "TRIGGER", "guarded", best


def app_report(base: Path, tag: str) -> dict | None:
    mp = list(base.glob("*-metrics.json"))
    if not mp:
        return None
    m = json.loads(mp[0].read_text())
    meta = json.loads(next(base.glob("*-run-meta.json")).read_text()) if list(base.glob("*-run-meta.json")) else {}
    prog = {}
    for l in (base / f"{base.name}-progress.jsonl").read_text().splitlines() if (base / f"{base.name}-progress.jsonl").exists() else []:
        if l.strip():
            x = json.loads(l)
            prog[x["target"]] = x
    rel = Path(str(base).split("/v2/" + tag + "/", 1)[1])
    instr = inputs.STATIC_OUT / rel / f"{base.name}-instr.json"
    app = inputs.load_app(instr)
    mapping = None
    if app.mapping:
        from .mapping import Mapping
        mapping = Mapping(app.mapping)
    # runtime: routes identified in any observation of this app
    seen: collections.Counter = collections.Counter()
    for f in glob.glob(str(base / "visits" / "*" / "*" / "steps.jsonl")):
        for l in open(f):
            o = json.loads(l)
            if o.get("kind") == "observe" and o.get("source") not in ("signature", "outside", None):
                for rt in o.get("routes") or []:
                    seen[(rt, o.get("source"))] += 1
    seen_routes = {r for (r, _), _ in seen.items()}
    # every UI dump of the app: the labels it showed (offline evidence: was a page / widget on screen?)
    dumps = []
    for x in glob.glob(str(base / "visits" / "*" / "*" / "*.xml")):
        try:
            ns = [n.attrib for n in ET.parse(x).getroot().iter("node")]
        except ET.ParseError:
            continue
        labs = {(n.get("text") or n.get("content-desc") or "").strip().lower() for n in ns if n.get("package") == app.pkg}
        labs.discard("")
        tags = {n.get("resource-id") for n in ns if (n.get("resource-id") or "").startswith("cd-")}
        dumps.append((x, labs, tags))
    names = list(app.paths)
    rows = []
    cats = collections.Counter()
    for u in m.get("ui_target_list") or []:
        if u["status"] == "reached":
            continue
        t = u["target"]
        r = prog.get(t, {"status": u["status"], "paths": []})
        cat, sub, best = classify(r)
        cats[(cat, sub)] += 1
        p = app.paths[t].get(best.get("path")) if best.get("path") else next(iter(inputs.ui_paths(app.paths[t]).values()), None)
        orig_name = mapping.method(t) if mapping else ""
        ev = {"target": t, "tidx": u["tidx"], "original": orig_name, "by_design": by_design(orig_name, t), "cat": cat, "sub": sub,
              "path": best.get("path"), "reason": best.get("reason") or r.get("status"), "pages": best.get("pages"),
              "trigger_kind": best.get("trigger_kind"), "caller_kind": best.get("caller_kind"),
              "unresolved_blockers": best.get("unresolved_blockers"), "chain": best.get("chain"),
              "paths_tried": len(r.get("paths") or []), "n_paths": r.get("n_paths")}
        if p:
            scr = p["_steps"][-1]["screen"] if p.get("_steps") else p.get("screen")
            s = app.screens.get(scr) or {}
            ev["screen"] = scr
            ev["static_screen"] = {"handlers": len(s.get("handlers") or []),
                                   "texts": len((s.get("fingerprint") or {}).get("texts") or []),
                                   "inbound": s.get("inbound")}
            ev["runtime_screen_seen"] = scr in seen_routes or (scr == inputs.SHELL)
            # offline: was the screen displayed (its fingerprint texts in some dump)?
            fps = [t.lower() for t in inputs.split_text((s.get("fingerprint") or {}).get("texts")) if len(t) > 2]
            if fps:
                best_hit = max(((sum(1 for t in fps if t in labs), x) for x, labs, _ in dumps), default=(0, None))
                ev["screen_texts_on_screen"] = f"{best_hit[0]}/{len(fps)}"
                ev["screen_displayed"] = best_hit[0] >= max(1, (len(fps) + 1) // 2)
                ev["screen_dump"] = os.path.relpath(best_hit[1], base) if best_hit[1] and ev["screen_displayed"] else None
            last = p["actions"][-1] if p.get("actions") else {}
            comp = app.components.get(last.get("component_id") or "") or {}
            ctext = [t.lower() for t in inputs.split_text(comp.get("text") or last.get("text")) if len(t) > 1]
            if ctext:
                hit = next((x for x, labs, _ in dumps if all(t in labs for t in ctext)), None)
                ev["widget_text_on_screen"] = bool(hit)
                ev["widget_dump"] = os.path.relpath(hit, base) if hit else None
            ev["static_trigger"] = {"gesture": last.get("gesture"), "match": [f"{x['dotted']}#{x['class_id']}" for x in last.get("match") or []],
                                    "component": {k: comp.get(k) for k in ("widget", "text", "container", "role", "scrollable_container")
                                                  if comp.get(k)} or None,
                                    "candidates": len(last.get("candidates") or [])}
            # where navigation stopped
            stp = (best.get("steps") or [])[-1:] or [{}]
            rs = best.get("reason") or ""
            ev["stopped_on"] = stp[0].get("seen") or (rs.split("(on ")[-1].rstrip(")") if "(on " in rs else None)
            w = stp[0].get("widget") or {}
            ev["runtime_widget"] = {"by": w.get("by"), "alternatives": w.get("alternatives"), "scrolls": w.get("scrolls")} if w else None
        rows.append(ev)
    return {"app": app.pkg, "stem": app.stem, "metrics": m, "meta": meta, "rows": rows, "cats": cats,
            "seen_routes": sorted(seen_routes), "screens": app.screens, "rel": str(rel)}


BY_DESIGN = [
    (r"Api(1\d|2[0-9])Impl|Compat(Api)?(1\d|2[0-9])\b|\.Api(1\d|2[0-9])\b|Api(1\d|2[0-9])\.", "an old-API code path (the emulator is API 37)"),
    (r"RuntimeError|logException|reportIgnored|Exception\(|\.throw|composeImmediateRuntimeError|IllegalState", "an error / exception path"),
    (r"DebugMetadata|toString\(\)|\.debug|StackTraceElement", "a debug / diagnostics path"),
]


def by_design(original: str | None, target: str) -> str | None:
    import re as _re
    s = original or target
    for pat, why in BY_DESIGN:
        if _re.search(pat, s):
            return why
    return None


def explain(ev: dict) -> str:
    """One plain sentence for the blocker of one target."""
    c, s = ev["cat"], ev["sub"]
    scr = ev.get("screen")
    ss = ev.get("static_screen") or {}
    if c == "APP":
        return "the app does not run on this device (broken APK / not installable)"
    if c == "BUDGET":
        return "never tried: the app budget ran out before its screen came up"
    if c == "SKIPPED":
        return "skipped: another path of this target with the same blocker set already failed"
    if s == "entry-guard":
        return f"`{scr}` is opened only by the app's own state ({ev.get('caller_kind')}); a fresh start does not open it"
    if s == "wall":
        return f"an input form on the way to `{scr}` ({ev.get('reason')})"
    if s == "timeout" and c == "ENTRY":
        return f"ran out of time while navigating to `{scr}`"
    if s == "not-found":
        if not ss.get("handlers") and not ss.get("texts"):
            return f"`{scr}` cannot be identified at runtime: static gives it no handlers and no fingerprint texts"
        if not ev.get("runtime_screen_seen"):
            if ev.get("screen_displayed"):
                return (f"`{scr}` WAS displayed (fingerprint texts {ev.get('screen_texts_on_screen')} in `{ev.get('screen_dump')}`) "
                        f"but never identified: none of its {ss.get('handlers')} static handler(s) matched a node (agent "
                        f"matching or static handler / class-id mismatch) and the texts alone stayed below the fingerprint rule")
            if ss.get("texts"):
                return (f"`{scr}` was never displayed (its fingerprint texts {ev.get('screen_texts_on_screen')} never appeared): "
                        f"navigation did not get there (stopped on `{ev.get('stopped_on')}`)")
            return (f"`{scr}` was never identified at runtime although static gives {ss.get('handlers')} handler(s) (no texts "
                    f"to check whether it was displayed): not composed, or the static handler / class-id is not the one on screen")
        return f"`{scr}` is identifiable (seen at runtime) but no route to it was found from where the app was (stopped on `{ev.get('stopped_on')}`)"
    if s == "widget-missing":
        st = ev.get("static_trigger") or {}
        comp = st.get("component") or {}
        where = f" in a {comp.get('container') or comp.get('scrollable_container')}" if (comp.get("container") or comp.get("scrollable_container")) else ""
        if ev.get("widget_text_on_screen") is True:
            return (f"on `{scr}` the trigger widget '{comp.get('text') or ''}' WAS on screen (`{ev.get('widget_dump')}`) but "
                    f"no node was found holding its handler {st.get('match')}: agent matching failed or the static match is not "
                    f"the lambda on that node")
        if ev.get("widget_text_on_screen") is False:
            return (f"on `{scr}` the trigger widget '{comp.get('text') or ''}'{where} never appeared on screen: it is not composed "
                    f"in this state (needs data, a menu / dialog / other tab), handler {st.get('match')}")
        return (f"on `{scr}` no node holds the trigger handler {st.get('match')}{where} "
                f"({st.get('candidates')} candidate(s), component {comp.get('widget') or '-'} '{comp.get('text') or ''}'): "
                f"the widget is not composed in this state (list item without data, menu / dialog / other tab) or the static match is wrong")
    if s == "explored":
        return f"lambda / unresolved trigger on `{scr}`: the page's actions were tried, the target did not run"
    if s == "guarded":
        ch = ev.get("chain") or {}
        d = ch.get("deepest_hit_index")
        depth = f"execution got to call-chain index {d} of {ch.get('length')} (0 = target)" if d is not None else "no method of the call chain ran"
        ub = ev.get("unresolved_blockers")
        return f"`{scr}` was shown and its trigger performed, the target did not run: {depth}" + (f"; {ub} unresolved blocker(s) on the path" if ub else "")
    if s == "timeout":
        return "the trigger ran out of time"
    return ev.get("reason") or s


def write(tag: str, out_dir: Path, set_: str = "groundtruth/R8Full", mode: str = "fair") -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    bases = sorted(Path(p).parent for p in glob.glob(str(inputs.DYN_ROOT / tag / set_ / mode / "*" / "*" / "*-metrics.json")))
    index = []
    total = collections.Counter()
    total_by_design = collections.Counter()
    for b in bases:
        a = app_report(b, tag)
        if not a:
            continue
        m = a["metrics"]
        total.update(a["cats"])
        lines = [f"# {a['app']} — why targets were not reached ({tag})", "",
                 f"`{a['rel']}` · UI targets reached **{m['ui_targets_reached']} / {m['ui_targets']}** "
                 f"(confirmed {m.get('ui_targets_reached_confirmed')}, opportunistic {m.get('ui_targets_reached_opportunistic')}) · "
                 f"screens visited {m.get('screens_visited')} / {m.get('screens_needed')} · {m.get('seconds')} s", ""]
        notes = [k for k in ("hooks_deferred", "probes_off", "tagging_off", "license_blocked", "install_error") if m.get(k)]
        if a["meta"].get("app_broken"):
            notes.append("app_broken")
        if notes:
            lines += ["Run conditions: " + ", ".join(f"{k}: {m.get(k) or a['meta'].get(k)}" for k in notes), ""]
        lines += ["## Blockers", "", "| blocker | targets |", "|---|---|"]
        for (c, s), n in a["cats"].most_common():
            lines.append(f"| {c} / {s} | {n} |")
        lines += ["", "## Screens: static identity vs runtime", "",
                  "| screen | static handlers | static texts | inbound | identified at runtime |", "|---|---|---|---|---|"]
        for r, s in a["screens"].items():
            if r == inputs.ENTRY:
                continue
            lines.append(f"| `{r[-60:]}` | {len(s.get('handlers') or [])} | {len((s.get('fingerprint') or {}).get('texts') or [])} | "
                         f"{s.get('inbound')} | {'yes' if r in a['seen_routes'] else ('shell' if r == inputs.SHELL else 'no')} |")
        lines += ["", "## Unreached targets", "",
                  "| # | target (original) | blocker | why | trigger (static) | call chain | paths tried |", "|---|---|---|---|---|---|---|"]
        for ev in sorted(a["rows"], key=lambda e: (e["cat"], e["sub"], e["tidx"])):
            st = ev.get("static_trigger") or {}
            ch = ev.get("chain") or {}
            lines.append(f"| {ev['tidx']} | `{(ev['original'] or ev['target'])[:80]}` | {ev['cat']} / {ev['sub']} | {explain(ev)} | "
                         f"{ev.get('trigger_kind') or ''} {st.get('gesture') or ''} {', '.join(st.get('match') or [])[:60]} | "
                         f"{(str(ch.get('deepest_hit_index')) + '/' + str(ch.get('length'))) if ch else ''} | {ev['paths_tried']}/{ev['n_paths']} |")
        f = out_dir / f"{a['app']}.md"
        f.write_text("\n".join(lines) + "\n")
        index.append((a["app"], m["ui_targets_reached"], m["ui_targets"], dict(a["cats"]), f.name))
        total_by_design.update(ev["by_design"] for ev in a["rows"] if ev.get("by_design"))
    # index
    L = [f"# compass-dynamic {tag}: unreached UI targets by blocker", "",
         f"{len(index)} apps. Each app report lists every unreached UI target with its blocker, the static evidence "
         "(screen handlers / texts, trigger match / component / candidates) and the runtime evidence (screen identified, "
         "holders found, call-chain depth).", "", "## Blockers over all apps", "", "| blocker | targets |", "|---|---|"]
    for (c, s), n in total.most_common():
        L.append(f"| {c} / {s} | {n} |")
    L += ["", "## Likely unreachable by design (by the original method name)", "", "| kind | targets |", "|---|---|"]
    for k, n in total_by_design.most_common():
        L.append(f"| {k} | {n} |")
    L += ["", "## Apps", "", "| app | reached | top blockers | report |", "|---|---|---|---|"]
    for app, re_, ui, cats, fn in sorted(index):
        top = ", ".join(f"{c}/{s} {n}" for (c, s), n in sorted(cats.items(), key=lambda kv: -kv[1])[:3])
        L.append(f"| {app} | {re_}/{ui} | {top} | [{fn}]({fn}) |")
    (out_dir / "README.md").write_text("\n".join(L) + "\n")
    return out_dir
