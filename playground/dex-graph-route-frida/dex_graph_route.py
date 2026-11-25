"""dex-graph-route: every route from the outermost UI to a target smali method of a Compose APK.

Given a target (a ViewModel method, a repository call, an R8-merged lambda, ...), it finds each way
the app can run it, from the app start:

  app start -> screen -> [tap widget] -> screen -> ... -> screen -> [tap widget] -> handler -> ... -> target

and writes it in the shape of GAPS' `<app>-instr.json` (`{target: {path_N: {call_sequence, path}}}`),
with extra keys per path: `target`, `trigger`, `route`, `sequence`, `graph`. See README.md.

usage: python dex_graph_route.py <app.apk> <ui-tree.json> --target 'Lcls;->name(desc)ret'
                                 [--mapping mapping.txt] [--app-prefix PKG ...]
                                 [--case ID|default ...] [--name SUBSTR]
                                 [--max-paths 200] [--variants 1] [--max-depth 22] [--out-dir output]
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
from pathlib import Path

from loguru import logger

from dgr import compose_runtime, navigation
from dgr.dex import Dex, class_id_dispatch
from dgr.handlers import Dex as HDex
from dgr.mapping import Mapping
from dgr.route import (Names, Screens, Slice, all_classes, classify, edge_pc, emit_receiver, parse_unit, role_of,
                       short, target_units, trigger_hop, unit_str, widget_step)
from dgr.screen_tree import load_strings

logger.remove()


def slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_")[:80]


# ---------------------------------------------------------------- search (no mapping needed)
def search(nav, unit: dict, a) -> dict:
    start = (unit["sig"], tuple(unit["region"]) if unit["region"] else None)
    sl = Slice(nav, start, a.max_depth, a.max_units)
    raw = sl.screen_paths(a.max_paths * 4, a.max_len)
    raw.sort(key=len)
    nodes = nav.tree["nodes"]
    kept, per_key, dropped = [], collections.Counter(), 0
    for chain in raw:
        routes = sl.term[chain[0][0]][1]
        hop = trigger_hop(chain, nodes)
        key = (tuple(routes), unit_str(hop["from"]) if hop else None,
               hop["lambda_class"] if hop else None, hop["class_id"] if hop else None)
        if per_key[key] >= a.variants:
            dropped += 1
            continue
        per_key[key] += 1
        for r in routes:
            kept.append({"chain": chain, "route": r, "hop": hop})
    kept = kept[:a.max_paths]
    return {"unit": unit, "start": start, "slice": sl, "paths": kept, "raw_paths": len(raw),
            "variants_dropped": dropped, "other": sl.other_entries(a.max_other)}


def nav_steps(nav, route: str) -> tuple[list[dict], str]:
    """App start -> route: one step per screen with the nav edge (and its chain) to the next."""
    seq, origin = nav.nav_path(route)
    steps = []
    for i, r in enumerate(seq):
        e = nav.edge(r, seq[i + 1]) if i + 1 < len(seq) else None
        chain = [(parse_unit(c["unit"]), c["via"]) for c in e["chain"]] if e else None
        steps.append({"screen": r, "edge": e, "chain": chain,
                      "hop": trigger_hop(chain, nav.tree["nodes"]) if chain else None})
    return steps, origin


# ---------------------------------------------------------------- runtime matchers (for the Frida agent)
_ID_FIELD: dict = {}


def id_field(dex, cls: str | None) -> str | None:
    """Name of the R8 class-id field a merged lambda class switches on (None: plain lambda)."""
    if not cls:
        return None
    if cls not in _ID_FIELD:
        fld = next((d[0] for m in dex.methods(cls) if (d := class_id_dispatch(m))), None)
        _ID_FIELD[cls] = fld.split("->")[1].split(" ")[0] if fld else None
    return _ID_FIELD[cls]


def matcher(dex, cls: str | None, cid) -> dict | None:
    """A live lambda object is this handler when its class is `class` and (merged class) its
    class-id field holds `class_id`."""
    if not cls:
        return None
    f = id_field(dex, cls)
    return {"class": cls, "dotted": cls[1:-1].replace("/", "."), "class_id": cid if f else None, "id_field": f}


def row_matchers(dex, rows: list) -> list[dict]:
    out = []
    for r in rows:
        lam = r.get("lambda") or {}
        for c, i in [(lam.get("class"), lam.get("class_id"))] + [(f.get("class"), f.get("class_id"))
                                                                 for f in lam.get("forwarded_by", [])]:
            m = matcher(dex, c, i)
            if m and m not in out:
                out.append(m)
    return out


# ---------------------------------------------------------------- assembly (names added here)
def content_name(nav, names: Names, route: str, u) -> dict:
    """Name of a destination's Content unit. R8 merges destination classes; their Content cases
    then map to the merge host (e.g. UserProfileEditPageDestination.Content for the language page).
    The destination label (a toString literal R8 keeps) names the real one."""
    mapped = names.unit(u).get("name")
    d = nav.by_route.get(route)
    if d is None or not d.label or not mapped:
        return {"name": mapped} if mapped else {}
    if d.label in mapped:
        return {"name": mapped}
    return {"name": f"{d.label}.Content", "mapping_name": mapped}


def screen_info(nav, names: Names, route: str, chain: list | None = None) -> dict:
    """The screen composable is the first app composable (not a content lambda) the route's own call
    chain enters after Content; the first call of Content (ui-navigation-path's guess) can be a
    library composable such as Compose Destinations' resultBackNavigator()."""
    d = nav.by_route.get(route)
    sc = next((u[0] for u, _ in (chain or [])[1:] if u[0] in nav.tree["nodes"] and u[1] is None
               and nav.tree["nodes"][u[0]].get("cls") != "LAMBDA_BODY"), None) or nav.screen_of.get(route)
    cu = (d.content["method"], tuple(d.content["region"]) if d.content.get("region") else None) \
        if d and d.content.get("method") else None
    out = {"screen": route, "destination": d.label if d else None,
           "destination_class": d.registration.get("class") if d else None,
           "content": unit_str(cu) if cu else None,
           "content_original": content_name(nav, names, route, cu).get("name") if cu else None,
           "screen_composable": sc, "screen_composable_original": names.method(sc)}
    return {k: v for k, v in out.items() if v is not None}


def action_of(nav, screens: Screens, names: Names, route: str, hop: dict | None) -> tuple[dict, list]:
    widgets = screens.widgets_for(route, hop) if hop else []
    rec = emit_receiver(nav.tree, hop) if hop else None
    kind = classify(hop, widgets, rec)
    act = {"kind": kind}
    if widgets:
        act.update(widget_step(widgets[0]))
        act["kind"] = kind
        if names.mp is not None:                  # re-name the widget path with region / call-site frames
            pn = widgets[0].get("_path_nodes", [])
            act["widget_path_original"] = [names.node(x.get("id")) or x.get("label") for x in pn]
            if pn and pn[0].get("kind") == "screen":
                act["widget_path_original"][0] = content_name(nav, names, route, parse_unit(pn[0]["id"])).get("name")
        if len(widgets) > 1:
            act["same_handler_widgets"] = len(widgets)          # e.g. responsive expanded / stacked copies
            act["alternatives"] = [widget_step(w) for w in widgets[1:4]]
    elif hop:
        act["handler"] = {"class": hop["lambda_class"], "class_id": hop["class_id"],
                          "created_in": unit_str(hop["from"]),
                          "created_in_original": names.unit(hop["from"], edge_pc(nav.B, hop["from"], hop["via"], hop["to"])).get("name"),
                          "body": unit_str(hop["to"]), "body_original": names.unit(hop["to"]).get("name")}
        act["handler"] = {k: v for k, v in act["handler"].items() if v is not None}
        if rec:
            act["received_by"] = rec | ({"original": names.method(rec["callee"])} if rec.get("callee") else {})
        if kind == "ui-event-unresolved":
            act["note"] = ("lambda handed to an app composable whose widget the screen-tree / handler analysis "
                           "did not resolve (e.g. inside a dialog content lambda); `received_by` is the composable")
    if hop:
        act["hop"] = {"from": unit_str(hop["from"]), "to": unit_str(hop["to"]), "via": hop["via"]}
        # runtime identity of the widget: the handler lambda the hop creates (works even when the
        # static widget resolution failed) + what the matched widgets hold (forwarding wrappers)
        ms = [m for m in [matcher(nav.dex, hop["lambda_class"], hop["class_id"])] if m]
        ms += [m for m in row_matchers(nav.dex, widgets) if m not in ms]
        if ms:
            act["match"] = ms
    return act, widgets


def gaps_step(route: str, act: dict) -> list[str]:
    """A GAPS run step. GAPS: [activity, view id, text]; Compose has no ids, so the widget name takes
    the id slot (the runner falls back to findViewWithText(text) when the id is not found)."""
    if act["kind"] in ("composition", "effect"):
        return [route, f"<{act['kind']}: runs when the screen is shown>"]
    w = act.get("app_widget_original") or act.get("widget_original") or act.get("app_widget") or act.get("widget")
    if not w:                                        # widget not resolved: name the receiving composable
        w = (act.get("received_by") or {}).get("original") or (act.get("handler") or {}).get("body_original")
        w = f"<{w.rsplit('.', 1)[-1] if w else act['kind']}>"
    w = w.rsplit(".", 1)[-1] if "." in w and " " not in w else w
    text = (act.get("text") or [None])[0]
    return [route, w] + ([text] if text else [])


def assemble_path(nav, screens, names, res: dict, p: dict, steps: list, origin: str, main_act: str) -> dict:
    chain, hop, route = p["chain"], p["hop"], p["route"]
    target = res["start"]
    content_units = {chain[0][0]: route}

    # route: one entry per screen, each with the action that leaves it
    rt, gpath = [], [["main activity"]] if origin == "app-start" else [["entry point", origin]]
    for i, s in enumerate(steps[:-1]):
        act, _ = action_of(nav, screens, names, s["screen"], s["hop"])
        act["navigates_to"] = steps[i + 1]["screen"]
        sink = s["edge"]["sink"] if s["edge"] else None
        if sink:
            act["navigation_sink"] = {"method": sink["method"], "pc": sink["pc"], "via": sink["via"],
                                      "original": names.unit((sink["method"], None), sink["pc"]).get("name")}
        rt.append({"step": i, **screen_info(nav, names, s["screen"], s["chain"]), "action": act,
                   "screen_handlers": row_matchers(nav.dex, screens.rows(s["screen"]))})
        gpath.append(gaps_step(s["screen"], act))
    act, widgets = action_of(nav, screens, names, route, hop)
    act["runs"] = "target"
    rt.append({"step": len(rt), **screen_info(nav, names, route, chain), "action": act,
               "screen_handlers": row_matchers(nav.dex, screens.rows(route))})
    gpath.append(gaps_step(route, act))

    # call sequence, outermost (screen content) first
    seq = []
    for k, (u, why) in enumerate(chain):
        e = {"i": k, "unit": unit_str(u), "method": u[0], "short": short(u[0]),
             "role": role_of(u, nav, target, content_units)}
        if u[1]:
            e["region"] = list(u[1])
        pc = edge_pc(nav.B, u, why, chain[k + 1][0]) if k + 1 < len(chain) else None
        if pc is not None:
            e["call_pc"] = pc
        e.update(names.unit(u, pc, target=(u == target)))
        if e["role"] == "screen-content":
            e.update(content_name(nav, names, route, u))
        if hop and u == hop["to"]:
            e["role"] = "target" if u == target else "handler"
        if k + 1 < len(chain):
            e["edge_to_next"] = why
        seq.append(e)

    # graph: app start -> screens -> widgets -> handler -> ... -> target
    gn, ge = {}, []

    def node(i, kind, label, **kw):
        gn.setdefault(i, {"id": i, "kind": kind, "label": label, **{k: v for k, v in kw.items() if v}})
        return i

    prev = node("start", "start", "app start" if origin == "app-start" else origin)
    for s, r in zip(steps, rt):
        sid = node(f"screen:{s['screen']}", "screen", s["screen"], name=r.get("screen_composable_original"))
        ge.append({"from": prev, "to": sid, "kind": "launch" if prev == "start" else "navigate"})
        a_ = r["action"]
        if a_.get("widget"):
            wid = node(f"widget:{s['screen']}:{a_.get('call', '')}:{(a_.get('text') or [''])[0]}", "widget",
                       f"{(a_.get('app_widget_original') or a_.get('app_widget') or a_.get('widget') or '').rsplit('.', 1)[-1]}"
                       + (f" '{a_['text'][0]}'" if a_.get("text") else ""),
                       name=a_.get("app_widget_original") or a_.get("widget_original"))
            ge.append({"from": sid, "to": wid, "kind": "contains"})
            prev = wid
        else:
            prev = sid
    for k, e in enumerate(seq):
        uid = node(e["unit"], e["role"], e["short"] + (f"@{e['region'][0]}-{e['region'][1]}" if e.get("region") else ""),
                   name=e.get("name"))
        if k == 0:
            ge.append({"from": f"screen:{route}", "to": uid, "kind": "content"})
        else:
            ge.append({"from": seq[k - 1]["unit"], "to": uid, "kind": seq[k - 1]["edge_to_next"]})
    if act.get("widget") and hop:
        ge.append({"from": prev, "to": unit_str(hop["to"]), "kind": act.get("event") or act["kind"]})

    tgt = {"method": target[0], "region": list(target[1]) if target[1] else None,
           "case": res["unit"]["case"], "class_ids": res["unit"]["class_ids"], **names.unit(target, target=True)}
    return {
        "call_sequence": [f"> {e['method']} <" for e in reversed(seq[:-1])],   # GAPS order: caller first
        "path": gpath,
        "target": {k: v for k, v in tgt.items() if v is not None},
        "origin": origin,
        "trigger": {"screen": route, **act},
        "route": rt,
        "sequence": seq,
        "graph": {"nodes": list(gn.values()), "edges": ge},
        "length": {"screens": len(steps), "calls": len(seq)},
    }


def render(target: str, out: dict) -> list[str]:
    lines = [f"# routes to {target}", ""]
    for pid, p in out.items():
        t = p["target"]
        lines.append(f"{pid}  target case {t.get('case')} ids={t.get('class_ids')}  = {t.get('name', '?')}")
        for r in p["route"]:
            a_ = r["action"]
            nm = f"  ({r['screen_composable_original']})" if r.get("screen_composable_original") else ""
            lines.append(f"   [{r['step']}] screen {r['screen']}{nm}")
            what = (a_.get("app_widget_original") or a_.get("app_widget") or a_.get("widget_original")
                    or a_.get("widget") or (a_.get("handler") or {}).get("body_original") or "")
            what = what.rsplit(".", 1)[-1] if "." in what and " " not in what else what
            txt = f" '{a_['text'][0]}'" if a_.get("text") else ""
            nxt = a_.get("navigates_to") or a_.get("runs")
            ev = f"/{a_['event']}" if a_.get("event") else ""
            lines.append(f"        {a_['kind']}{ev}: {what}{txt}  -> {nxt}")
        for e in p["sequence"]:
            lines.append(f"      {e['i']:>2} {e['role']:<15} {e['unit']}" + (f"  = {e['name']}" if e.get("name") else "")
                         + (f"   --{e['edge_to_next']}-->" if e.get("edge_to_next") else ""))
        lines.append("   GAPS path: " + " | ".join(" / ".join(s) for s in p["path"]))
        lines.append("")
    return lines


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk")
    ap.add_argument("ui_tree")
    ap.add_argument("--target", required=True, help="smali signature, e.g. 'Lcls;->m()Ljava/lang/Object;'")
    ap.add_argument("--mapping", help="R8 mapping.txt of the same build: original names (labels only)")
    ap.add_argument("--app-prefix", action="append", default=[], help="extra app package prefix for names")
    ap.add_argument("--case", action="append", default=[],
                    help="R8-merged target: keep only this class id (or 'default'); repeatable")
    ap.add_argument("--name", help="keep only target cases whose original name contains this (needs --mapping)")
    ap.add_argument("--max-paths", type=int, default=200, help="paths per target case")
    ap.add_argument("--variants", type=int, default=1,
                    help="call-chain variants kept per (screen, trigger); 1 = shortest only")
    ap.add_argument("--max-len", type=int, default=30, help="max units in one call chain")
    ap.add_argument("--max-depth", type=int, default=22, help="backward search depth")
    ap.add_argument("--max-units", type=int, default=20000, help="backward search size")
    ap.add_argument("--max-other", type=int, default=20, help="non-UI entry points listed per case")
    ap.add_argument("--tag", help="output file tag (default: from the target and filters)")
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()

    t0 = time.time()
    tree = json.loads(Path(a.ui_tree).read_text())
    if not tree.get("composer"):
        sys.exit("ui-tree has no Composer: not a Compose APK")
    dex = Dex(a.apk)
    nav = navigation.build(dex, tree)
    t_nav = time.time() - t0
    pkg = tree.get("package") or ""
    prefixes = [".".join(pkg.split(".")[:2]) + "."] + [p.rstrip(".") + "." for p in a.app_prefix]

    units = target_units(nav, a.target)
    if a.case:
        want = {c if c == "default" else int(c) for c in a.case}
        units = [u for u in units if u["case"] in want or set(u["class_ids"] or ()) & want]
    if a.name:
        if not a.mapping:
            sys.exit("--name needs --mapping")
        mp0 = Mapping(a.mapping, {a.target.split("->")[0]}, prefixes)
        n0 = Names(mp0, dex)
        units = [u for u in units if a.name.lower() in " ".join(
            [n0.unit((u["sig"], u["region"]), target=True).get("name") or ""]
            + n0.unit((u["sig"], u["region"]), target=True).get("inlined_frames", [])).lower()]
    if not units:
        sys.exit("no target case left after --case / --name")

    hdex = HDex.from_analysis(dex.apk, dex.dx, dex.by_class)
    screens = Screens(nav, hdex, load_strings(a.apk))
    results = [search(nav, u, a) for u in units]

    # every screen any path touches: build its widget handlers now (their classes go to the mapping)
    route_steps = {}
    for res in results:
        for p in res["paths"]:
            if p["route"] not in route_steps:
                route_steps[p["route"]] = nav_steps(nav, p["route"])
            for s in route_steps[p["route"]][0]:
                screens.rows(s["screen"])
    t_search = time.time() - t0 - t_nav

    names = Names(None)
    if a.mapping:
        want = all_classes([[(p["chain"], p["hop"]) for p in r["paths"]] for r in results])
        want |= all_classes([r["other"] for r in results]) | all_classes(screens._rows)
        want |= all_classes([d.registration for d in nav.dests]) | set(all_classes(list(nav.screen_of.values())))
        want |= all_classes([e["sink"] for e in nav.edges])
        mp = Mapping(a.mapping, want, prefixes)
        names, screens.mp = Names(mp, dex), mp

    out, summary_cases = {}, []
    main_act = dex.apk.get_main_activity()
    for res in results:
        for p in res["paths"]:
            steps, origin = route_steps[p["route"]]
            out[f"path_{len(out)}"] = assemble_path(nav, screens, names, res, p, steps, origin, main_act)
        u = res["unit"]
        tu = (u["sig"], u["region"])
        summary_cases.append({
            "case": u["case"], "class_ids": u["class_ids"], "region": u["region"], **names.unit(tu, target=True),
            "paths": len(res["paths"]), "raw_screen_paths": res["raw_paths"],
            "variants_dropped": res["variants_dropped"],
            "screens": sorted({p["route"] for p in res["paths"]}),
            "slice_units": len(res["slice"].depth), "slice_truncated": res["slice"].truncated,
            "non_ui_entries": [{"kind": o["kind"], "unit": unit_str(o["unit"]), **names.unit(o["unit"]),
                                "chain_length": len(o["chain"]), "detail": o["detail"]} for o in res["other"]]})

    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
    tag = a.tag or slug(a.target) + (("." + "_".join(a.case)) if a.case else "") + (f".{slug(a.name)}" if a.name else "")
    od = Path(a.out_dir)
    od.mkdir(parents=True, exist_ok=True)
    instr = {a.target: out}
    (od / f"{stem}.{tag}.route-instr.json").write_text(json.dumps(instr, indent=1, default=str))
    summary = {"apk": tree.get("apk"), "package": pkg, "main_activity": main_act, "target": a.target,
               "mapping": a.mapping, "filters": {"case": a.case, "name": a.name},
               "navigation": {"routes": len(nav.dests), "edges": len(nav.edges), "app_start": sorted(nav.starts),
                              "entry_points": len(nav.entry)},
               "paths": len(out), "cases": summary_cases,
               "settings": {k: getattr(a, k) for k in ("max_paths", "variants", "max_len", "max_depth", "max_units")},
               "seconds": {"navigation": round(t_nav, 1), "search": round(t_search, 1),
                           "total": round(time.time() - t0, 1)}}
    summary["package_name"] = dex.apk.get_package()
    summary["frida_runtime"] = compose_runtime.detect(dex)
    if a.mapping:
        summary["frida_runtime_mapping_check"] = compose_runtime.cross_check(summary["frida_runtime"], a.mapping)
    (od / f"{stem}.{tag}.summary.json").write_text(json.dumps(summary, indent=1, default=str))
    txt = render(a.target, out)
    (od / f"{stem}.{tag}.route.txt").write_text("\n".join(txt) + "\n")
    print("\n".join(txt[:120]))
    print(f"{len(out)} paths over {len(results)} target case(s); "
          f"-> {od}/{stem}.{tag}.{{route-instr.json,summary.json,route.txt}}  ({summary['seconds']['total']}s)")


if __name__ == "__main__":
    main()
