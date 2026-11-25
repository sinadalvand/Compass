#!/usr/bin/env python3
"""1-compass-static: static UI path finder for Compose APKs (Compass), batch over a seed file.

For every target (smali signature) in a `.seed` file it finds the routes from the outermost UI down to
the target and writes ONE json per APK, keyed by target like GAPS' `<app>-instr.json`:

  { "<target smali>": { "path_0": {...}, "path_1": {...} }, ... }      paths sorted shortest -> longest

Each path says:
  screen / screen_component   the route (screen) the target is triggered on, with the destination's
                              Content unit and the screen composable as smali signatures
  nav                         route sequence app start -> ... -> screen
  nav_steps                   per earlier screen: its components + the widget / handler lambda that
                              navigates to the next screen (smali signatures, class id, text)
  trigger                     what runs the target on its screen (widget event, effect, composition ...)
  call_sequence / sequence    the DEX call chain screen Content -> ... -> target
  v7 (cslib/guide.py):
  target_screen               the screen the target belongs to, with stable ids (screen / root layout / component)
  screen_path                 launcher activity -> ... -> target screen, one screen id per step
  plan                        per screen: the component that moves on, its blockers (guards + enabling components),
                              ordered actions (16 action types), root layout, layout table, text fingerprint

The search logic is dex-graph-route(-frida) (vendored in cslib/); this driver loads the APK once,
builds the ui-tree in-process and fans the targets and screens out over forked workers.

usage: compass_static.py --seed S.seed --apk A.apk [-o OUT] [-j N] [--max-paths 20] ...
       compass_static.py --seed-dir DIR --apk-root temp/apks --variant release-noR8 [...]
"""
from __future__ import annotations

import argparse
import collections
import json
import multiprocessing as mp
import os
import re
import sys
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from loguru import logger  # noqa: E402

logger.remove()

from cslib import compose_res, compose_runtime, manifest, navigation  # noqa: E402
from cslib.guide import ACTIONS, Guide, click_matchers, clickable_record  # noqa: E402
from cslib.clickable import Clickables  # noqa: E402
from cslib.instr_norm import normalize  # noqa: E402
from cslib.entrypoints import EntryIndex, EntrySearch  # noqa: E402
from cslib.dex import Dex, case_of, class_id_dispatch  # noqa: E402
from cslib.handlers import Dex as HDex  # noqa: E402
from cslib.route import (Names, Screens, Slice, classify, edge_pc, emit_receiver, is_shell, parse_unit,  # noqa: E402
                         role_of, shell_activity, short, target_units, trigger_hop, unit_str, widget_step)

TOOL = "1-compass-static"
VERSION = "16.0"  # 2.0: no name dependency; 5.0: paths from every Android entry point (manifest components,
                  #      framework callbacks), not only from Compose UI; 7.0: navigation guide per path (target screen,
                  #      screen path, component per screen, blockers, actions, layout ids) -- cslib/guide.py; 7.1: first-hop
                  #      entries (caller kind, match, capture, siblings + entry guards) and summary.page_graph; 7.2-7.5:
                  #      normalised -instr-v7.json, hooks, gestures, locators, guard observation, dyn_cost, launch
                  #      recipes; 8.0: = 7.5 released as the v8 output folder; 9.0: app-level `components` /
                  #      `transitions` / `strings` tables (paths refer to them), hop widgets found through parameter
                  #      flow, inner hops and merged-case nodes, labels with R.string / Compose Res.string ids;
                  #      10.0: every component resolved to its clickable (the library widget / Modifier.clickable the
                  #      handler reaches, cslib/clickable.py): click lambda first in `match` (what Frida finds on the
                  #      clickable node), type and label from inside the clickable; no serializer "navigation" sinks;
                  #      merged destination content limited to its own case; Compose Res.string per merged case;
                  #      11.0: = 10.0 released over real/fair and groundtruth/R8Full/fair (output folder v11)
                  #      12.0: list items are components (see README)
                  #      13.0: the app shell is an analysed screen per activity (`<app-shell>` = launcher activity,
                  #      `<activity:Name>` = another activity): its widgets are components, shell triggers resolve to
                  #      them; `gates` on every UI path (the chain edges that need a UI state: a conditional
                  #      composable call, a content lambda of a dialog / menu / list, an event lambda) with the
                  #      components whose handler changes the state a gate reads (Compose state writes included)
                  #      14.0: = 13.0 + summary.nav_runtime (the app's NavController classes, found by shape) for
                  #      compass-dynamic v7, which reads the live navigation back stack
                  #      15.0: + nav_runtime.navigation3_hosts[].callee and nav_runtime.route_keys (Navigation 3 back
                  #      stack read by compass-dynamic v8)
                  #      16.0: + `texts` per UI path: the UI texts the code next to the target shows (string resources
                  #      and literals in the nearest methods of the call chain), for the LLM guide of compass-dynamic v9
OUT_VERSION = "v16"  # default output folder: out/1-compass-static/<OUT_VERSION>/<variant> (one folder per version)


def default_out() -> Path:
    """<repo>/out/<folders below src/> (mirrors the script's place in src/), else ./output."""
    parts = HERE.parts
    if "src" in parts:
        i = len(parts) - 1 - parts[::-1].index("src")
        return Path(*parts[:i]) / "out" / Path(*parts[i + 1:])
    return Path.cwd() / "output"


# ================================================================ load (once per APK)
CWDB_DEFAULT = HERE / "data" / "compose_widgets.sqlite"  # copy of playground/compose-widget-db/data/
LIBRARY_FP = 0.5


def cwdb_names(apk_path: Path, dx, boundaries, db: Path) -> tuple[dict, dict]:
    """Library composables named by compose-widget-db (same as playground/ui-tree `cwdb_names`): every
    boundary's compiler group key (a constant R8 keeps) is looked up among the official androidx
    composables, ranked by the APK's own androidx versions. Names and basic types come from the DB,
    never from the APK, so noR8 and R8full builds are named the same way.
    -> ({method: (name, basic type, 'cwdb')}, info)."""
    from collections import Counter
    from cwdblib.detect import FingerprintIndex, KeyIndex, apk_versions, name_boundaries
    versions = apk_versions(str(apk_path))
    named, fp = name_boundaries(dx, boundaries, versions, KeyIndex(str(db)), FingerprintIndex(str(db)))
    methods = {m: (n["base_name"], n["basic_type"], "cwdb") for m, n in named.items()}
    lib = {x["method"] for x in fp if x["score"] >= LIBRARY_FP and x["method"] not in methods}
    methods.update({m: (None, None, "cwdb-library") for m in lib})
    return methods, {"path": str(db), "named": len(named), "library_marked": len(lib),
                     "by": dict(Counter(n["named_by"] for n in named.values())), "versions_from_apk": len(versions)}


def build_ui_tree(apk_path: Path, apk, dex_list, dx, cwdb: Path | None = None) -> dict:
    """playground/ui-tree `run()` on an already loaded analysis (vendored in uitree/). Library widgets are
    named by compose-widget-db (`cwdb`, name-free on the APK side)."""
    from uitree.boundaries import classify as b_classify
    from uitree.composer import resolve_composer
    from uitree.patterns import DEFAULT_FAMILY, load_family
    from uitree.widgets import Namer, tree
    t0 = time.time()
    family = load_family(DEFAULT_FAMILY)
    res = resolve_composer(dx, family)
    cwdb_info = None
    if res.top is None:
        t = {"family": family.name, "nodes": {}, "edges": [], "routes": [], "route_candidates": []}
    else:
        boundaries = b_classify(dx, res, family)
        methods = {}
        if cwdb:
            try:
                methods, cwdb_info = cwdb_names(apk_path, dx, boundaries, cwdb)
            except Exception as ex:                           # DB missing / unreadable: run unnamed
                cwdb_info = {"path": str(cwdb), "error": repr(ex)}
        t = tree(dx, res, boundaries, family, Namer(family, methods))
        # compose-widget-db's own name for every boundary it recognised (independent of the label the
        # tree shows, which may come from other naming rules): the name-free navigation anchor
        t["cwdb_methods"] = {m: [n, bt] for m, (n, bt, src) in methods.items() if src == "cwdb"}
    t.update({"apk": apk_path.name, "package": apk.get_package(), "composer": res.top,
              "cwdb": cwdb_info, "seconds": round(time.time() - t0, 1)})
    return t


def load_strings(apk) -> dict[int, str]:
    res = apk.get_android_resources()
    out: dict[int, str] = {}
    for locales in (res.get_resolved_strings() if res else {}).values():
        for rid, v in (locales.get("DEFAULT") or {}).items():
            out.setdefault(rid, v)
    return out


def string_table(apk):
    """v9: string resource id -> {name, value (default locale), labels {locale: value}}, looked up on demand."""
    res = apk.get_android_resources()
    if not res:
        return None
    rs = res.get_resolved_strings() or {}
    by_loc: dict = collections.defaultdict(dict)
    for pk, locales in rs.items():
        for loc, d in locales.items():
            for rid, v in d.items():
                by_loc[rid].setdefault(loc, v)
    pkgs = list(rs)

    def look(rid: int):
        vals = by_loc.get(rid)
        if not vals:
            return None
        name = None
        for pk in pkgs:
            try:
                t = res.get_id(pk, rid)
                if t and t[1]:
                    name = f"R.{t[0]}.{t[1]}"
                    break
            except Exception:
                pass
        default = vals.get("DEFAULT", next(iter(vals.values())))
        return {"name": name, "value": default,
                "labels": {k: v for k, v in sorted(vals.items()) if k != "DEFAULT" and v != default} or None}
    return look


# globals shared with forked workers (copy-on-write; set before the pool is created)
G: dict = {}


# ================================================================ phase 1: backward search per target
def search_target(sig: str) -> dict:
    nav, a = G["nav"], G["args"]
    t0 = time.time()
    try:
        if nav.dex.get(sig) is None:
            return {"target": sig, "error": "not a method with code in this APK", "cases": [], "seconds": 0.0}
        units = target_units(nav, sig)
    except BaseException as ex:                                  # target_units raises SystemExit
        return {"target": sig, "error": f"target: {ex!r}", "cases": [], "seconds": 0.0}
    nodes = nav.tree["nodes"]
    cases = []
    for unit in units:
        try:
            start = (unit["sig"], tuple(unit["region"]) if unit["region"] else None)
            sl = Slice(nav, start, a.max_depth, a.max_units)
            raw = sl.screen_paths(a.search_paths, a.max_len)
            raw.sort(key=len)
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
                kept += [{"chain": chain, "route": r, "hop": hop} for r in routes]
            other = sl.other_entries(a.max_other)
            if not kept and a.shell:
                kept = shell_paths(sl, nodes, a.variants)
            entry, eterm = [], {}
            if a.entry_paths > 0 and G.get("entries") is not None:
                es = EntrySearch(nav, G["entries"], start)
                entry, eterm = es.best(a.entry_paths), dict(es.terminals)
            cases.append({"unit": unit, "start": start, "paths": kept, "entry_paths": entry,
                          "entry_terminals": eterm, "raw_paths": len(raw),
                          "variants_dropped": dropped, "slice_units": len(sl.depth),
                          "slice_truncated": sl.truncated,
                          "other": [{"kind": o["kind"], "unit": unit_str(o["unit"]), "chain_length": len(o["chain"]),
                                     "detail": o["detail"]} for o in other]})
        except Exception as ex:
            cases.append({"unit": unit, "error": repr(ex), "trace": traceback.format_exc(limit=3), "paths": []})
    return {"target": sig, "cases": cases, "seconds": round(time.time() - t0, 2)}


SHELL = "<app-shell>"
UI_RESERVE = 10          # UI paths a target keeps under --max-paths, whatever their rank (13.0)


def shell_paths(sl, nodes: dict, variants: int) -> list[dict]:
    """Fallback when no navigation destination reaches the target: UI composed OUTSIDE every
    destination (activity setContent, app frame, bottom bar / rail, NavHost wrapper) is shown from the
    app start too. Every non-UI terminal chain is cut at its outermost ui-tree composable."""
    out, seen = [], collections.Counter()
    for o in sl.other_entries(200):
        chain = o["chain"]                                   # outermost first ... (target, 'target')
        j = next((k for k, (u, _) in enumerate(chain) if u[0] in nodes), None)
        if j is None:
            continue
        ch = chain[j:]
        hop = trigger_hop(ch, nodes)
        key = (unit_str(ch[0][0]), hop["lambda_class"] if hop else None, hop["class_id"] if hop else None)
        if seen[key] >= variants:
            continue
        seen[key] += 1
        # v13: the shell of the activity whose content holds the chain's outermost composable
        scr = G.get("screens")
        route = scr.shell_route_of(ch[0][0][0]) if scr is not None and scr.activities else SHELL
        out.append({"chain": ch, "route": route, "hop": hop})
    out.sort(key=lambda p: len(p["chain"]))
    return out


# ================================================================ phase 2: widget handlers per screen
def screen_rows(route: str) -> tuple[str, list, float]:  # noqa: E302
    t0 = time.time()
    try:
        rows = G["screens"].rows(route)
    except Exception as ex:
        rows = [{"error": f"handler analysis failed: {ex!r}"}]
    return route, rows, round(time.time() - t0, 2)


# ================================================================ assembly
_ID_FIELD: dict = {}


def id_field(dex, cls: str | None) -> str | None:
    """The R8 class-id field a merged lambda class switches on (None: a plain lambda class)."""
    if not cls:
        return None
    if cls not in _ID_FIELD:
        fld = next((d[0] for m in dex.methods(cls) if (d := class_id_dispatch(m))), None)
        _ID_FIELD[cls] = fld.split("->")[1].split(" ")[0] if fld else None
    return _ID_FIELD[cls]


def matcher(dex, cls: str | None, cid) -> dict | None:
    """Runtime identity of a handler: a live lambda object of `class` (and, for an R8-merged class,
    whose `id_field` holds `class_id`). The dynamic part finds the widget holding it."""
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


def callee_at(dex, call: str | None) -> str | None:
    """`Lcls;->m(..)V#17` (a call site = method#instruction index) -> the smali signature it invokes."""
    if not call or "#" not in call:
        return None
    sig, k = call.rsplit("#", 1)
    m = dex.get(sig)
    if m is None or not k.isdigit() or int(k) >= len(m.ins):
        return None
    i = m.ins[int(k)]
    return i.arg if i.op.startswith("invoke") else None


def screen_component(nav, route: str, chain: list | None = None) -> dict:
    """The screen's identity as smali: the destination's Content unit (what NavHost composes for the
    route) and the screen composable (first app composable the Content enters)."""
    if is_shell(route):
        out = {"route": route, "shell_composable": unit_str(chain[0][0]) if chain else None,
               "note": "composed outside every navigation destination (app frame / bottom bar / setContent): "
                       "visible from the app start"}
        if shell_activity(route):                          # v13: the content of another activity
            out.update(activity=shell_activity(route),
                       note="composed by an activity other than the launcher: shown once that activity is started")
        return out
    d = nav.by_route.get(route)
    sc = next((u[0] for u, _ in (chain or [])[1:] if u[0] in nav.tree["nodes"] and u[1] is None
               and nav.tree["nodes"][u[0]].get("cls") != "LAMBDA_BODY"), None) or nav.screen_of.get(route)
    cu = (d.content["method"], tuple(d.content["region"]) if d.content.get("region") else None) \
        if d and d.content.get("method") else None
    hook = None
    if cu and cu[1]:                     # v7.2: R8-merged destination method: the case that composes this route
        hook = case_of(nav.dex.get(cu[0]), cu[1])
    out = {"route": route, "destination": d.label if d else None,
           "destination_kind": getattr(d, "kind", None) if d else None,
           "destination_class": d.registration.get("class") if d else None,
           "registration": d.registration.get("method") if d else None,
           "content": unit_str(cu) if cu else None,
           "content_method": cu[0] if cu else None,
           "screen_composable": sc}
    if hook:
        out.update({"destination_class_id": hook["class_id"], "id_field": hook.get("id_field"),
                    "id_param": hook.get("id_param"), "merged_cases": hook["cases"]})
        if hook.get("case") == "default":
            out.update({"destination_case": "default", "excluded_class_ids": hook["excluded_class_ids"]})
    return {k: v for k, v in out.items() if v is not None}


def alt_hops(chain: list | None, first: dict | None) -> list[dict]:
    """v9: later `creates X #id` edges of the chain (inner lambdas), tried when the first hop has no widget
    (the first edge leaving composition can be a library lambda: TabRow measure policy, LazyList items)."""
    out = []
    for j in range(((first or {}).get("index", -1)) + 1, len(chain or []) - 1):
        u, why = chain[j]
        m = re.match(r"creates (L[^;]+;)(?: #(-?\d+))?", why or "")
        if m:
            out.append({"index": j, "from": u, "to": chain[j + 1][0], "via": why, "lambda_class": m.group(1),
                        "class_id": int(m.group(2)) if m.group(2) else None})
    return out


def call_labels(nav, screens, call_site: str | None) -> dict:
    """v9: label arguments of one call (`method#k`): string literals, R.string ids (also through
    stringResource(id)), Compose Res.string keys."""
    from cslib.dex import track
    if not call_site or "#" not in call_site:
        return {}
    sig, k = call_site.rsplit("#", 1)
    m = nav.dex.get(sig)
    if m is None or not k.isdigit() or int(k) >= len(m.ins):
        return {}
    val, i = track(m), m.ins[int(k)]
    lits, ids = [], []

    def walk(v, d=0):
        if not v or d > 2:
            return
        if v[0] == "str" and v[1]:
            lits.append(v[1])
        elif v[0] == "const" and isinstance(v[1], int) and v[1] in screens.strings:
            ids.append(hex(v[1]))
        elif v[0] == "result":
            key = compose_res.COMPOSE.key_of(v) if compose_res.COMPOSE else None
            if key:
                ids.append(f"Res.string.{key}")
            else:
                for a in v[2] or []:
                    walk(a, d + 1)
    for r in i.regs:
        walk(val(i.k, r))
    out = {}
    if lits:
        out["literals"] = lits[:6]
    if ids:
        gd = G.get("guide")
        recs = [gd.string_res(x) if gd is not None else None for x in ids[:6]]
        out.update(string_ids=ids[:6], string_names=[(r or {}).get("name") for r in recs],
                   labels=[(r or {}).get("value") for r in recs])
    return out


CONTAINED = ("dialog", "bottom-sheet", "sheet", "dropdown", "menu")


def direct_rows(nav, screens, route: str, nxt: str | None) -> list[dict]:
    """v10: widget rows of `route` whose own handler (or a lambda it forwards to) holds a sink that opens `nxt` in its
    own class-id case: a button that navigates by itself (GoodTime bottom bar Stats `n#7`), found even when the
    navigation graph attributes that sink to other screens (R8-merged lambda classes)."""
    if not nxt or not getattr(nav, "sinks_to", None) or not nav.sinks_to.get(nxt):
        return []
    sinks = nav.sinks_to[nxt]
    out = []
    for r in screens.rows(route):
        lam = r.get("lambda") or {}
        cands = [(lam.get("class"), lam.get("class_id"))] + [(f.get("class"), f.get("class_id"))
                                                            for f in lam.get("forwarded_by") or []]
        for cls, cid in cands:
            if not cls:
                continue
            hit = False
            for msig, pc in sinks:
                if msig.split("->")[0] != cls:
                    continue
                m = nav.dex.get(msig)
                disp = class_id_dispatch(m) if m is not None else None
                if not disp or cid is None:
                    hit = not disp
                else:
                    reg = disp[1].get(cid)
                    hit = bool(reg and reg[0] <= pc < reg[1])
                if hit:
                    break
            if hit:
                out.append(r)
                break
    if out:
        named = screens.named_rows(route)
        idx = {id(x): k for k, x in enumerate(screens.rows(route))}
        out = [named[idx[id(r)]] if id(r) in idx and idx[id(r)] < len(named) else r for r in out]
    return out


def contained(gd, w: dict, route: str = "") -> bool:
    """The widget sits in a dialog / bottom sheet / dropdown (it is not on the screen until that opens)."""
    if gd is None:
        return False
    try:
        c = gd.container_of(route, (w.get("widget") or {}).get("path")) or {}
    except Exception:
        c = {}
    if (c.get("type") or "") in CONTAINED:
        return True
    labels = [x.get("label") or "" for x in w.get("_path_nodes") or []]
    return any(l.split("-")[0] in ("ModalBottomSheet", "AlertDialog", "Dialog", "BasicAlertDialog", "DropdownMenu",
                                   "BottomSheet", "ModalBottomSheetLayout") for l in labels)


def action(nav, screens: Screens, route: str, hop: dict | None, chain: list | None = None, nxt: str | None = None) -> dict:
    """What to do on `route`: the widget whose handler is the hop's lambda (or why there is none).
    v9: when no widget takes the hop lambda, (1) follow it as a parameter into the app composable that receives
    it (wrapper lambdas capturing it), (2) try the inner `creates` edges of the chain."""
    dex = nav.dex
    widgets = screens.widgets_for(route, hop) if hop else []
    rec = emit_receiver(nav.tree, hop) if hop else None
    resolved_by, flow = ("handler-class" if widgets else None), None
    if hop and not widgets and rec and rec.get("kind") in ("call", "composable") and not rec.get("named_by"):
        widgets, flow = screens.widgets_via_param(route, rec.get("callee"), rec.get("arg"))
        if widgets:
            resolved_by = "param-flow"
    if hop and not widgets and chain:
        for h2 in alt_hops(chain, hop)[:6]:
            w2 = screens.widgets_for(route, h2)
            if w2:
                hop, widgets, rec, resolved_by = h2, w2, None, "inner-hop"
                break
    # v9: the widget is an app composable taking the handler as a parameter: the concrete widget inside it
    # (Button / MenuItem / ListItem with the label) is the component to touch, the app composable its container
    if widgets and ";->" in ((widgets[0].get("widget") or {}).get("label") or "") and \
            (widgets[0].get("handler_param") or {}).get("position") is not None:
        inner, iflow = screens.widgets_via_param(route, widgets[0].get("call"), widgets[0]["handler_param"]["position"])
        inner = [w for w in inner if ";->" not in ((w.get("widget") or {}).get("label") or "")] or \
            [w for w in inner if w is not widgets[0]]
        if inner:
            widgets, resolved_by = inner + [widgets[0]], (resolved_by or "handler-class") + "+inner-widget"
        else:                                       # not in the screen tree: the widget calls the flow reaches
            iw = []
            comp_cls = nav.tree.get("composer") or ""
            wrap_cls = {f.get("wrapper") for f in iflow if f.get("wrapper")}
            for f in iflow:
                c = f.get("consumer")
                ws = (c or {}).get("widget_smali") or ""
                if c and not ws.startswith(("Landroidx/compose/runtime/", "Lkotlin/")) and \
                        not ws.startswith(comp_cls + "->") and ws.rsplit(")", 1)[-1] not in wrap_cls:
                    iw.append({"widget_smali": c["widget_smali"], "call_site": c["call_site"],
                               "handler_arg": c.get("arg"), "wrapper": f["wrapper"], "class_id": f.get("class_id"),
                               **call_labels(nav, screens, c["call_site"])})
            if iw:
                inner_widgets = iw[:6]
    gd = G.get("guide")
    if nxt:                                             # v10: a widget on this screen that opens `nxt` by itself
        dr = [w_ for w_ in direct_rows(nav, screens, route, nxt) if (w_.get("kind") in ("click", "toggle", "action"))]
        if dr and (not widgets or (all(contained(gd, w_, route) for w_ in widgets) and
                                   not all(contained(gd, w_, route) for w_ in dr))):
            widgets = sorted(dr, key=lambda w_: contained(gd, w_, route))
            resolved_by = "direct-sink"
    if hop and len(widgets) > 1 and chain and resolved_by != "direct-sink":   # v10: the hop's widget of THIS sink case
        deep = chain_lambdas(dex, chain, hop)
        if deep:
            def spec(w_):
                lam = w_.get("lambda") or {}
                cands = [(lam.get("class"), lam.get("class_id"))] + \
                    [(f.get("class"), f.get("class_id")) for f in lam.get("forwarded_by") or []]
                return max((deep.index(c) + 1 for c in cands if c in deep), default=0)
            best = max(spec(w_) for w_ in widgets)
            if best:
                widgets = [w_ for w_ in widgets if spec(w_) == best]
    if hop and widgets and chain and is_lazy_row(widgets[0]):
        # v12: the hop lambda is the list's content (`LazyListScope.() -> Unit`); the screen tree now holds the
        # items' own widgets: the one whose handler is the deepest lambda of this path's chain is what to touch
        items = item_rows(dex, screens, route, chain, hop)
        if items:
            widgets = items + widgets
            resolved_by = (resolved_by or "handler-class") + "+list-item"
    clicks = {}
    if widgets and gd is not None and gd.clickables is not None:   # v10: a real tap target first
        for w_ in widgets:
            try:
                clicks[id(w_)] = gd.clickables.of(w_)
            except Exception:                                       # never lose the path over one widget
                clicks[id(w_)] = None
        rank = lambda w_: 3 if is_lazy_row(w_) else \
            {"widget": 0, "modifier": 0}.get((clicks.get(id(w_)) or {}).get("kind"), 1 if clicks.get(id(w_)) is None else 2)
        widgets = sorted(widgets, key=rank)
    kind = classify(hop, widgets, rec)
    act: dict = {"kind": kind}
    if "inner_widgets" in locals():
        act["inner_widgets"] = inner_widgets
    click0 = None
    if widgets and gd is not None:                   # v9: label + smali from the widget row itself; v10: its clickable
        w0 = widgets[0]
        click0 = clicks.get(id(w0))
        try:
            loc = gd.locators((w0.get("widget") or {}).get("path"))
            pn0 = w0.get("_path_nodes") or []
            app0 = next((x.get("label") for x in reversed(pn0[:-1]) if x.get("kind") == "composable"), None)
            act["label_info"] = gd.label_v10(w0.get("widget") or {}, pn0, loc, click0)
            act["smali"] = gd.smali_of(w0, w0.get("widget") or {}, pn0, w0.get("lambda") or {})
            act["type"] = gd.type_v10((w0.get("widget") or {}).get("label"), app0, w0.get("kind"), click0)
            li = act.get("label_info") or {}
            if act["type"] == "lazy-list-item" and li.get("label") and str(li.get("label_from", "")).startswith("content"):
                act["label_info"] = {"context_text": li["label"]}      # v12: a list's first item text is not the label
            act["clickable"] = clickable_record(click0)
        except Exception as ex:
            act["label_error"] = repr(ex)
    if resolved_by:
        act["resolved_by"] = resolved_by
    if flow and resolved_by == "param-flow":
        act["param_flow"] = flow[:8]
    if widgets:
        w = widget_step(widgets[0])
        act.update(w)
        act["kind"] = kind
        # widget component as smali: the library widget the handler is passed to (call site -> callee),
        # and the enclosing app composables down to it
        call = w.get("call") or ""
        wsig = call if "->" in call and "#" not in call else callee_at(dex, call)
        if wsig:
            act["widget_composable"] = wsig          # smali signature of the widget the handler is passed to
        pn = widgets[0].get("_path_nodes") or []
        comp = [x.get("id") for x in pn if x.get("kind") in ("composable", "screen") and x.get("id")]
        if comp:
            act["widget_component_path"] = comp
        app_nodes = [x for x in pn[:-1] if x.get("kind") == "composable" and x.get("id")]
        if app_nodes:
            act["app_widget_composable"] = parse_unit(app_nodes[-1]["id"])[0]
        if len(widgets) > 1:
            act["same_handler_widgets"] = len(widgets)
            act["alternatives"] = [widget_step(x) for x in widgets[1:4]]
    elif hop:
        act["handler"] = {k: v for k, v in {"class": hop["lambda_class"], "class_id": hop["class_id"],
                                            "created_in": unit_str(hop["from"]), "body": unit_str(hop["to"])}.items()
                          if v is not None}
        if rec:
            act["received_by"] = rec
        if kind == "ui-event-unresolved":
            act["note"] = ("lambda handed to an app composable whose widget the screen-tree / handler analysis did "
                           "not resolve (e.g. inside a dialog content lambda); `received_by` is that composable")
    if hop:
        act.setdefault("handler", {})
        act["handler"].setdefault("body", unit_str(hop["to"]))
        act["hop"] = {"from": unit_str(hop["from"]), "to": unit_str(hop["to"]), "via": hop["via"]}
        ms = [m for m in [matcher(dex, hop["lambda_class"], hop["class_id"])] if m]
        ms += [m for m in row_matchers(dex, widgets) if m not in ms]
        # v10: the click lambda of the chosen widget first, then what it captures; the hop lambda only when the
        # agent can reach it from the clickable (or when no clickable is resolved)
        # the lambdas after the hop in the call chain (sink case last): one of them is what the list item's onClick
        # captures; the sink case first, then back towards the hop
        deep = list(reversed(chain_lambdas(dex, chain, hop))) if chain else []
        hm = [{**m, "detect": "captured"} for m in [matcher(dex, c, i) for c, i in deep] +
              [matcher(dex, hop["lambda_class"], hop["class_id"])] if m]
        hm = [m for k, m in enumerate(hm) if m not in hm[:k]]
        if click0 and click0.get("kind") == "widget" and (click0.get("role") == "list" or str(click0.get("widget") or "")
                                                          .startswith(("Lazy", "HorizontalPager", "VerticalPager"))):
            # v10: an item of a lazy list: the item's click lambda is not known statically, but it captures the hop
            # lambda (Seal settings: item onClick ChipsKt..Lambda5#12 -> settingsGraph..Lambda1#<route>, depth 7)
            ms = hm + [{**m, "detect": "unresolved"} for m in click_matchers(click0, lambda c: id_field(dex, c), []) or []
                       if m not in hm]
            act["item_of_list"] = True
        else:
            ms = click_matchers(click0, lambda c: id_field(dex, c), ms) if click0 else \
                [{**m, "detect": "unresolved"} for m in ms]
        if ms:
            act["match"] = ms
    for k in ("widget_path_original", "widget_original", "app_widget_original"):
        act.pop(k, None)
    return act


LAZY_ROWS = ("LazyColumn", "LazyRow", "LazyVerticalGrid", "LazyHorizontalGrid", "LazyVerticalStaggeredGrid",
             "LazyHorizontalStaggeredGrid", "HorizontalPager", "VerticalPager")


def is_lazy_row(w: dict) -> bool:
    return ((w.get("widget") or {}).get("label") or "").split("-")[0] in LAZY_ROWS


def item_rows(dex, screens: Screens, route: str, chain: list, hop: dict) -> list[dict]:
    """v12: rows of `route` inside a list item on this path: a row whose handler (or a lambda it forwards to) is a
    lambda the call chain creates after the hop, or whose consumer call (the item's app composable / widget) is a
    unit of the chain after the hop. The deepest one wins (the item's onClick / the item that composes the target,
    not the item content lambda)."""
    start = (hop or {}).get("index", -1) + 1
    lam_at, call_at, unit_at = {}, {}, {}
    for j in range(start, len(chain)):
        u, why = chain[j]
        m = re.match(r"creates (L[^;]+;)(?: #(-?\d+))?", why or "")
        if m:
            lam_at[(m.group(1), int(m.group(2)) if m.group(2) else None)] = j
        if u and u[0]:
            call_at.setdefault(u[0], j)
            unit_at[unit_str(u)] = j
    for c, i in chain_lambdas(dex, chain, hop)[-1:]:
        lam_at.setdefault((c, i), len(chain))
    if not lam_at and not call_at:
        return []
    lam_cls = {}
    for (c, i), j in lam_at.items():
        lam_cls[c] = max(lam_cls.get(c, -1), j)
    rows = screens.rows(route)
    # an app composable called for several items (a settings row composable) is no evidence for one of them
    calls = collections.Counter(r.get("call") for r in rows if isinstance(r, dict) and "widget" in r and not is_lazy_row(r))
    scored = []
    for n, r in enumerate(rows):
        if not isinstance(r, dict) or "widget" not in r or is_lazy_row(r):
            continue
        lam = r.get("lambda") or {}
        cands = [(lam.get("class"), lam.get("class_id"))] + \
            [(f.get("class"), f.get("class_id")) for f in lam.get("forwarded_by") or []]
        s = max((lam_at[c] + 1 for c in cands if c in lam_at), default=0)
        if not s:                                   # class id unknown on the row side: class match
            s = max((lam_cls[c] + 0.5 for c, i in cands if c in lam_cls and i is None), default=0)
        if not s:                                   # the row sits under a unit of the chain (the item lambda in its
            s = max((unit_at[x] + 0.25 for x in r.get("_nodes") or [] if x in unit_at), default=0)   # R8 case)
            if s and not (r.get("call") in call_at or calls[r.get("call")] == 1):
                s = 0                               # ... and its consumer is the chain's call, or the only such row
        if not s and r.get("call") in call_at and calls[r["call"]] == 1:
            s = call_at[r["call"]] + 0.25           # the item's consumer call is on the chain (and only this row makes it)
        if s:
            scored.append((s, n))
    if not scored:
        return []
    best = max(s for s, _ in scored)
    named = screens.named_rows(route)
    out, seen = [], set()
    for s, n in scored:
        if s == best and id(named[n]) not in seen:
            seen.add(id(named[n]))
            out.append(named[n])
    return out


def chain_lambdas(dex, chain: list, hop: dict) -> list[tuple]:
    """v10: (class, class id) of the lambdas the call chain enters after the hop (`creates X #id` edges) and of the
    sink unit (a merged lambda case), in chain order: a widget row holding a later one is the more specific one."""
    out = []
    for j in range((hop or {}).get("index", -1) + 1, len(chain)):
        u, why = chain[j]
        m = re.match(r"creates (L[^;]+;)(?: #(-?\d+))?", why or "")
        if m:
            out.append((m.group(1), int(m.group(2)) if m.group(2) else None))
    u = chain[-1][0]
    if u and u[1]:
        dm = dex.get(u[0])
        disp = class_id_dispatch(dm) if dm else None
        if disp:
            cid = next((k for k, r in disp[1].items() if tuple(r) == tuple(u[1])), None)
            if cid is not None:
                out.append((u[0].split("->")[0], cid))
    return out


def nav_steps(nav, route: str) -> tuple[list[dict], str]:
    seq, origin = nav.nav_path(route)
    steps = []
    for i, r in enumerate(seq):
        e = nav.edge(r, seq[i + 1]) if i + 1 < len(seq) else None
        chain = [(parse_unit(c["unit"]), c["via"]) for c in e["chain"]] if e else None
        steps.append({"screen": r, "edge": e, "chain": chain,
                      "hop": trigger_hop(chain, nav.tree["nodes"]) if chain else None})
    return steps, origin


def assemble(nav, screens, case: dict, p: dict, steps: list, origin: str, nav_cache: dict) -> dict:
    chain, hop, route = p["chain"], p["hop"], p["route"]
    target = case["start"]
    content_units = {chain[0][0]: route}

    hops = []
    for i, s in enumerate(steps[:-1]):
        key = (s["screen"], steps[i + 1]["screen"])
        if key not in nav_cache:
            act = action(nav, screens, s["screen"], s["hop"], s["chain"], steps[i + 1]["screen"])
            act["navigates_to"] = steps[i + 1]["screen"]
            sink = s["edge"]["sink"] if s["edge"] else None
            if sink:
                act["navigation_sink"] = {"method": sink["method"], "pc": sink["pc"], "via": sink["via"]}
                sh = case_of(nav.dex.get(sink["method"]), sink["pc"])           # v7.2: sink in a merged class
                if sh:
                    act["navigation_sink"].update({k: sh.get(k) for k in ("class_id", "id_field", "id_param", "case",
                                                                           "excluded_class_ids")
                                                   if sh.get(k) is not None} | {"merged_cases": sh["cases"]})
            if s["chain"]:
                act["call_chain"] = [unit_str(u) for u, _ in s["chain"]]
            nav_cache[key] = {"step": i, "screen": s["screen"],
                              "screen_component": screen_component(nav, s["screen"], s["chain"]),
                              "action": act, "screen_handlers": row_matchers(nav.dex, screens.rows(s["screen"]))}
        hops.append(nav_cache[key])
    trig = action(nav, screens, route, hop, chain)
    trig["runs"] = "target"

    seq = []
    for k, (u, why) in enumerate(chain):
        e = {"i": k, "unit": unit_str(u), "method": u[0], "role": role_of(u, nav, target, content_units)}
        if u[1]:
            e["region"] = list(u[1])
        pc = edge_pc(nav.B, u, why, chain[k + 1][0]) if k + 1 < len(chain) else None
        if pc is not None:
            e["call_pc"] = pc
        if hop and u == hop["to"]:
            e["role"] = "target" if u == target else "handler"
        if k + 1 < len(chain):
            e["edge_to_next"] = why
        seq.append(e)

    u = case["unit"]
    out = {
        "path_type": "app-shell" if is_shell(route) else "screen",
        "length": {"screens": len(steps), "calls": len(seq)},
        "origin": origin,
        "screen": route,
        "screen_component": screen_component(nav, route, chain),
        "nav": [s["screen"] for s in steps if not is_shell(s["screen"])],
        "nav_steps": hops,
        "trigger": trig,
        "screen_handlers": row_matchers(nav.dex, screens.rows(route)),
        "target_case": {k: v for k, v in {"region": u["region"], "case": u["case"],
                                          "class_ids": u["class_ids"]}.items() if v is not None},
        "call_sequence": [e["unit"] for e in reversed(seq)],          # target -> ... -> screen Content
        "sequence": seq,                                              # screen Content -> ... -> target
        "texts": chain_texts(nav.dex, getattr(screens, "strings", None) or {}, [e["unit"] for e in reversed(seq)],
                             (getattr(nav, "tree", None) or {}).get("composer")),                              # 16.0
    }
    if origin.startswith("entry-point:"):
        out["entry"] = entry_info(nav, screens, origin.split(":", 1)[1], steps[0]["screen"])
    if G.get("guide") is not None:                     # v7: navigation guide (after the v5 keys)
        out.update(G["guide"].plan(out, steps, origin, hops))
    return out


ENTRY = "<entry-point>"


def assemble_entry(nav, eidx, case: dict, e: dict, pkg: str) -> dict:
    """v5: a path from an Android entry point (manifest component lifecycle method, or a framework
    callback) to the target. `registrations` lists the hops where an object whose callback the
    framework runs is created / handed to the framework (listener, Runnable, receiver, ...)."""
    chain, info, comp = e["chain"], e["info"], e["component"]
    seq, regs = [], []
    for k, (u, why) in enumerate(chain):
        x = {"i": k, "unit": unit_str(u), "method": u[0]}
        if u[1]:
            x["region"] = list(u[1])
        ci = eidx.classify(u[0])
        if ci and ci["kind"] in ("lifecycle", "callback"):
            x["framework"] = f"{ci['framework_type']}->{ci['framework_method']}"
        if k + 1 < len(chain):
            x["edge_to_next"] = why
            pc = edge_pc(nav.B, u, why, chain[k + 1][0]) if why.startswith(("call", "creates")) else None
            if pc is not None:
                x["call_pc"] = pc
        if k + 1 < len(chain) and why.startswith(("registers", "creates")):
            nxt = chain[k + 1][0]
            ni = eidx.classify(nxt[0])
            if ni and ni["kind"] == "callback":
                pcs = [pc for cs, pc, _ in nav.B.creators.get(nxt[0].split("->")[0], []) if cs == u[0]]
                pcs += [i.pc for i in (nav.dex.get(u[0]).ins if nav.dex.get(u[0]) else [])
                        if i.op.startswith("invoke-direct") and i.arg.startswith(nxt[0].split("->")[0] + "-><init>")]
                regs.append({"created_in": unit_str(u), "callback": nxt[0],
                             "framework": f"{ni['framework_type']}->{ni['framework_method']}",
                             "handed_to": eidx.registration_api(u[0], pcs[0]) if pcs else None})
        seq.append(x)
    root = chain[0][0]
    entry = {"kind": "component-lifecycle" if e["root"] == "component" else "framework-callback",
             "method": root[0], "framework": f"{info['framework_type']}->{info['framework_method']}"}
    if comp:
        entry["component"] = {k: comp.get(k) for k in ("type", "name", "exported", "launcher", "permission",
                                                        "authorities", "alias_of", "library") if comp.get(k) not in (None, [])}
        acts = sorted({a for f in comp.get("filters", []) for a in f["actions"]})
        if acts:
            entry["component"]["actions"] = acts
        entry["trigger"] = manifest.adb_trigger(pkg, comp, root[0])
    else:
        entry["trigger"] = {"how": "the framework calls this callback once its object is registered; "
                                   "no registering component was found statically"}
    u = case["unit"]
    return {
        "path_type": "entry-point",
        "length": {"screens": 0, "calls": len(seq)},
        "origin": f"entry-point:{entry['kind']}",
        "screen": ENTRY,
        "entry": entry,
        "registrations": regs,
        "cost": e.get("cost"),
        "target_case": {k: v for k, v in {"region": u["region"], "case": u["case"],
                                          "class_ids": u["class_ids"]}.items() if v is not None},
        "call_sequence": [x["unit"] for x in reversed(seq)],          # target -> ... -> entry method
        "sequence": seq,                                              # entry method -> ... -> target
    } | (G["guide"].plan_entry({"entry": entry}) if G.get("guide") is not None else {})


def entry_info(nav, screens, method: str, first: str) -> dict:
    """How the first screen is opened when no screen navigates to it: the method holding the
    navigation (bottom-bar tab handler, start-destination resolver, Navigator implementation). For a
    D8 lambda body, `match` names the synthetic lambda class whose live instance is the tab / button
    handler (as `action.match` does for widgets)."""
    e = next((x for x in nav.entry if x["method"] == method and x.get("to") == first), None)
    info = {"method": method, "opens": first}
    if e:
        info.update({"pc": e["pc"], "kind": e["kind"], "via": e["via"]})
    br = screens.hdex.bridges().get(method, [])
    ms = [m for m in (matcher(nav.dex, c, None) for c, *_ in br) if m]
    if ms:
        info["match"] = list({m["class"]: m for m in ms}.values())
    info["role"] = ("start-destination resolver" if "resolve" in method.lower() or "start" in method.lower()
                    else "lambda (e.g. bottom-bar tab / menu handler)" if "$lambda$" in method or ms
                    else "navigation method called from outside any screen")
    return info


def sort_key(p: dict) -> tuple:
    """Shortest first: fewest screens to pass, then fewest calls; an app-start route before an
    entry-point one, a resolved widget event before anything else."""
    if p.get("path_type") == "entry-point":     # v5: after screen paths; a component root before <app-shell>
        comp = p["entry"]["kind"] == "component-lifecycle"
        return (1 if comp else 3, 0, p["cost"] or 0, p["length"]["calls"], 0, 0, p["entry"]["method"])
    kind_rank = {"ui-event": 0, "ui-event-unresolved": 1, "effect": 2, "composition": 3, "lambda": 4}
    org = 0 if p["origin"] == "app-start" else 1 if p["origin"].startswith("entry-point") else 2
    return (2 if is_shell(p["screen"]) else 0, p["length"]["screens"], p["length"]["calls"], org,
            kind_rank.get(p["trigger"]["kind"], 9), 0, p["screen"])


# ================================================================ one APK
def reset_caches() -> None:
    """Module caches keyed by class name are per APK. A pool worker analyses several APKs in a row, and
    R8full class names (`Lk6/i;`) repeat across apps, so every cache is cleared before each APK."""
    from cslib import detect, screens
    detect._CL_CACHE.clear()
    detect._SINGLETON_NAMES = None
    screens._SINGLETONS.clear()
    screens._FIELDS.clear()
    screens.UNRESOLVED.clear()
    _ID_FIELD.clear()


def run_apk(apk_path: Path, seed: Path, out_dir: Path, a) -> dict:
    from androguard.misc import AnalyzeAPK
    reset_caches()
    T: dict = {}
    t0 = time.time()
    targets = list(dict.fromkeys(x.strip() for x in seed.read_text().splitlines() if x.strip() and not x.startswith("#")))
    apk, dex_list, dx = AnalyzeAPK(str(apk_path))
    T["load"] = time.time() - t0
    pkg = apk.get_package()
    stem = apk_path.stem
    od = out_dir / pkg / stem
    od.mkdir(parents=True, exist_ok=True)
    log = lambda m: print(f"[{pkg}] {m}", flush=True)  # noqa: E731
    log(f"{apk_path.name}: {len(targets)} targets, APK loaded in {T['load']:.1f}s")

    t = time.time()
    tree_path = od / f"{stem}.ui-tree.json"
    if tree_path.is_file() and not a.rebuild_tree:
        tree = json.loads(tree_path.read_text())
    else:
        tree = build_ui_tree(apk_path, apk, dex_list, dx, None if a.no_cwdb else a.cwdb_path)
        tree_path.write_text(json.dumps(tree, indent=1))
    T["ui_tree"] = time.time() - t
    if not tree.get("composer"):
        log("no Composer: not a Compose APK, every target has no path")

    t = time.time()
    dex = Dex.from_analysis(apk, dx)
    nav = navigation.build(dex, tree, apk.get_main_activity(), apk.get_activities())
    hdex = HDex.from_analysis(apk, dx, dex.by_class)
    screens = Screens(nav, hdex, load_strings(apk))
    comps = manifest.components(apk)
    # v13: activities (manifest names; the launcher through its alias when it has one) for the per-activity shells
    launcher = next((c.get("alias_of") or c["name"] for cl in comps.values() for c in cl
                     if c.get("type") == "activity" and c.get("launcher")), None) or apk.get_main_activity()
    screens.set_activities(launcher, [c.get("alias_of") or c["name"] for cl in comps.values() for c in cl
                                      if c.get("type") == "activity"])
    try:                                                                          # v9: KMP Res.string keys
        compose_res.COMPOSE = compose_res.ComposeStrings(dex, dx, str(apk_path))
    except Exception as ex:                                                       # never lose the APK over labels
        compose_res.COMPOSE = None
        log(f"compose resources not read: {ex!r}")
    T["navigation"] = time.time() - t
    log(f"ui-tree {len(tree['nodes'])} nodes ({T['ui_tree']:.1f}s); navigation {len(nav.dests)} routes, "
        f"{len(nav.edges)} edges, start {sorted(nav.starts)} ({T['navigation']:.1f}s)")

    hdex.composer = tree.get("composer")
    hdex.bridges()                                   # D8 lambda bridge index: once, before the fork
    t = time.time()
    shells = screens.shell_index()                   # v13: once, before the fork
    T["shells"] = time.time() - t
    log("shells: " + ", ".join(f"{r} {len(x['units'])} units" + (" (truncated)" if x["tree"].get("_truncated") else "")
                               for r, x in shells.items()))
    if screens.shell_errors:
        log(f"shell errors: {screens.shell_errors}")
    t = time.time()
    eidx = EntryIndex(dex, nav.B, comps, pkg) if a.entry_paths > 0 else None
    T["entry_index"] = time.time() - t
    G.update(nav=nav, screens=screens, args=a, entries=eidx)
    jobs = max(1, min(a.jobs, len(targets)))
    ctx = mp.get_context("fork")

    # phase 1: targets in parallel
    t = time.time()
    if jobs > 1:
        with ctx.Pool(jobs) as pool:
            found = pool.map(search_target, targets, chunksize=1)
    else:
        found = [search_target(s) for s in targets]
    T["search"] = time.time() - t

    # v13: shell chains that start at a composable no activity tree holds: that composable becomes a shell root
    orphans = collections.defaultdict(list)
    for f in found:
        for c in f["cases"]:
            for p in c["paths"]:
                if is_shell(p["route"]) and p["chain"] and p["chain"][0][0][0] not in (shells.get(p["route"]) or {}).get("units", ()):
                    orphans[p["route"]].append(p["chain"][0][0])
    n_orph = {r: screens.add_shell_roots(r, us) for r, us in orphans.items()}
    if any(n_orph.values()):
        log("shell roots added from chains: " + ", ".join(f"{r} +{n}" for r, n in n_orph.items() if n))

    # phase 2: every screen a path touches (target screens + nav screens before them), in parallel
    t = time.time()
    route_steps = {}
    for f in found:
        for c in f["cases"]:
            for p in c["paths"]:
                if p["route"] not in route_steps:
                    route_steps[p["route"]] = ([{"screen": p["route"], "edge": None, "chain": None, "hop": None}],
                                               "app-start") if is_shell(p["route"]) else nav_steps(nav, p["route"])
    need = sorted({s["screen"] for st, _ in route_steps.values() for s in st})
    if need:
        if jobs > 1 and len(need) > 1:
            with ctx.Pool(min(jobs, len(need))) as pool:
                got = pool.map(screen_rows, need, chunksize=1)
        else:
            got = [screen_rows(r) for r in need]
        for r, rows, _ in got:
            screens._rows[r] = rows
    T["screens"] = time.time() - t

    # phase 3: assemble + sort (cheap, in the parent); v7 guide built here (needs the phase-2 rows)
    t = time.time()
    G["guide"] = None if a.no_guide else Guide(nav, screens, pkg, apk.get_main_activity(), comps, SHELL, ENTRY)
    if G["guide"] is not None:
        G["guide"].strtab = string_table(apk)
        G["guide"].clickables = Clickables(nav, screens.strings, G["guide"].string_res, compose_res.COMPOSE)   # v10
    instr, per_target, nav_cache = {}, [], {}
    for f in found:
        paths = []
        for c in f["cases"]:
            for p in c["paths"]:
                steps, origin = route_steps[p["route"]]
                try:
                    paths.append(assemble(nav, screens, c, p, steps, origin, nav_cache))
                except Exception as ex:
                    tb = traceback.extract_tb(ex.__traceback__)[-1]
                    f.setdefault("assembly_errors", []).append(f"{ex!r} at {Path(tb.filename).name}:{tb.lineno}")
            for e in c.get("entry_paths", []):
                try:
                    paths.append(assemble_entry(nav, eidx, c, e, pkg))
                except Exception as ex:
                    f.setdefault("assembly_errors", []).append(f"entry: {ex!r}")
        paths.sort(key=sort_key)
        if G.get("guide") is not None:
            mark_attribution(paths)
            # S9: rank by dynamic cost; origin `unreachable` last with a skip_reason (stable: v5 order breaks ties)
            for p in paths:
                if p.get("origin") == "unreachable":
                    p["skip_reason"] = ("no navigation chain from the start route reaches this screen (origin "
                                        "unreachable): try only after every reachable path")
            paths.sort(key=lambda p: (p.get("origin") == "unreachable", p.get("dyn_cost", 99)))
        total = len(paths)
        if a.max_paths > 0 and len(paths) > a.max_paths:
            keep = paths[:a.max_paths]
            # 13.0: the cap must not drop a target's UI paths behind its entry-point paths. Composition gates
            # raise a UI path's dyn_cost, an entry-point path always costs 1: with 20 entry-point paths ahead
            # a target lost every UI path (ViMusic, Breezy Weather, Nonius ...). UI_RESERVE of them always stay.
            ui_all = [p for p in paths if p.get("path_type") != "entry-point"]
            kept_ids = {id(p) for p in keep}
            n_ui = sum(1 for p in keep if p.get("path_type") != "entry-point")
            add = [p for p in ui_all if id(p) not in kept_ids][:max(0, min(len(ui_all), UI_RESERVE) - n_ui)]
            if add:
                ep = [p for p in keep if p.get("path_type") == "entry-point"]
                drop = {id(p) for p in ep[max(0, len(ep) - len(add)):]}
                order = {id(p): k for k, p in enumerate(paths)}
                keep = sorted([p for p in keep if id(p) not in drop] + add, key=lambda p: order[id(p)])
            paths = keep
        instr[f["target"]] = {f"path_{i}": {"rank": i, **p} for i, p in enumerate(paths)}
        per_target.append({
            "target": f["target"], "paths": len(paths), "paths_before_cap": total,
            "error": f.get("error"), "assembly_errors": f.get("assembly_errors"),
            "seconds": f["seconds"],
            "screens": sorted({p["screen"] for p in paths}),
            "trigger_kinds": dict(collections.Counter(p["trigger"]["kind"] if "trigger" in p else p["path_type"]
                                                      for p in paths)),
            "path_types": dict(collections.Counter(p["path_type"] for p in paths)),
            "entry_roots": sorted({p["entry"]["method"] for p in paths if p["path_type"] == "entry-point"}),
            "cases": [{"case": c["unit"]["case"], "class_ids": c["unit"]["class_ids"], "region": c["unit"]["region"],
                       "paths": len(c["paths"]), "raw_screen_paths": c.get("raw_paths"),
                       "variants_dropped": c.get("variants_dropped"), "slice_units": c.get("slice_units"),
                       "slice_truncated": c.get("slice_truncated"), "error": c.get("error"),
                       "non_ui_entries": c.get("other", []), "entry_paths": len(c.get("entry_paths", [])),
                       "entry_terminals": c.get("entry_terminals", {})} for c in f["cases"]]})
    T["assemble"] = time.time() - t

    with_paths = sum(1 for x in per_target if x["paths"])
    instr_path = od / f"{stem}-instr.json"
    # 8.0: <stem>-instr.json is the normalised file ("version": 7); the per-path layout of v5..7.x is written as
    # <stem>-instr-legacy.json only on request (--instr-format legacy | both), or when the guide is off
    if a.instr_format in ("both", "legacy") or G.get("guide") is None:
        legacy = instr_path if G.get("guide") is None else od / f"{stem}-instr-legacy.json"
        legacy.write_text(json.dumps(instr, indent=1, default=str))
    if a.instr_format in ("both", "v7") and G.get("guide") is not None:
        norm = normalize(instr, G["guide"].page_graph(), pkg, VERSION, G["guide"].used_strings)
        instr_path.write_text(json.dumps(norm, separators=(",", ":"), default=str))
    summary = {
        "tool": TOOL, "version": VERSION, "apk": str(apk_path), "package": pkg, "seed": str(seed),
        "main_activity": apk.get_main_activity(), "targets": len(targets), "targets_with_paths": with_paths,
        "paths": sum(x["paths"] for x in per_target),
        "navigation": {"routes": len(nav.dests), "edges": len(nav.edges), "app_start": sorted(nav.starts),
                       "destination_kinds": dict(collections.Counter(d.kind for d in nav.dests)),
                       "route_list": sorted({d.route for d in nav.dests}),
                       "unresolved_route_registrations": getattr(nav, "unresolved_routes", {}),
                       "hosts": getattr(nav, "hosts", []),
                       "entry_points": [{k: e.get(k) for k in ("method", "pc", "to", "kind")} for e in nav.entry],
                       "screens_analysed": len(need),
                       "graph": [{"from": e["from"], "to": e["to"], "kind": e["kind"]} for e in nav.edges]},
        "entry_points": {
            "components": {t: sum(1 for v in comps.values() for c in v if c["type"] == t)
                           for t in ("activity", "service", "receiver", "provider", "application")},
            "framework_model": eidx.fw.meta if eidx else None,
            "targets_with_entry_path": sum(1 for x in per_target if x["path_types"].get("entry-point")),
            "root_kinds": dict(collections.Counter(p["entry"]["component"]["type"] if p["entry"].get("component")
                                                   else "callback" for v in instr.values() for p in v.values()
                                                   if p["path_type"] == "entry-point")),
        },
        "guide": guide_stats(instr) if G.get("guide") is not None else None,
        "page_graph": G["guide"].page_graph() if G.get("guide") is not None else None,
        "frida_runtime": frida_runtime(dex),
        "nav_runtime": nav_runtime(dex, nav),
        "settings": {k: getattr(a, k) for k in ("max_paths", "search_paths", "variants", "max_len", "max_depth",
                                               "max_units", "no_cwdb", "shell", "entry_paths", "no_guide", "instr_format", "jobs",
                                               "apk_jobs")},
        "seconds": {k: round(v, 1) for k, v in T.items()} | {"total": round(time.time() - t0, 1)},
        "per_target": per_target,
    }
    (od / f"{stem}-summary.json").write_text(json.dumps(summary, indent=1, default=str))
    log(f"{with_paths}/{len(targets)} targets with paths ({summary['entry_points']['targets_with_entry_path']} "
        f"with an entry-point path), {summary['paths']} paths; "
        f"search {T['search']:.1f}s, screens {T['screens']:.1f}s ({len(need)}), total {summary['seconds']['total']}s")
    log(f"-> {instr_path}")
    return summary


def mark_attribution(paths: list) -> None:
    """v7: the same call chain attributed to several screens. This happens when it starts in a Content method
    that several destinations register without class-id regions (R8-merged lambda, Navigation 3 entry
    provider): statically, any of them can be the target screen. target_screen gets `attribution` (unique /
    ambiguous) and, when ambiguous, the `screen_candidates` the dynamic phase has to try."""
    by_chain = collections.defaultdict(set)
    for p in paths:
        if p.get("path_type") == "screen":
            by_chain[tuple(p["call_sequence"])].add(p["screen"])
    for p in paths:
        if p.get("path_type") != "screen" or "target_screen" not in p:
            continue
        cand = by_chain[tuple(p["call_sequence"])]
        p["target_screen"]["attribution"] = "ambiguous" if len(cand) > 1 else "unique"
        if len(cand) > 1:
            p["target_screen"]["screen_candidates"] = sorted(cand)
            p["target_screen"]["why"] = ("the call chain starts in a Content method shared by these destinations "
                                         "(no class-id region per destination): the target is on one of them")


def guide_stats(instr: dict) -> dict:
    """v7: counts over the navigation guide of every kept path."""
    P = [p for v in instr.values() for p in v.values() if "plan" in p]
    acts = collections.Counter(a["action"] for p in P for s in p["plan"] for a in s.get("actions", []))
    bl = [b for p in P for s in p["plan"] for b in s.get("blockers", []) if b.get("blocking", True)]
    return {"paths_with_plan": len(P), "screens": len({s["screen_id"] for p in P for s in p["plan"]}),
            "components": len({c["component_id"] for p in P for s in p["plan"] for c in s.get("layout", [])}),
            "actions": dict(acts), "action_types": sorted(ACTIONS),
            "blockers": len(bl), "blockers_with_enabler": sum(1 for b in bl if b.get("enabled_by")),
            "blocker_categories": dict(collections.Counter(b.get("category") for b in bl)),
            "verdicts": dict(collections.Counter(v for p in P for v in p.get("guide_summary", {}).get("verdicts", []))),
            "target_screen_attribution": dict(collections.Counter((p.get("target_screen") or {}).get("attribution")
                                                                  for p in P if p.get("path_type") == "screen"))}


def frida_runtime(dex) -> dict:
    """Compose runtime classes for the dynamic part; some apps lack them (compose_runtime exits)."""
    try:
        return compose_runtime.detect(dex)
    except (Exception, SystemExit) as ex:
        return {"error": str(ex)}


def nav_runtime(dex, nav) -> dict:
    """14.0: the Navigation-Compose controller classes of this APK, for the dynamic part: it reads the live back
    stack from their instances (which page is shown) and can call their `navigate`. No names are used (R8 renames
    `androidx.navigation.NavHostController`): a controller is a reference-type parameter of a NavHost call (the
    host calls `navigation.build` found through compose-widget-db) whose class, or a superclass in the DEX, has a
    field of type android.app.Activity and one of type android.content.Context (NavController keeps both).
    Navigation 3 has no controller: its hosts are listed with their start key only."""
    from cslib.dex import params_of
    cand, nav3 = collections.Counter(), []
    dot = lambda c: c[1:-1].replace("/", ".")  # noqa: E731

    def fields(cls: str) -> set:
        ci = dex.class_info(cls)
        try:
            return {f.get_descriptor() for f in ci.get_fields()} if ci is not None else set()
        except Exception:
            return set()

    def chain(cls: str) -> list[str]:
        out, c = [], cls
        while c and len(out) < 6:
            ci = dex.class_info(c)
            if ci is None:
                break
            out.append(c)
            c = ci.get_superclassname()
        return out

    def is_controller(cls: str) -> bool:
        fs = set()
        for c in chain(cls):
            fs |= fields(c)
        return "Landroid/app/Activity;" in fs and "Landroid/content/Context;" in fs
    for h in getattr(nav, "hosts", None) or []:
        if h.get("host") == "NavDisplay":
            # 15.0: the method the host calls (`callee`): the dynamic part hooks it and finds, among its arguments,
            # the list of route keys (the back stack) on every recomposition
            e = {k: h.get(k) for k in ("method", "pc", "start_key", "activity")}
            m = dex.get(h.get("method") or "")
            ins = next((i for i in m.ins if i.pc == h.get("pc")), None) if m is not None else None
            if ins is not None and ins.op.startswith("invoke") and "->" in ins.arg and "(" in ins.arg:
                cls, rest = ins.arg.split("->", 1)
                e["callee"] = {"cls": dot(cls), "name": rest.split("(", 1)[0],
                               "params": ["(" + rest.split("(", 1)[1].split(")")[0] + ")"],
                               "static": ins.op.startswith("invoke-static")}
            nav3.append(e)
            continue
        m = dex.get(h.get("method") or "")
        ins = next((i for i in m.ins if i.pc == h.get("pc")), None) if m is not None else None
        if ins is None or not ins.op.startswith("invoke") or "(" not in ins.arg:
            continue
        for t in params_of("(" + ins.arg.split("(", 1)[1]):
            if t.startswith("L") and not t.startswith(("Ljava/", "Lkotlin/")) and is_controller(t):
                cand[t] += 1
    # 15.0: route of every typed destination by its key class (a Navigation 3 back stack holds these objects)
    keys = {}
    for d in (getattr(nav, "by_route", None) or {}).values():
        c = (d.registration or {}).get("class")
        if c and d.kind in ("type-safe", "nav3-entry") and c.startswith("L"):
            keys.setdefault(dot(c), d.route)
    return {"controllers": [dot(c) for c, _ in cand.most_common()],
            "controller_bases": sorted({dot(chain(c)[-1]) for c in cand if chain(c)}),
            "navigation3_hosts": nav3,
            "route_keys": keys,
            "note": "controllers: classes whose live instances hold the navigation back stack (found by shape)"}


_TEXT_CACHE: dict = {}
# a literal that reads like a label: starts with a capital, at most 5 words, no code / log punctuation
_UI_TEXT = re.compile(r"^[A-Z][A-Za-z0-9'&?!+-]*( [A-Za-z0-9'&?!+-]+){0,4}[?!]?$")
_LOG_WORD = re.compile(r"\b(error|fail\w*|invalid|exception|cannot|could|null|must|expected|should|unable|called|missing|"
                       r"illegal|deprecated|ignoring|unknown|not|already|unexpected|wrong|only|require[sd]?)\b", re.I)
_LIB_UNIT = re.compile(r"^L(com/google/android/gms|com/google/firebase|com/google/android/datatransport|kotlin|kotlinx|java|"
                       r"android/|androidx/(?!compose/material)|okhttp3|okio|retrofit2|io/ktor|coil|com/squareup)/")


def chain_texts(dex, strings: dict, units: list[str], composer: str | None = None, cap: int = 8) -> list[str]:
    """16.0: what the code on the way to the target shows on screen: the default-locale value of every string
    resource id, and every string literal that reads like a label, in the methods of the call chain (`units`:
    target first; a unit `sig@lo-hi` is one case of an R8-merged lambda: only its pc range). Resources first,
    nearest to the target first. Names are obfuscated, these texts are not: they are what a person (or an LLM) can
    look for on the screen. Only composition code counts (a method that takes or uses the Composer): the chain
    often runs on into library code, whose literals are log messages (Habitized: 30 paths got GMS certificate
    errors). Library units with a readable name are skipped as well."""
    res: list[str] = []
    lit: list[str] = []
    for unit in units[:16]:
        if _LIB_UNIT.match(unit):
            continue
        if unit not in _TEXT_CACHE:
            m = re.search(r"@(\d+)-(\d+)$", unit)
            sig = unit[:m.start()] if m else unit
            lo, hi = (int(m.group(1)), int(m.group(2))) if m else (0, 1 << 30)
            meth = dex.get(sig)
            r_, l_ = [], []
            ui = meth is not None and (not composer or composer in sig
                                       or any(composer in (i.arg or "") for i in meth.ins if lo <= i.pc <= hi))
            for i in (meth.ins if ui else []):
                if not (lo <= i.pc <= hi):
                    continue
                if i.op.startswith("const-string"):
                    v = (i.arg or "").strip()
                    # not an identifier (`ImageVector`, `DatePickerDisplayModeAnimation`) or an animation label
                    if 3 <= len(v) <= 40 and _UI_TEXT.match(v) and not _LOG_WORD.search(v) and v not in l_ \
                            and not re.match(r"^[A-Z][a-z0-9]+([A-Z][a-z0-9]*)+$|^Built-in ", v):
                        l_.append(v)
                elif i.op.startswith("const") and not i.op.startswith("const-class"):
                    try:
                        t = strings.get(int(i.arg, 0))
                    except (TypeError, ValueError):
                        t = None
                    t = (t or "").strip()
                    if 2 < len(t) <= 80 and "\n" not in t and t not in r_:
                        r_.append(t)
            _TEXT_CACHE[unit] = (r_[:8], l_[:6])
        r_, l_ = _TEXT_CACHE[unit]
        res += [t for t in r_ if t not in res]
        lit += [t for t in l_ if t not in lit and t not in res]
    return (res + lit)[:cap]


def find_apk(root: Path, pkg: str, variant: str) -> Path | None:
    d = root / pkg / variant
    apks = sorted(d.glob("*.apk")) if d.is_dir() else []
    return apks[0] if apks else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_argument_group("input")
    src.add_argument("--seed", type=Path, action="append", default=[], help="<package>.seed file (repeatable)")
    src.add_argument("--seed-dir", type=Path, help="every *.seed in this folder")
    src.add_argument("--apk", type=Path, help="APK for a single --seed (else found under --apk-root)")
    src.add_argument("--apk-root", type=Path, default=HERE.parents[1] / "temp" / "apks",
                     help="<root>/<package>/<variant>/*.apk (default: <repo>/temp/apks)")
    src.add_argument("--variant", default="release-noR8", help="build variant folder (default release-noR8)")
    ap.add_argument("-o", "--out-dir", type=Path, default=None, help=f"default: <repo>/out/{TOOL}/{OUT_VERSION}/<variant>")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4,
                    help="total worker processes (default: CPUs); split between the APKs run at once")
    ap.add_argument("-P", "--apk-jobs", type=int, default=3,
                    help="APKs analysed at the same time (default 3; each holds one androguard analysis, ~2-5 GB)")
    ap.add_argument("--max-paths", type=int, default=20, help="paths kept per target after sorting (0 = all)")
    ap.add_argument("--search-paths", type=int, default=800, help="raw call chains enumerated per target case")
    ap.add_argument("--variants", type=int, default=1, help="call-chain variants per (screen, trigger)")
    ap.add_argument("--max-len", type=int, default=30, help="max units in one call chain")
    ap.add_argument("--max-depth", type=int, default=22, help="backward search depth")
    ap.add_argument("--max-units", type=int, default=20000, help="backward search size")
    ap.add_argument("--max-other", type=int, default=10, help="non-UI entry points listed per case (summary)")
    ap.add_argument("--cwdb-path", type=Path, default=CWDB_DEFAULT,
                    help="compose-widget-db SQLite (default: data/compose_widgets.sqlite next to this script)")
    ap.add_argument("--no-cwdb", action="store_true", help="do not name library widgets from compose-widget-db")
    ap.add_argument("--no-shell", dest="shell", action="store_false",
                    help="no <app-shell> fallback paths (UI outside every destination)")
    ap.add_argument("--rebuild-tree", action="store_true", help="ignore a cached ui-tree in the output folder")
    ap.add_argument("--entry-paths", type=int, default=5,
                    help="v5: paths from Android entry points (component lifecycle / framework callback) kept per "
                         "target case (0 = off: UI paths only, as version 2)")
    ap.add_argument("--instr-format", choices=("v7", "legacy", "both"), default="v7",
                    help="8.0: v7 (default) = <stem>-instr.json in the normalised shape (version 7); legacy = the "
                         "per-path layout of v5..7.x as <stem>-instr-legacy.json; both = the two files")
    ap.add_argument("--no-guide", action="store_true",
                    help="v7: do not add the navigation guide (target_screen / screen_path / plan) to the paths")
    a = ap.parse_args()

    seeds = list(a.seed) + (sorted(a.seed_dir.glob("*.seed")) if a.seed_dir else [])
    if not seeds:
        ap.error("give --seed or --seed-dir")
    if a.apk and len(seeds) != 1:
        ap.error("--apk needs exactly one seed")
    out = a.out_dir or default_out() / OUT_VERSION / a.variant
    work = []
    for s in seeds:
        apk = a.apk or find_apk(a.apk_root, s.name.removesuffix(".seed"), a.variant)
        if apk is None:
            print(f"[{s.stem}] no APK under {a.apk_root}/{s.stem}/{a.variant}: skipped", flush=True)
            continue
        work.append((apk.resolve(), s, out))
    apk_jobs = max(1, min(a.apk_jobs or 1, len(work)))
    a.jobs = max(1, a.jobs // apk_jobs)                       # CPU budget split between APKs
    t0 = time.time()
    if apk_jobs > 1:
        import concurrent.futures as cf
        with cf.ProcessPoolExecutor(apk_jobs, mp_context=mp.get_context("fork")) as ex:
            res = list(ex.map(apk_job, [(w, a) for w in work]))
    else:
        res = [apk_job((w, a)) for w in work]
    ok = sum(1 for r in res if r)
    print(f"done: {ok}/{len(work)} APKs ({len(seeds)} seeds) in {time.time() - t0:.1f}s -> {out}")


def apk_job(arg) -> bool:
    (apk, seed, out), a = arg
    try:
        run_apk(apk, seed, out, a)
        return True
    except (Exception, SystemExit):
        print(f"[{seed.stem}] FAILED\n{traceback.format_exc()}", flush=True)
        return False


if __name__ == "__main__":
    main()
