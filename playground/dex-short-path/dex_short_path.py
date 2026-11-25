"""dex-short-path: all UI trigger paths from a Compose widget to a target method, ranked by how
hard they are to drive automatically.

Given a `ui-tree.json` (from ../ui-tree) and a target method, it builds the widget / call graph
(../ui-graph model), enumerates every path from a screen's root composable, through the widget whose
handler reaches the target, down to the target method, and sorts the paths by a penalty score:

  entry     the path starts at an entry a test can't fire (BOOT_COMPLETED, push, widget, shortcut)
  locator   a widget step lacks a usable locator (no text / contentDescription / testTag, or it is
            a list / loop item with no stable index)
  guard     a step is behind an unsatisfiable / out-of-scope guard (OTP, payment, camera,
            biometric, permission, live server data)
  external  a step hands off to another app (share sheet, file / photo picker, browser, camera)

Lowest penalty + shortest path first: the easiest way to reach the target. With `--apk` the guard /
external / locator checks read the DEX; `--mapping` adds original names (labels only); `--nav`
(a ../ui-navigation-path JSON) sharpens the entry check.

Standalone: dslib/{dex,mapping,graph,score}.py are copied from ../ui-navigation-path and ../ui-graph.

usage: python dex_short_path.py <ui-tree.json> --target <sig | Lcls;->name | substring>
          [--apk app.apk] [--mapping mapping.txt] [--nav navigation-path.json]
          [--max-paths 200] [--cutoff 14] [--out-dir output]
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import rustworkx as rx

from dslib.graph import app_roots, build, short
from dslib import score as S
from dslib.bridge import bridge, resolve_dex_targets

# penalty weights per family (per offending step; levels 0-2 scale the weight)
W_ENTRY, W_LOCATOR, W_GUARD, W_EXTERNAL = 50, 8, 20, 40
W_LEN = 1                                               # tie-break: prefer shorter paths


def resolve_target(G, target: str, mp) -> list[int]:
    g = G.g
    methods = [i for i in g.node_indices() if g[i]["type"] == "method"]
    exact = [i for i in methods if g[i]["id"] == target]
    if exact:
        return exact
    # Lcls;->name  (no descriptor)
    byname = [i for i in methods if short(g[i]["id"]) == target or g[i]["id"].split("(")[0] == target]
    if byname:
        return byname
    if mp is not None:                                  # original (deobfuscated) name / substring
        om = [i for i in methods if (o := mp.method(g[i]["id"])) and (o == target or target in o)]
        if om:
            return om
    sub = [i for i in methods if target in g[i]["id"]]
    return sub


INTERACTIVE = ("Button", "IconButton", "TextButton", "OutlinedButton", "ElevatedButton",
               "FilledTonalButton", "FloatingActionButton", "Fab", "Card", "Chip", "ListItem",
               "Tab", "Switch", "Checkbox", "RadioButton", "Slider", "TextField", "Clickable",
               "clickable", "Selectable", "selectable", "toggleable", "NavigationBarItem",
               "NavigationRailItem", "MenuItem", "DropdownMenuItem")


def is_interactive(node: dict) -> bool:
    if node.get("handlers"):
        return True
    name = node.get("name") or ""
    return any(k in name for k in INTERACTIVE)


def widget_steps(G, path_ids: list[str], interactive_only=False) -> list[dict]:
    g = G.g
    out = []
    for nid in path_ids:
        d = g[G.idx[nid]]
        if d["type"] == "widget":
            node = {"id": nid, "name": d.get("name"), "method": d.get("method"), "idx": d.get("idx"),
                    "text": d.get("text") or [], "handlers": d.get("handlers") or [],
                    "interactive": is_interactive(d)}
            if not interactive_only or node["interactive"]:
                out.append(node)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ui_tree")
    ap.add_argument("--target", required=True)
    ap.add_argument("--apk")
    ap.add_argument("--mapping")
    ap.add_argument("--nav")
    ap.add_argument("--app-prefix", action="append", default=[])
    ap.add_argument("--max-paths", type=int, default=200)
    ap.add_argument("--cutoff", type=int, default=14, help="max nodes in a path")
    ap.add_argument("--bridge", action="store_true",
                    help="experimental: reach a non-composable target through the DEX call graph "
                         "(the appended call tail is approximate under R8)")
    ap.add_argument("--allow-no-trigger", action="store_true",
                    help="keep paths with no interactive (tappable) widget step")
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()
    t0 = time.time()

    data = json.loads(Path(a.ui_tree).read_text())
    G = build(data)
    g = G.g
    dex = S.Dex(a.apk) if a.apk else None
    strings = S.load_strings(a.apk) if a.apk else {}
    loc = S.Locators(dex, strings) if dex else None
    nav = json.loads(Path(a.nav).read_text()) if a.nav else None
    mp = None
    if a.mapping:
        from dslib.mapping import Mapping
        pkg = data.get("package") or ""
        prefixes = [".".join(pkg.split(".")[:2]) + "."] + [p.rstrip(".") + "." for p in a.app_prefix]
        want = {g[i]["id"].split("->")[0] for i in g.node_indices() if g[i]["type"] == "method"}
        mp = Mapping(a.mapping, want, prefixes)

    targets = resolve_target(G, a.target, mp)
    tails: dict[str, list[str]] = {}            # proxy-node sig -> [node, ..., real target] (DEX hops)
    dex_targets = []
    if not targets:
        if not a.bridge:
            raise SystemExit(f"target {a.target!r} is not a composable / graph node. Use --bridge "
                             f"(experimental) to reach a plain function through the DEX call graph.")
        if dex is None:
            raise SystemExit(f"target {a.target!r} is not a graph node; pass --apk with --bridge")
        graph_methods = {g[i]["id"] for i in g.node_indices() if g[i]["type"] == "method"}
        mp_full = mp
        if a.mapping and mp is not None:            # the graph-scoped mapping omits non-UI classes
            from dslib.mapping import Mapping as _M
            mp_full = _M(a.mapping, set(dex.by_class), mp.prefixes)
            mp = mp_full                            # use full labels everywhere once bridging
        dex_targets = resolve_dex_targets(dex, a.target, mp_full)
        if not dex_targets:
            raise SystemExit(f"target {a.target!r} not found in the graph or the DEX")
        prefixes = []
        if mp is not None:
            prefixes = mp.prefixes
        tails = bridge(dex, dex_targets, graph_methods, prefixes)
        targets = [G.idx[sig] for sig in tails if sig in G.idx]
        if not targets:
            raise SystemExit(f"target {a.target!r} found in the DEX but no UI widget reaches it "
                             f"(checked {len(dex_targets)} method(s))")

    roots = app_roots(G)
    # relevant slice: nodes on some root -> target route (ancestors of a target, minus external)
    relevant = set()
    for t in targets:
        relevant |= rx.ancestors(g, t) | {t}
    relevant = {i for i in relevant if g[i]["origin"] != "external"}
    roots_r = [r for r in roots if r in relevant]
    keep = sorted(relevant | set(roots_r))
    sub, nmap = g.subgraph_with_nodemap(keep)             # nmap: new -> old
    old_of = {new: old for new, old in nmap.items()}
    new_of = {old: new for new, old in old_of.items()}

    # enumerate paths root -> target in the slice, bounded
    raw_paths, seen = [], set()
    for t in targets:
        tn = new_of.get(t)
        if tn is None:
            continue
        for r in roots_r:
            rn = new_of.get(r)
            if rn is None or not rx.has_path(sub, rn, tn):
                continue
            for p in rx.all_simple_paths(sub, rn, tn, cutoff=a.cutoff):
                ids = tuple(sub[n]["id"] for n in p)
                if ids not in seen:
                    seen.add(ids)
                    raw_paths.append(list(ids))
                    if len(raw_paths) >= a.max_paths * 6:
                        break
            if len(raw_paths) >= a.max_paths * 6:
                break

    scored = []
    for ids in raw_paths:
        nodes = [g[G.idx[x]] for x in ids]
        root_sig = ids[0]
        widgets = widget_steps(G, ids, interactive_only=True)
        tail = tails.get(ids[-1], [])                # DEX hops from the proxy node to the real target
        tail_hops = tail[1:] if tail else []
        # guard / external are scored on the app composables on the path only; the DEX tail is
        # library glue under R8 and would add false flags
        method_sigs = [x for x in ids if g[G.idx[x]]["type"] == "method"]

        reasons, pen = [], 0
        e_lvl, e_why = S.entry_penalty(root_sig, nav, nodes[0].get("label") or "")
        if e_lvl:
            pen += W_ENTRY * e_lvl
            reasons.append({"family": "entry", "level": e_lvl, "why": e_why, "at": root_sig})

        for w in widgets:
            if loc:
                lvl, kind = loc.widget(w)
            else:
                lvl, kind = (0, "text") if w["text"] else (1, "type+index (no APK)")
            if lvl:
                pen += W_LOCATOR * lvl
                reasons.append({"family": "locator", "level": lvl, "why": f"{w['name']}: {kind}", "at": w["id"]})

        if dex:
            for sig in method_sigs:
                gl, gw = S.guard_risk(dex, sig)
                if gl:
                    pen += W_GUARD * gl
                    reasons.append({"family": "guard", "level": gl, "why": gw, "at": sig})
                xl, xw = S.external_app(dex, sig)
                if xl:
                    pen += W_EXTERNAL * xl
                    reasons.append({"family": "external", "level": xl, "why": xw, "at": sig})

        if not widgets and not a.allow_no_trigger:
            continue                                     # no tappable step on this path: not actionable
        pen += W_LEN * len(ids)
        route = S.route_of(nav, root_sig)
        scored.append({
            "penalty": pen, "length": len(ids), "n_widgets": len(widgets),
            "root": root_sig, "root_original": mp.method(root_sig) if mp else None, "route": route,
            "target": (tail[-1] if tail else ids[-1]),
            "target_original": mp.method(tail[-1] if tail else ids[-1]) if mp else None,
            "dex_tail": tail_hops,
            "trigger_widget": (widgets[-1] if widgets else None),
            "widgets": widgets, "reasons": reasons,
            "path": [{"id": x, "type": g[G.idx[x]]["type"],
                      "label": g[G.idx[x]].get("name") or g[G.idx[x]].get("label"),
                      "original": (mp.method(x) if mp and g[G.idx[x]]["type"] == "method" else None)}
                     for x in ids]
                    + [{"id": x, "type": "dex", "label": short(x),
                        "original": (mp.method(x) if mp else None)} for x in tail_hops],
        })
    scored.sort(key=lambda s: (s["penalty"], s["length"]))
    # dedupe paths that share trigger widget + target + root (they differ only in internal layout
    # nodes); keep the cheapest. Distinct trigger widgets are the actionable choices.
    seen_key, deduped = set(), []
    for sc in scored:
        tw = sc["trigger_widget"]
        key = (sc["root"], sc["target"], tw["id"] if tw else None)
        if key in seen_key:
            continue
        seen_key.add(key)
        deduped.append(sc)
    scored = deduped[:a.max_paths]

    best = scored[0] if scored else None
    out = {
        "apk": data.get("apk"), "package": data.get("package"),
        "target_query": a.target,
        "targets": ([{"id": s_, "original": mp.method(s_) if mp else None} for s_ in dex_targets]
                    if dex_targets else
                    [{"id": g[t]["id"], "original": mp.method(g[t]["id"]) if mp else None} for t in targets]),
        "bridged_through_dex": bool(dex_targets), "experimental_bridge": bool(dex_targets),
        "bridge_nodes": len(tails),
        "bridge_note": ("the DEX call tail after the trigger widget is approximate (R8 reverse "
                        "reachability); the UI path up to the widget is from the composition graph")
                       if dex_targets else None,
        "roots_reaching_target": len(roots_r), "paths_found": len(raw_paths), "paths_kept": len(scored),
        "capped": len(raw_paths) >= a.max_paths * 6,
        "weights": {"entry": W_ENTRY, "locator": W_LOCATOR, "guard": W_GUARD, "external": W_EXTERNAL, "length": W_LEN},
        "best": {k: best[k] for k in ("penalty", "length", "route", "root", "target", "reasons")} if best else None,
        "paths": scored,
        "seconds": round(time.time() - t0, 1),
    }
    outd = Path(a.out_dir)
    outd.mkdir(parents=True, exist_ok=True)
    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
    slug = __import__("re").sub(r"[^A-Za-z0-9]+", "_", a.target)[:40].strip("_")
    p = outd / f"{stem}.{slug}.short-path.json"
    p.write_text(json.dumps(out, indent=1, default=str))
    print(f"target {a.target!r}: {len(targets)} method(s), {len(roots_r)} root(s) reach it, "
          f"{len(raw_paths)} paths ({len(scored)} kept){' [capped]' if out['capped'] else ''}")
    if best:
        print(f"best penalty {best['penalty']} len {best['length']} route {best['route']} "
              f"via {best['trigger_widget']['name'] if best['trigger_widget'] else '-'}")
        for r in best["reasons"]:
            print(f"   {r['family']:8} L{r['level']} {r['why']}")
    print(f"-> {p}  ({out['seconds']}s)")


if __name__ == "__main__":
    main()
