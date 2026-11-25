"""Score the UNCHANGED tool's outputs against the source oracle.
writes output/eval/<app>/oracle.json, output/eval/<app>/score.json, output/eval/summary.{json,md}"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oracle import base, oracle  # noqa: E402

HERE = Path(__file__).resolve().parents[1]
EV = HERE / "output/eval"


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (None if p is None or r is None else 0.0)
    return p, r, f


def fmt(x):
    return "–" if x is None else f"{x:.2f}"


apps = json.load(open(EV / "apps.json"))["apps"]
status = {s["app"]: s for s in json.load(open(EV / "run_status.json"))} if (EV / "run_status.json").exists() else {}
rows, tot = [], {"rtp": 0, "rfp": 0, "rfn": 0, "etp": 0, "efp": 0, "efn": 0}
for a in apps:
    d = EV / a["app"]
    o = oracle(Path(a["source"]))
    (d / "oracle.json").write_text(json.dumps(o, indent=1))
    outs = sorted(d.glob("*.navigation-path.json"))
    row = {"app": a["app"], "status": status.get(a["app"], {})}
    if not outs:
        row["error"] = "no tool output"
        rows.append(row)
        continue
    t = json.load(open(outs[0]))
    def norm(route, kind):
        if kind in ("type-safe", "nav3-entry"):              # compare type routes by simple class name
            return "type:" + (route[5:] if route.startswith("type:") else route.rsplit(".", 1)[-1])
        return base(route)
    kind_of = {r["route"]: r["kind"] for r in t["routes"]}
    t_routes = {norm(r["route"], r["kind"]) for r in t["routes"]}
    g_routes = set(o["routes"])
    g_plain = {r for r in g_routes if not r.startswith("type:")}
    rtp, rfp, rfn = len(t_routes & g_routes), len(t_routes - g_routes), len(g_routes - t_routes)
    t_edges = {(norm(e["from"], kind_of.get(e["from"])), norm(e["to"], kind_of.get(e["to"])))
               for e in t["edges"] if e["to"]}
    g_direct = set(map(tuple, o["edges"]))
    g_edges = set(map(tuple, o.get("edges_transitive", []))) | g_direct
    etp, efp, efn = len(t_edges & g_edges), len(t_edges - g_edges), len(g_edges - t_edges)
    # edges whose both ends are routes the oracle knows (the oracle cannot judge the rest)
    t_judgeable = {e for e in t_edges if e[0] in g_routes and e[1] in g_routes}
    # precision restricted to tool edges the oracle can judge: both ends known and the source route
    # has no dynamic navigate(variable) call (whose targets the oracle cannot resolve)
    dyn = set(o.get("dynamic_sources", []))
    t_strict = {e for e in t_judgeable if e[0] not in dyn}
    jtp = len(t_strict & g_edges)
    jp = jtp / len(t_strict) if t_strict else None
    for k, v in (("rtp", rtp), ("rfp", rfp), ("rfn", rfn), ("etp", etp), ("efp", efp), ("efn", efn)):
        tot[k] += v
    rp, rr, rf = prf(rtp, rfp, rfn)
    ep, er, ef = prf(etp, efp, efn)
    row.update({
        "nav_style": ("type-safe / Navigation 3 (type routes)" if o["typed_routes"] else
                      "Navigation 3 / none" if not g_routes else "string / constant routes"),
        "routes": {"tool": len(t_routes), "source": len(g_routes), "tp": rtp, "fp": rfp, "fn": rfn,
                   "precision": rp, "recall": rr, "f1": rf,
                   "missed": sorted(g_routes - t_routes), "extra": sorted(t_routes - g_routes)},
        "edges": {"tool": len(t_edges), "source": len(g_edges), "tp": etp, "fp": efp, "fn": efn,
                  "precision": ep, "recall": er, "f1": ef,
                  "tool_edges_with_known_ends": len(t_judgeable),
                  "judgeable_tool_edges": len(t_strict), "judgeable_precision": jp,
                  "oracle_dynamic_sources": sorted(dyn),
                  "missed": sorted(map(list, g_edges - t_edges)), "extra": sorted(map(list, t_edges - g_edges)),
                  "direct_oracle": {"source": len(g_direct), "tp": len(t_edges & g_direct),
                                    "recall": (len(t_edges & g_direct) / len(g_direct)) if g_direct else None}},
        "graphs": {"tool": t["summary"]["graphs"], "source_navigation_blocks": len(o["graphs"])},
        "cycles": {"tool_simple_cycles": t["summary"]["simple_cycles"], "self_loops": t["summary"]["self_loops"]},
        "oracle_unresolved_navigate_calls": o["unresolved_navigate_calls"],
        "tool_seconds": t["summary"]["seconds"],
        "correct_negative": not g_routes and not t_routes,
    })
    (d / "score.json").write_text(json.dumps(row, indent=1))
    rows.append(row)

mp, mr, mf = prf(tot["rtp"], tot["rfp"], tot["rfn"])
ep, er, ef = prf(tot["etp"], tot["efp"], tot["efn"])
nav_apps = [r for r in rows if r.get("routes", {}).get("source")]
supported = nav_apps          # every app with routes in source: string / constant and type routes


def macro(rs, key, m):
    v = [r[key][m] for r in rs if r[key][m] is not None]
    return sum(v) / len(v) if v else None


summary = {
    "apps": len(rows), "with_source_routes": len(nav_apps), "supported_style": len(supported),
    "correct_negatives": sum(1 for r in rows if r.get("correct_negative")),
    "micro": {"routes": {"precision": mp, "recall": mr, "f1": mf, **{k: tot[k] for k in ("rtp", "rfp", "rfn")}},
              "edges": {"precision": ep, "recall": er, "f1": ef, **{k: tot[k] for k in ("etp", "efp", "efn")}}},
    "macro_supported_apps": {m: {"routes": macro(supported, "routes", m), "edges": macro(supported, "edges", m)}
                             for m in ("precision", "recall", "f1")},
    "rows": rows,
}
(EV / "summary.json").write_text(json.dumps(summary, indent=1, default=str))

L = ["# ui-navigation-path evaluation (15 random apps, unchanged tool)", "",
     f"Apps: {len(rows)}. Apps with routes in source (string / constant or type routes): {len(nav_apps)}; "
     f"correct negatives (no routes in source, none reported): "
     f"{summary['correct_negatives']}.", "",
     "| app | style | routes tool/src | route P | route R | edges tool/src | edge P | edge R | cycles | s |",
     "|---|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    if "routes" not in r:
        L.append(f"| {r['app']} | {r.get('error')} | | | | | | | | |")
        continue
    R, E = r["routes"], r["edges"]
    L.append(f"| {r['app']} | {r['nav_style']} | {R['tool']}/{R['source']} | {fmt(R['precision'])} | {fmt(R['recall'])} | "
             f"{E['tool']}/{E['source']} | {fmt(E['precision'])} | {fmt(E['recall'])} | {r['cycles']['tool_simple_cycles']} | {r['tool_seconds']} |")
L += ["", "## Aggregates", "",
      f"- Routes, micro over all apps: P {fmt(mp)}, R {fmt(mr)}, F1 {fmt(mf)} (TP {tot['rtp']}, FP {tot['rfp']}, FN {tot['rfn']})",
      f"- Edges, micro over all apps: P {fmt(ep)}, R {fmt(er)}, F1 {fmt(ef)} (TP {tot['etp']}, FP {tot['efp']}, FN {tot['efn']})",
      f"- Apps with routes in source, macro: routes P {fmt(summary['macro_supported_apps']['precision']['routes'])} / "
      f"R {fmt(summary['macro_supported_apps']['recall']['routes'])}; edges P {fmt(summary['macro_supported_apps']['precision']['edges'])} / "
      f"R {fmt(summary['macro_supported_apps']['recall']['edges'])}"]
(EV / "summary.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
