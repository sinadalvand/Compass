"""ui-navigation: probable navigation destinations / screens of a Compose APK, which part of the
ui-tree belongs to which screen, and the transitions between screens (docs/navigation).

usage: python ui_navigation.py <app.apk> <ui-tree.json> [--mapping mapping.txt]
                               [--app-prefix PKG ...] [--out-dir output]

writes <out-dir>/<stem>.navigation.json and <stem>.navigation.md
"""
from __future__ import annotations

import argparse
import collections
import json
import time
from pathlib import Path

from uinav import detect
from uinav.dex import Dex
from uinav.screens import UNRESOLVED, Tree, assign, link_transitions


def short(sig: str | None) -> str:
    return sig.split("(")[0] if sig else "-"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("ui_tree")
    ap.add_argument("--mapping", help="R8 mapping.txt of the same build (verification only)")
    ap.add_argument("--app-prefix", action="append", default=[],
                    help="extra package counted as app code in verification (e.g. generated code)")
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()

    t0 = time.time()
    tree = json.loads(Path(a.ui_tree).read_text())
    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
    dex = Dex(a.apk)

    # 1. destinations (APK only)
    nav2, reg_callees = detect.nav2_destinations(dex, tree)
    objs = detect.destination_objects(dex, tree)
    dests = nav2 + objs
    # 2. screens + membership
    T = Tree(tree)
    screens, reach = assign(dex, T, dests)
    # 3. transitions
    trans = detect.transitions(dex, tree, dests, reg_callees)
    trans = link_transitions(dex, T, screens, reach, trans, dests)
    app_nodes = [s for s in tree["nodes"] if T.is_app(s)]
    reached_sigs = {u.rsplit("@", 1)[0] if "@" in u and u.rsplit("@", 1)[1].replace("-", "").isdigit() else u
                    for u in reach}
    shell = [s for s in app_nodes if s not in reached_sigs]

    result = {
        "apk": tree["apk"], "package": tree["package"],
        "fingerprints": detect.fingerprints(dex),
        "systems": sorted({d.kind for d in dests}),
        "destinations": [], "transitions": [], "shell_nodes": shell,
        "summary": {},
    }
    ver = None
    if a.mapping:
        from uinav.verify import Verifier
        ver = Verifier(a.mapping, tree["package"], a.app_prefix)

    for d, s in zip(dests, screens):
        row = {"route": d.route, "graph": d.graph, "label": d.label, "kind": d.kind,
               "class_id": d.class_id, "registration": d.registration, "content": d.content,
               "screen_composable": s.get("screen_composable"),
               "nodes": s.get("nodes", []), "owned": s.get("owned", []), "shared": s.get("shared", []),
               "widgets": s.get("widgets", [])}
        if ver:
            row["verify"] = ver.destination(d, s)
            row["verify"]["membership"] = ver.membership(s)
        result["destinations"].append(row)
    for tr in trans:
        if tr["kind"] == "unlinked" and not tr["target_known"]:
            continue
        if ver:
            tr["verify"] = ver.transition(tr)
        result["transitions"].append(tr)

    kinds = collections.Counter(t["kind"] for t in result["transitions"])
    S = result["summary"]
    S.update({
        "destinations": len(dests), "by_kind": dict(collections.Counter(d.kind for d in dests)),
        "graphs": dict(collections.Counter(d.graph for d in dests if d.graph)),
        "screens_with_composable": sum(1 for s in screens if s.get("screen_composable")),
        "app_nodes": len(app_nodes), "assigned_app_nodes": len(app_nodes) - len(shell),
        "membership_units": len(reach),
        "merged_lambdas_not_entered": len(UNRESOLVED),
        "owned_nodes": len({x for s in screens for x in s.get("owned", [])}),
        "shared_nodes": len({x for s in screens for x in s.get("shared", [])}),
        "shell_nodes": len(shell),
        "transitions": dict(kinds),
        "seconds": None,
    })
    if ver:
        vs = [r["verify"] for r in result["destinations"]]
        mem = [v["membership"] for v in vs]
        S["verification"] = {
            "identity_ok": sum(bool(v.get("identity_ok")) for v in vs),
            "screen_ok": f"{sum(bool(v.get('screen_ok')) for v in vs if 'screen_ok' in v)}"
                         f"/{sum('screen_ok' in v for v in vs)}",
            "assigned_nodes_app_code": f"{sum(m['nodes_app_code'] for m in mem)}/{sum(m['nodes'] for m in mem)}",
            "owned_same_feature": f"{sum(m['owned_same_feature'] for m in mem)}/{sum(m['owned'] for m in mem)}",
            "navigate_sources_retraced": sum(1 for t in result["transitions"]
                                             if t["kind"] == "navigate" and t["verify"]["source_original"]),
        }
        fb = ver.feature_breakdown(result["destinations"])
        S["verification"]["assigned_units_by_origin"] = fb["counts"]
        result["verification_other_feature_examples"] = fb["other_feature_examples"]
        S["verification"].update(ver.transition_sources(result["destinations"], result["transitions"]))
    S["seconds"] = round(time.time() - t0, 1)

    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{stem}.navigation.json").write_text(json.dumps(result, indent=1, default=str))
    (out / f"{stem}.navigation.md").write_text(markdown(result))
    print(json.dumps(S, indent=1))
    print(f"-> {out}/{stem}.navigation.{{json,md}}")


def markdown(r: dict) -> str:
    L = [f"# Navigation: {r['apk']} ({r['package']})", "",
         f"Systems: {', '.join(r['systems'])}. Fingerprints: {r['fingerprints']}.", "",
         "| # | route | graph | label | content (DEX) | screen composable | nodes (owned / shared) | widgets | verified |",
         "|---|---|---|---|---|---|---|---|---|"]
    for n, d in enumerate(r["destinations"], 1):
        v = d.get("verify", {})
        ok = "-" if not v else ("✓" if v.get("identity_ok") else "✗") + \
            (" / screen ✓" if v.get("screen_ok") else " / screen ✗" if "screen_ok" in v else "")
        cid = f" #{d['class_id']}" if d["class_id"] is not None else ""
        L.append(f"| {n} | `{d['route']}` | {d['graph'] or '-'} | {d['label'] or '-'} | "
                 f"`{short(d['content'].get('method'))}`{cid} | `{short(d['screen_composable'])}` | "
                 f"{len(d['nodes'])} ({len(d['owned'])} / {len(d['shared'])}) | {len(d['widgets'])} | {ok} |")
    verified = any(d.get("verify") for d in r["destinations"])
    L += ["", "## Screens (R8 originals from mapping.txt)" if verified else
          "## Screens (from the APK and ui-tree only; no mapping)", ""]
    for d in r["destinations"]:
        v = d.get("verify")
        L.append(f"### `{d['route']}`")
        if v:
            L.append(f"- destination: {v.get('destination_class') or v.get('content_original')}")
            L.append(f"- screen composable: `{short(d['screen_composable'])}` = {v.get('screen_composable_original')}")
            m = v["membership"]
            L.append(f"- nodes {m['nodes']} (app code {m['nodes_app_code']}), owned {m['owned']} "
                     f"(same feature as screen: {m['owned_same_feature']})")
        texts = sorted({t for w in d["widgets"] for t in w["text"]})[:12]
        if texts:
            L.append(f"- texts: {', '.join(repr(t) for t in texts)}")
        L.append("")
    L += ["## Transitions", "", "| kind | from screen(s) | to | source (DEX) | source original | via |",
          "|---|---|---|---|---|---|"]
    for t in r["transitions"]:
        so = t.get("verify", {}).get("source_original") or "-"
        L.append(f"| {t['kind']} | {', '.join(t['from_screens']) or '-'} | `{t['target']}` | "
                 f"`{short(t['source'])}`@{t['pc']} | {so} | {t['via'][:60]} |")
    L += ["", f"Shell (app nodes reached by no screen): {len(r['shell_nodes'])}", ""]
    return "\n".join(L)


if __name__ == "__main__":
    main()
