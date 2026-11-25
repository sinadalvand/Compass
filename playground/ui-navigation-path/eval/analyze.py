"""Error analysis of the tool's edges (uses the mapped output's originals; evaluation only)."""
import collections, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oracle import base  # noqa: E402

EV = Path(__file__).resolve().parents[1] / "output/eval"
LIB = ("androidx.", "kotlinx.", "kotlin.", "com.google.", "okhttp3.", "okio.", "io.ktor.", "coil", "java.")
apps = json.load(open(EV / "apps.json"))["apps"]
out, tot = {}, collections.Counter()
for a in apps:
    d = EV / a["app"]
    if not (d / "score.json").exists():
        continue
    sc = json.load(open(d / "score.json"))
    if "edges" not in sc:
        continue
    t = json.load(open(next(d.glob("*.navigation-path.json"))))
    o = json.load(open(d / "oracle.json"))
    gold = set(map(tuple, o.get("edges_transitive", []))) | set(map(tuple, o["edges"]))
    c = collections.Counter()
    kind_of = {r["route"]: r["kind"] for r in t["routes"]}

    def norm(route):
        if kind_of.get(route) in ("type-safe", "nav3-entry"):
            return "type:" + (route[5:] if route.startswith("type:") else route.rsplit(".", 1)[-1])
        return base(route)
    for e in t["edges"]:
        if not e["to"]:
            continue
        key = (norm(e["from"]), norm(e["to"]))
        ok = key in gold
        lib = any((x.get("original") or "").startswith(LIB) for x in e["chain"][1:-1])
        sink_lib = (e["sink"].get("original") or "").startswith(LIB)
        c[("TP" if ok else "FP", e["kind"], "chain-through-library" if lib else "app-only-chain")] += 1
        unit_of = {r["route"]: (r["content"]["method"], str(r["content"]["region"])) for r in t["routes"]}
        share = collections.Counter(unit_of.values())
        merged_any_case = share.get(unit_of.get(e["from"]), 0) > 1
        if not ok and e["kind"] == "route-literal" and (lib or sink_lib):
            c["FP literal collision via library code"] += 1
        if merged_any_case:
            c[("TP" if ok else "FP") + " shared content unit (routes whose content lambda class id is unresolved share one unit and all its edges)"] += 1
    out[a["app"]] = {"|".join(k) if isinstance(k, tuple) else k: v for k, v in sorted(c.items(), key=str)}
    tot.update(c)
res = {"per_app": out, "total": {"|".join(k) if isinstance(k, tuple) else k: v for k, v in sorted(tot.items(), key=str)}}
(EV / "error_analysis.json").write_text(json.dumps(res, indent=1))
print(json.dumps(res["total"], indent=1))
