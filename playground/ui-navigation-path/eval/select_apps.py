"""Pick 15 random apps (fixed seed) with an R8-full APK, its mapping and a source project."""
import csv, json, random, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
APKS, SRCS = ROOT / "temp/apks", ROOT / "temp/sources"
EXCLUDE = {"dev.sina.toyapp"}       # used while developing the tool


def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


rows = [r for r in csv.DictReader(open(APKS / "index.csv")) if r["variant"] == "release-R8full"]
srcs = [p.name for p in SRCS.iterdir() if p.is_dir()]
cands = []
for r in rows:
    if r["package_folder"] in EXCLUDE:
        continue
    d = APKS / r["package_folder"] / "release-R8full"
    apk = d / r["apk"]
    mapping = next(d.glob("*-mapping.txt"), None)
    a = norm(r["app"])
    src = next((s for s in srcs if norm(s) == a), None) or next(
        (s for s in srcs if a in norm(s) or norm(s) in a), None)
    if src is None and "-" in r["app"]:
        src = next((s for s in srcs if norm(r["app"].split("-")[-1]) in norm(s)), None)
    if apk.exists() and mapping and src:
        cands.append({"package": r["package_folder"], "app": r["app"], "apk": str(apk),
                      "mapping": str(mapping), "source": str(SRCS / src)})
random.seed(2026)
pick = sorted(random.sample(cands, 15), key=lambda x: x["app"].lower())
out = Path(__file__).resolve().parents[1] / "output/eval/apps.json"
out.write_text(json.dumps({"seed": 2026, "candidates": len(cands), "apps": pick}, indent=1))
print(len(cands), "candidates")
for p in pick:
    print(f"  {p['app']:28} {Path(p['source']).name}")
