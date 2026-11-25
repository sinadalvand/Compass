"""Run ui-tree + the UNCHANGED ui_navigation_path.py on every selected app.
output/eval/<app>/{ui-tree/, <stem>.navigation-path.json, no-mapping/, run.log}"""
import json, subprocess, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
PLAY = HERE.parent
apps = json.load(open(HERE / "output/eval/apps.json"))["apps"]
status = []
for a in apps:
    out = HERE / "output/eval" / a["app"]
    (out / "ui-tree").mkdir(parents=True, exist_ok=True)
    log = open(out / "run.log", "w")
    stem = Path(a["apk"]).stem
    row = {"app": a["app"]}
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, "ui_tree.py", "--keycat", "--out-dir", str(out / "ui-tree"), a["apk"]],
                           cwd=PLAY / "ui-tree", stdout=log, stderr=subprocess.STDOUT, timeout=1800)
        row["ui_tree_rc"], row["ui_tree_s"] = r.returncode, round(time.time() - t0, 1)
        tree = out / "ui-tree" / f"{stem}.ui-tree.json"
        t1 = time.time()
        r = subprocess.run([sys.executable, "ui_navigation_path.py", a["apk"], str(tree), "--mapping", a["mapping"],
                            "--out-dir", str(out)], cwd=HERE, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
        row["navpath_rc"], row["navpath_s"] = r.returncode, round(time.time() - t1, 1)
    except subprocess.TimeoutExpired as e:
        row["error"] = f"timeout: {e.cmd[1]}"
    print(row, flush=True)
    status.append(row)
(HERE / "output/eval/run_status.json").write_text(json.dumps(status, indent=1))
