"""Optional R8 ground truth: original names from the build's mapping.txt, added as extra fields.

The graph itself stays built from the APK alone; label / name are never changed. Retracing reuses
playground/ui-tree-check/check_r8.py (it handles the R8 9.4 mapping details found in report #13).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from .graph import UIGraph

_CHECK = Path(__file__).resolve().parents[2] / "ui-tree-check" / "check_r8.py"


def _load_check():
    spec = importlib.util.spec_from_file_location("check_r8", _CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def annotate(G: UIGraph, mapping_path: str, app_prefixes: list[str] | None = None) -> dict:
    """Adds original / is_composable / truth_origin to method nodes and original_callee to
    widget nodes. truth_origin uses every frame of the method (inlined ones too), because R8
    synthetic lambda classes (Foo$$ExternalSyntheticLambda0) have no package of their own:
    app if a frame is under an app prefix, lib if only other packaged frames, else unknown."""
    ck = _load_check()
    mp = ck.Mapping(mapping_path)
    g = G.g
    pkg = (g.attrs.get("package") or "").split(".")[:2]
    prefixes = [".".join(pkg) + "."] + [p.rstrip(".") + "." for p in (app_prefixes or [])]
    stats = {"methods": 0, "retraced": 0, "is_composable": 0,
             "app_classified": 0, "app_classified_app_code": 0,
             "widgets_with_callee": 0, "widgets_retraced": 0,
             "app_prefixes": prefixes, "classify_vs_truth": {}}

    def truth_origin(stacks):
        classes = {f["cls"] for st in stacks for f in st if "." in f["cls"]}
        if any(c.startswith(p) for c in classes for p in prefixes):
            return "app"
        return "lib" if classes else "unknown"

    def outer(stacks):
        return sorted({f"{st[-1]['cls']}.{st[-1]['name']}" for st in stacks})

    for i in g.node_indices():
        d = g[i]
        if d["type"] == "method":
            stacks = mp.retrace(d["id"])
            names = outer(stacks)
            d["original"] = " | ".join(names) or None
            d["is_composable"] = (any(ck.COMPOSER in p for st in stacks for f in st
                                      for p in f["params"]) if stacks else None)
            d["truth_origin"] = truth_origin(stacks) if stacks else "unknown"
            if d["cls"] == "EXTERNAL":       # call targets outside the ui-tree: not counted
                continue
            k = f"classified {d['origin']} / truth {d['truth_origin']}"
            stats["classify_vs_truth"][k] = stats["classify_vs_truth"].get(k, 0) + 1
            stats["methods"] += 1
            stats["retraced"] += bool(stacks)
            stats["is_composable"] += bool(d["is_composable"])
            if d["origin"] == "app":
                stats["app_classified"] += 1
                stats["app_classified_app_code"] += d["truth_origin"] == "app"
        else:
            callee = d.get("callee")
            if callee:
                stats["widgets_with_callee"] += 1
                names = outer(mp.retrace(callee))
                d["original_callee"] = " | ".join(names) or None
                stats["widgets_retraced"] += bool(names)
    return stats
