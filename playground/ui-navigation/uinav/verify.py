"""Verify detected destinations, screens, membership and transitions against R8 mapping.txt.

R8 writes pc-based line numbers (min_api >= 26, no debug info): a method's mapping ranges are
instruction offsets + 1 (checked: the route literal at code offset 5 of a merged getBaseRoute()
sits in range 6:8), so every instruction retraces to its own original frames. Retracing reuses
playground/ui-tree-check/check_r8.py (handles the R8 9.4 mapping details found in report #13).
"""
from __future__ import annotations

import collections
import importlib.util
import re
from pathlib import Path

PC_SHIFT = 1          # R8 pc-encoded line = code offset + 1
_CHECK = Path(__file__).resolve().parents[2] / "ui-tree-check" / "check_r8.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_r8", _CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


class Verifier:
    def __init__(self, mapping: str, package: str, app_prefixes: list[str]):
        self.ck = _load()
        self.mp = self.ck.Mapping(mapping)
        self.prefixes = [".".join(package.split(".")[:2]) + "."] + [p.rstrip(".") + "." for p in app_prefixes]

    # -- retrace helpers
    def _stacks_by_pc(self, sig: str):
        """Stacks for pc lookups. R8 merges methods with different original signatures into one
        DEX method and writes the residual signature only for some of them, so the descriptor
        filter of retrace() can drop real stacks; the pc ranges identify the code by themselves.
        Descriptor-matched stacks are listed first."""
        cls, name = sig.split("->")[0][1:-1].replace("/", "."), sig.split("->")[1].split("(")[0]
        exact = self.mp.retrace(sig)
        raw = self.mp.methods.get((cls, name), [])
        return exact + [st for st in raw if st not in exact]

    def frames_at(self, sig: str, pc: int) -> list[str]:
        """Original frames at one instruction (code offset pc), innermost first."""
        pc += PC_SHIFT
        for st in self._stacks_by_pc(sig):
            a, b = st[-1]["range"]
            if a is not None and int(a) <= pc <= int(b):
                return [f"{f['cls']}.{f['name']}" for f in st]
        return []

    def outer_in(self, sig: str, region) -> collections.Counter:
        """Original methods covering a pc region, weighted by pcs. For each stack the most
        specific app frame is used (in merged lambda classes the outer frame is the synthetic
        name of the merge target, the real lambda is an inlined frame), else the outer frame."""
        c = collections.Counter()
        if region is not None:
            region = (region[0] + PC_SHIFT, region[1] + PC_SHIFT)
        for st in self._stacks_by_pc(sig):
            a, b = st[-1]["range"]
            if a is not None and region is not None and not (int(a) < region[1] and int(b) >= region[0]):
                continue
            app = [f for f in st if any(f["cls"].startswith(p) for p in self.prefixes)]
            f = app[-1] if app else st[-1]
            w = (min(int(b), region[1] - 1) - max(int(a), region[0]) + 1) if (a is not None and region) \
                else (int(b) - int(a) + 1) if a is not None else 1
            c[f"{f['cls']}.{f['name']}"] += max(w, 1)
        # prefer app frames: in merged lambda classes the shared dispatch code carries the
        # synthetic outer name of the merge target and would otherwise outweigh the real lambda
        app = collections.Counter({k: v for k, v in c.items() if any(k.startswith(p) for p in self.prefixes)})
        return app or c

    def original(self, sig: str) -> str | None:
        stacks = self.mp.retrace(sig) or self._stacks_by_pc(sig)
        names = []
        for st in stacks:
            app = [f for f in st if any(f["cls"].startswith(p) for p in self.prefixes)]
            f = app[-1] if app else st[-1]
            n = f"{f['cls']}.{f['name']}"
            if n not in names:
                names.append(n)
        return " | ".join(names) or None

    def is_app(self, sig: str) -> bool | None:
        st = self._stacks_by_pc(sig)
        if not st:
            return None
        classes = {f["cls"] for s in st for f in s if "." in f["cls"]}
        return any(c.startswith(p) for c in classes for p in self.prefixes)

    @staticmethod
    def pkg(qual: str) -> str:
        parts = qual.split(".")
        cls_i = next((i for i, p in enumerate(parts) if p[:1].isupper()), len(parts) - 1)
        return ".".join(parts[:cls_i])

    # -- checks
    def destination(self, d, screen: dict) -> dict:
        out = {}
        reg = d.registration
        if d.kind == "nav2-composable":
            out["registration_callee"] = self.original(reg["callee"])
            site = self.frames_at(reg["method"], reg["pc"])
            app = [f for f in site if any(f.startswith(p) for p in self.prefixes)]
            out["registration_site"] = (app or site)[-1] if site else None
            content = self.outer_in(d.content["method"], d.content.get("region"))
            top = content.most_common(1)[0][0] if content else None
            out["content_original"] = top
            key = d.content.get("lambda_key")
            # Kotlin 2 names non-capturing composable lambdas after their group key
            out["key_match"] = (None if key is None or not any("lambda_" in k for k in content)
                                else any(f"lambda_{key}".replace("-", "_") in k.replace("-", "_")
                                         for k, _ in content.most_common(2)))
            out["identity_ok"] = (bool(out["registration_callee"]) and "composable" in out["registration_callee"]
                                  and top is not None and any(top.startswith(p) for p in self.prefixes)
                                  and out["key_match"] is not False)
        else:
            fr = self.frames_at(reg["method"], reg["pc"])
            route_owner = fr[-1].rsplit(".", 1)[0] if fr else None          # X...Destination
            simple = route_owner.rsplit(".", 1)[-1] if route_owner else None
            content = self.outer_in(d.content["method"], d.content.get("region"))
            content_owner = content.most_common(1)[0][0].rsplit(".", 1)[0] if content else None
            expected_route = snake(simple[:-len("Destination")]) if simple and simple.endswith("Destination") else None
            out.update({
                "route_method_original": fr[-1] if fr else None,
                "destination_class": route_owner,
                "label_ok": d.label is None or d.label == simple,
                "route_ok": expected_route is not None and d.route.split("/")[-1].split("?")[0] == expected_route,
                "content_original": content_owner,
                "content_ok": content_owner == route_owner,
            })
            out["identity_ok"] = out["label_ok"] and out["route_ok"] and out["content_ok"]
        sc = screen.get("screen_composable")
        out["screen_composable_original"] = self.original(sc) if sc else None
        if d.kind == "destination-object" and sc and out.get("destination_class"):
            base = out["destination_class"].rsplit(".", 1)[-1][:-len("Destination")]
            names = [n.rsplit(".", 1)[-1].split("-")[0] for n in (out["screen_composable_original"] or "").split(" | ")]
            out["screen_ok"] = any(n == base or n.startswith(base) or base.startswith(n) for n in names)
        return out

    def unit_original(self, unit: str) -> str | None:
        """Original of a membership unit; a class-id case of a merged method retraces through
        its own pc region."""
        if "@" in unit and unit.rsplit("@", 1)[1].replace("-", "").isdigit():
            sig, r = unit.rsplit("@", 1)
            a, b = (int(x) for x in r.split("-"))
            c = self.outer_in(sig, (a, b))
            return c.most_common(1)[0][0] if c else None
        return self.original(unit)

    def unit_is_app(self, unit: str) -> bool:
        o = self.unit_original(unit)
        return bool(o) and any(n.startswith(p) for n in o.split(" | ") for p in self.prefixes)

    def membership(self, screen: dict) -> dict:
        nodes, owned = screen.get("nodes", []), screen.get("owned", [])
        app = [x for x in nodes if self.unit_is_app(x)]
        sc = screen.get("screen_composable")
        home = self.pkg(self.original(sc).split(" | ")[0]) if sc and self.original(sc) else None
        same, other = 0, []
        for x in owned:
            o = self.unit_original(x)
            if not o:
                continue
            p = self.pkg(o.split(" | ")[0])
            if home and (p == home or p.startswith(home.rsplit(".", 1)[0])):
                same += 1
            else:
                other.append(o.split(" | ")[0])
        return {"nodes": len(nodes), "nodes_app_code": len(app), "owned": len(owned),
                "owned_same_feature": same, "screen_package": home, "owned_elsewhere": other[:15]}

    def feature_breakdown(self, rows: list[dict]) -> dict:
        """Where the units assigned to each screen really come from: the screen's own feature
        (package of its screen composable, one level up), another destination's feature (a wrong
        assignment), other app code (shared components, shell) or library code."""
        feats = {}
        for r in rows:
            o = r["verify"].get("screen_composable_original")
            if o:
                p = self.pkg(o.split(" | ")[0])
                feats[r["route"]] = p.rsplit(".", 1)[0] if p.count(".") > 2 else p
        tot, wrong = collections.Counter(), []
        for r in rows:
            own = feats.get(r["route"])
            others = {f for k, f in feats.items() if f != own and not (own or "").startswith(f + ".")
                      and not f.startswith((own or "#") + ".")}
            for u in r["nodes"]:
                o = self.unit_original(u)
                if not o or not self.unit_is_app(u):
                    tot["library"] += 1
                    continue
                p = self.pkg(o.split(" | ")[0])
                if own and (p == own or p.startswith(own + ".")):
                    tot["own_feature"] += 1
                elif any(p == f or p.startswith(f + ".") for f in others):
                    tot["other_feature"] += 1
                    wrong.append({"screen": r["route"], "unit": u, "original": o})
                else:
                    tot["other_app_code"] += 1
        return {"counts": dict(tot), "other_feature_examples": wrong[:10]}

    def transition_sources(self, rows: list[dict], transitions: list[dict]) -> dict:
        """navigate transitions: is the retraced source inside the package of (one of) the
        screens it was attributed to?"""
        pk = {}
        for r in rows:
            o = r["verify"].get("screen_composable_original")
            if o:
                pk[r["route"]] = self.pkg(o.split(" | ")[0])
        ok = n = 0
        for t in transitions:
            if t["kind"] != "navigate":
                continue
            src = t["verify"].get("source_original")
            if not src:
                continue
            n += 1
            sp = self.pkg(src)
            t["verify"]["from_ok"] = any(sp == pk.get(f) or sp.startswith((pk.get(f) or "#") + ".")
                                         for f in t["from_screens"])
            t["verify"]["from_exact"] = t["verify"]["from_ok"] and len(t["from_screens"]) == 1
            ok += t["verify"]["from_ok"]
        return {"navigate_from_ok": f"{ok}/{n}",
                "navigate_from_exact": f"{sum(t['verify'].get('from_exact', False) for t in transitions)}/{n}"}

    def transition(self, tr: dict) -> dict:
        fr = self.frames_at(tr["source"], tr["pc"])
        app = [f for f in fr if any(f.startswith(p) for p in self.prefixes)]
        return {"source_original": (app or fr)[-1] if fr else None, "source_frames": fr[:4]}
