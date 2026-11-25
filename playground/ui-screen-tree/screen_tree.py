"""ui-screen-tree: hierarchical widget tree of ONE navigation destination of a Compose APK.

Combines the three playground tools:
  ui-tree        (<apk>.ui-tree.json)      what each composable boundary emits, in order
  ui-navigation  (<apk>.navigation.json)   route -> destination content region -> screen composable
  ui-graph       (same graph model)        widgets, calls, content lambdas
and walks the screen top-down in emit order. R8-merged lambda classes are entered only in the
class-id case(s) the caller constructs (the id is the constructor's int argument, wherever it
sits), so other screens merged into the same class are not pulled in. Every other destination's
content is a barrier.

usage: python screen_tree.py <app.apk> <ui-tree.json> <navigation.json> --route ROUTE
                             [--mapping mapping.txt] [--app-prefix PKG ...] [--all]
                             [--max-depth 40] [--out-dir output]
writes <out-dir>/<stem>.<route>.screen-tree.json and .txt
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ui-navigation"))
from uinav.dex import Dex, class_id_dispatch, in_region, params_of, track  # noqa: E402
from uinav.screens import Tree, _field_ids, _idx_range, _singleton_ids, unit_id  # noqa: E402


def short(sig: str) -> str:
    return sig.split("(")[0]


def str_args(e: dict) -> list[str]:
    return [a["src"][5:-1] for a in e.get("args", []) if a["src"].startswith('str "')]


LAYOUT_NAMES = {"column": "Column", "row": "Row", "box": "Box"}


def layout_label(policy: dict | None) -> str:
    """Inline layout node label from the measure-policy emit before it (columnMeasurePolicy -> Column)."""
    if not policy:
        return "Layout"
    s = (policy.get("name") or "") + " " + (policy.get("role") or "")
    return next((v for k, v in LAYOUT_NAMES.items() if k in s.lower()), policy.get("name") or "Layout")


class ScreenTree:
    def __init__(self, dex: Dex, tree: dict, barrier: set[str], show_all: bool, max_depth: int,
                 verifier=None, strings: dict[int, str] | None = None):
        self.dex, self.T, self.barrier = dex, Tree(tree), barrier
        self.show_all, self.max_depth, self.ver = show_all, max_depth, verifier
        self.strings = strings or {}
        self.names = {e["callee"]: e["name"] for n in tree["nodes"].values() for e in n["emits"]
                      if e.get("name") and e.get("callee")}
        self.unresolved: set[str] = set()
        self.create_node = self._create_node_method(tree)
        self.modifier = self._modifier_type(tree)

    @staticmethod
    def _modifier_type(tree: dict) -> str | None:
        """Obfuscated Modifier type: the parameter most often placed right before the Composer
        in composable signatures (`modifier: Modifier = Modifier` convention)."""
        comp, seen = tree.get("composer"), {}
        for sig in tree["nodes"]:
            p = params_of("(" + sig.split("(", 1)[1])
            if comp in p and p.index(comp) > 0:
                t = p[p.index(comp) - 1]
                if t.startswith("L") and not t.startswith("Ljava/"):
                    seen[t] = seen.get(t, 0) + 1
        return max(seen, key=seen.get) if seen else None

    def is_leaf_ui(self, callee: str | None) -> bool:
        """Unnamed composable that returns nothing and takes a Modifier: a UI leaf (Spacer,
        Divider, ...) rather than a helper (Updater.set, stringResource, theme getters)."""
        if not callee or not self.modifier or not callee.endswith(")V"):
            return False
        return self.modifier in params_of("(" + callee.split("(", 1)[1])

    def _create_node_method(self, tree: dict) -> str | None:
        """Composer.createNode(factory): ui-tree records only the END of an inline layout node
        (node_end). The start is the composer call `(F)V` with one non-Object argument whose call
        count equals the node_end count in the most methods (structural, survives R8)."""
        comp, score = tree.get("composer"), {}
        if not comp:
            return None
        for sig, n in tree["nodes"].items():
            ends = sum(1 for e in n["emits"] if e["kind"] == "layout")
            m = self.dex.get(sig) if ends else None
            if m is None:
                continue
            calls: dict[str, int] = {}
            for i in m.ins:
                if i.op.startswith("invoke") and i.arg.startswith(comp + "->") and i.arg.endswith(")V"):
                    p = params_of("(" + i.arg.split("(", 1)[1])
                    if len(p) == 1 and p[0].startswith("L") and p[0] != "Ljava/lang/Object;":
                        calls[i.arg] = calls.get(i.arg, 0) + 1
            for c, k in calls.items():
                score[c] = score.get(c, 0) + (1 if k == ends else -1)
        best = max(score.items(), key=lambda x: x[1], default=(None, 0))
        return best[0] if best[1] > 0 else None

    def resource_texts(self, sig: str, e: dict) -> list[str]:
        return [self.strings[r] for r in self.resource_ids(sig, e)]

    def resource_ids(self, sig: str, e: dict) -> list[int]:
        """String arguments produced by stringResource(R.string.x): the int resource ids."""
        out, m = [], None
        for a in e.get("args", []):
            src = a.get("src", "")
            if a.get("type") != "Ljava/lang/String;" or not src.startswith("result#"):
                continue
            m = m or self.dex.get(sig)
            k = int(src.split()[0][7:])
            if m is None or k >= len(m.ins):
                continue
            ins = m.ins[k]
            val = track(m)
            for r in ins.regs:
                v = val(k, r)
                if v and v[0] == "const" and isinstance(v[1], int) and v[1] in self.strings:
                    out.append(v[1])
                    break
        return out

    # -- R8-merged lambdas: which class-id cases does `src` construct?
    def case_regions(self, src: str, src_region, target: str):
        tm = self.dex.get(target)
        disp = class_id_dispatch(tm) if tm else None
        if not disp:
            return None
        sm = self.dex.get(src)
        if sm is None:
            return []
        cls, val, ids = tm.cls, track(sm), set()
        singletons = _singleton_ids(self.dex, cls)
        for i in sm.ins:
            if not in_region(i, src_region):
                continue
            if i.op.startswith("invoke-direct") and i.arg.startswith(cls + "-><init>") and i.regs \
                    and i.k + 1 < len(sm.ins):
                v = val(i.k + 1, i.regs[0])
                if not (v and v[0] == "new" and v[2]):
                    continue
                # the class id is the constructor's int parameter (R8 puts it first, middle or last)
                ints = [p for p, t in enumerate(params_of("(" + i.arg.split("(", 1)[1])) if t == "I"]
                for p in ints or [len(v[2]) - 1]:
                    if p < len(v[2]) and v[2][p] and v[2][p][0] == "const":
                        ids.add(v[2][p][1])
            elif i.op.startswith("sget-object"):
                f = i.arg.split(" ")[0]
                if f in singletons:
                    ids.add(singletons[f])
                else:
                    cid = _field_ids(self.dex, f).get(cls)
                    if cid is not None:
                        ids.add(cid)
        return [(c, disp[1].get(c, disp[1].get(-1))) for c in sorted(ids)]

    def original(self, unit: str) -> str | None:
        return self.ver.unit_original(unit) if self.ver else None

    # -- nodes
    def target(self, src: str, src_region, t: str, depth: int, path: frozenset, kind="lambda") -> list[dict]:
        """Enter `t` from `src`: a barrier, a merged lambda (per case) or a plain method."""
        if t in self.barrier:
            return [{"kind": "screen-ref", "id": t, "label": short(t), "original": self.original(t)}]
        cases = self.case_regions(src, src_region, t)
        if cases is None:
            return [self.unit(t, None, kind, depth, path)]
        if not cases:
            self.unresolved.add(t)
            return [{"kind": "unresolved", "id": t, "label": short(t),
                     "note": "R8-merged lambda; caller does not construct it (class id unknown)"}]
        return [self.unit(t, reg, kind, depth, path, class_id=cid) for cid, reg in cases]

    def unit(self, sig: str, region, kind: str, depth: int, path: frozenset, class_id=None) -> dict:
        uid = unit_id(sig, region)
        out = {"kind": kind, "id": uid, "label": short(sig)}
        if class_id is not None:
            out["class_id"] = class_id
        o = self.original(uid)
        if o:
            out["original"] = o
        if uid in path:
            out["cycle"] = True
            return out
        if depth >= self.max_depth:
            out["truncated"] = True
            return out
        path = path | {uid}
        kids = self.emits(sig, region, depth + 1, path) if sig in self.T.nodes \
            else self.dex_body(sig, region, depth + 1, path)
        if kids:
            out["children"] = kids
        return out

    def emits(self, sig: str, region, depth: int, path: frozenset) -> list[dict]:
        rng = _idx_range(self.dex, sig, region) if region else None
        inside = (lambda k: rng[0] <= k < rng[1]) if rng else (lambda k: True)
        emits = sorted((e for e in self.T.nodes[sig]["emits"] if inside(e["idx"])), key=lambda e: e["idx"])
        # lambdas wrapped first and then handed to a call are shown under that call only
        consumed = {c for e in emits if e["kind"] != "wrapper" for c in e.get("content") or []}
        m = self.dex.get(sig)
        starts = [i.k for i in (m.ins if m and self.create_node else [])
                  if i.op.startswith("invoke") and i.arg == self.create_node and inside(i.k)]

        # inline layouts (Column/Row/Box are inline functions): rebuild nesting from
        # createNode (start) ... node_end (end); everything emitted in between is a child
        root: list[dict] = []
        stack: list[dict] = []
        policy = None

        def add(nodes):
            (stack[-1].setdefault("children", []) if stack else root).extend(nodes)

        events = sorted([(k, 0, None) for k in starts] + [(e["idx"], 1, e) for e in emits],
                        key=lambda x: (x[0], x[1]))
        for k_idx, typ, e in events:
            if typ == 0:
                node = {"kind": "layout", "id": f"{sig}#{k_idx}", "label": layout_label(policy)}
                add([node])
                stack.append(node)
                policy = None
                continue
            if e["kind"] == "layout":                             # node_end
                if stack:
                    stack.pop()
                elif self.show_all:
                    add([{"kind": "layout", "id": f"{sig}#{e['idx']}", "label": "Layout (end)"}])
                continue
            if (e.get("role") or "").startswith("layout_") and e.get("name"):
                policy = e                                        # measure policy of the next node
                if self.show_all:
                    add([{"kind": "widget", "id": f"{sig}#{e['idx']}", "label": e["name"]}])
                continue
            add(self.emit(sig, region, e, consumed, depth, path))
        return root

    def emit(self, sig: str, region, e: dict, consumed: set, depth: int, path: frozenset) -> list[dict]:
        k, callee = e["kind"], e.get("callee")
        content = [c for c in e.get("content") or [] if c in self.T.nodes or self.dex.get(c)]
        lambdas = [x for c in content for x in self.target(sig, region, c, depth, path)]
        if not self.show_all:
            lambdas = [x for x in lambdas if x["kind"] != "unresolved" or k in ("call", "wrapper")]
        if k == "wrapper":
            return lambdas if self.show_all or not all(c in consumed for c in content) else []
        if k == "remember":
            return [{"kind": "remember", "id": f"{sig}#{e['idx']}", "label": e.get("role")}] if self.show_all else []
        if k == "slot":
            return [{"kind": "slot", "id": f"{sig}#{e['idx']}", "label": f"content parameter ({e.get('role')})"}]
        w = {"id": f"{sig}#{e['idx']}"}
        res = self.resource_ids(sig, e)
        texts = str_args(e) + [self.strings[r] for r in res]
        if texts:
            w["text"] = texts
        if res:
            w["text_res"] = [hex(r) for r in res]
        if e.get("handlers"):
            w["handlers"] = [h["src"] for h in e["handlers"]]
        if lambdas:
            w["children"] = lambdas
        if e.get("name"):                                         # named (library) widget
            w.update(kind="widget", label=e["name"], named_by=e.get("named_by"))
            if e.get("role"):
                w["role"] = e["role"]                             # ui-tree role: text / effect / modifier_* ...
            if self.ver and callee:
                w["original"] = self.ver.original(callee)
            return [w]
        if callee and self.T.is_app(callee):                      # app composable boundary
            nodes = self.target(sig, region, callee, depth, path, kind="composable")
            for n in nodes:
                if lambdas:
                    n["children"] = lambdas + n.get("children", [])
                n["call_id"] = w["id"]
                for f in ("text", "text_res", "handlers"):
                    if f in w:
                        n[f] = w[f]
            return nodes
        # unnamed composable call without a ui-tree node (e.g. an R8 class-merged app widget):
        # keep it if it looks like UI (handlers, text, content), drop helpers (Updater.set, theme)
        if self.show_all or w.get("handlers") or w.get("text") or lambdas or self.is_leaf_ui(callee):
            w.update(kind="composable" if k != "named" else "widget",
                     label=short(callee) if callee else k, unboundaried=True, callee=callee)
            if self.ver and callee:
                w["original"] = self.ver.original(callee)
            return [w]
        return []

    def dex_body(self, sig: str, region, depth: int, path: frozenset) -> list[dict]:
        """A lambda body without a ui-tree node of its own: read its DEX region directly."""
        m = self.dex.get(sig)
        kids = []
        for i in (m.ins if m else []):
            if not in_region(i, region) or not i.op.startswith("invoke"):
                continue
            if i.arg in self.names:
                w = {"kind": "widget", "id": f"{sig}#{i.k}", "label": self.names[i.arg]}
                texts = [v[1] for v in (track(m)(i.k, r) for r in i.regs) if v and v[0] == "str"]
                if texts:
                    w["text"] = texts
                kids.append(w)
            elif self.T.is_app(i.arg):
                kids += self.target(sig, region, i.arg, depth, path, kind="composable")
        return kids


def load_strings(apk: str) -> dict[int, str]:
    """Default-locale string resources (id -> value) for stringResource(R.string.x) arguments."""
    from androguard.core.apk import APK
    res = APK(apk).get_android_resources()
    out: dict[int, str] = {}
    for locales in (res.get_resolved_strings() if res else {}).values():
        for rid, v in (locales.get("DEFAULT") or {}).items():
            out.setdefault(rid, v)
    return out


def render(n: dict, prefix="", last=True, top=True) -> list[str]:
    tag = {"screen": "SCREEN", "composable": "fn", "lambda": "λ", "widget": "", "layout": "",
           "slot": "slot", "screen-ref": "→ screen", "unresolved": "?", "lib-call": "lib",
           "remember": "remember"}.get(n["kind"], n["kind"])
    label = n["label"]
    bits = [f"{label}" if not tag else f"{label}  [{tag}]"]
    if n.get("class_id") is not None:
        bits.append(f"case #{n['class_id']}")
    if n.get("text"):
        bits.append("text=" + ", ".join(repr(t) for t in n["text"]))
    if n.get("handlers"):
        bits.append(f"handlers={len(n['handlers'])}")
    if n.get("original"):
        bits.append(f"= {n['original']}")
    if n.get("cycle"):
        bits.append("(cycle)")
    line = ("" if top else prefix + ("└─ " if last else "├─ ")) + "  ".join(bits)
    out = [line]
    kids = n.get("children", [])
    child_prefix = "" if top else prefix + ("   " if last else "│  ")
    for j, c in enumerate(kids):
        out += render(c, child_prefix, j == len(kids) - 1, False)
    return out


def count(n: dict, kinds: dict) -> None:
    kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
    for c in n.get("children", []):
        count(c, kinds)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("apk")
    ap.add_argument("ui_tree")
    ap.add_argument("navigation")
    ap.add_argument("--route", required=True)
    ap.add_argument("--mapping", help="R8 mapping.txt of the same build: adds original names (labels only)")
    ap.add_argument("--app-prefix", action="append", default=[])
    ap.add_argument("--all", action="store_true",
                    help="also show remember / unnamed library calls / wrapped lambdas twice")
    ap.add_argument("--max-depth", type=int, default=40)
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()

    t0 = time.time()
    tree = json.loads(Path(a.ui_tree).read_text())
    nav = json.loads(Path(a.navigation).read_text())
    dests = nav["destinations"]
    d = next((x for x in dests if x["route"] == a.route), None)
    if d is None:
        sys.exit(f"route {a.route!r} not found; known: {', '.join(x['route'] for x in dests)}")
    sig, region = d["content"]["method"], d["content"].get("region")
    region = tuple(region) if region else None

    ver = None
    if a.mapping:
        from uinav.verify import Verifier
        ver = Verifier(a.mapping, tree["package"], a.app_prefix)

    # other destinations are barriers (their content roots and screen composables)
    barrier = {x["content"].get("method") for x in dests if x is not d and x["content"].get("method")
               and not (x["content"].get("method") == sig)}
    barrier |= {x["screen_composable"] for x in dests if x is not d and x.get("screen_composable")
                and x["screen_composable"] != d.get("screen_composable")}
    barrier.discard(None)

    st = ScreenTree(Dex(a.apk), tree, barrier, a.all, a.max_depth, ver, load_strings(a.apk))
    root = st.unit(sig, region, "screen", 0, frozenset())
    root.update(route=d["route"], destination=d.get("label"),
                screen_composable=d.get("screen_composable"))
    if ver and d.get("screen_composable"):
        root["screen_composable_original"] = ver.original(d["screen_composable"])

    kinds: dict[str, int] = {}
    count(root, kinds)
    result = {"apk": tree["apk"], "package": tree["package"], "route": d["route"],
              "destination": d.get("label"), "content": d["content"],
              "screen_composable": d.get("screen_composable"),
              "node_kinds": kinds, "unresolved_merged_lambdas": sorted(st.unresolved),
              "seconds": round(time.time() - t0, 1), "tree": root}

    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
    slug = re.sub(r"[^A-Za-z0-9]+", "_", a.route).strip("_")
    (out / f"{stem}.{slug}.screen-tree.json").write_text(json.dumps(result, indent=1, default=str))
    text = render(root)
    head = [f"# {d['route']}  ({d.get('label')})  {tree['apk']}",
            f"# nodes by kind: {kinds}" + (f"; unresolved merged lambdas: {len(st.unresolved)}" if st.unresolved else ""),
            ""]
    (out / f"{stem}.{slug}.screen-tree.txt").write_text("\n".join(head + text) + "\n")
    print("\n".join(head + text))
    print(f"-> {out}/{stem}.{slug}.screen-tree.{{json,txt}}  ({result['seconds']}s)")


if __name__ == "__main__":
    main()
