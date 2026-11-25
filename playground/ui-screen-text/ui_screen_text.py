"""ui-screen-text: static text anchors per route / graph of a Jetpack Compose APK.

Finds every user-visible string that is fixed at build time, i.e. NOT loaded dynamically:
  * string resources  - `stringResource(R.string.x)` and friends: a `const` int in the DEX that is
                        an id of the APK's resource table (resolved in every locale of the APK);
  * hardcoded strings - `Text("Debug menu")`: string literals passed to composables (tracked by
                        ui-tree) plus other readable `const-string` literals in the screen's code.
Each string is attached to the routes whose code can reach it (units of ../ui-navigation), then
turned into an anchor index: which route(s) / graph(s) show this text, and how distinctive it is.
At runtime, the texts on screen (uiautomator dump, accessibility tree) are looked up in `index`
and the routes of the matching anchors vote for the current screen and graph.

Standalone: androguard only; nothing outside this folder is imported. Inputs are data files
produced by the sibling tools: the ui-tree JSON (../ui-tree) and the navigation JSON
(../ui-navigation; its `owned` / `shared` unit lists define what belongs to a route).

usage: python ui_screen_text.py <app.apk> <ui-tree.json> <navigation.json>
                                [--mapping mapping.txt] [--app-prefix PKG ...] [--out-dir output]
writes <out-dir>/no-mapping/<stem>.screen-text.json   (APK + ui-tree + navigation only)
       <out-dir>/<stem>.screen-text.json              (same + original names
                                                       names of each unit, with --mapping)
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path

from androguard.core.apk import APK
from androguard.misc import AnalyzeAPK
from loguru import logger

logger.remove()

# widget roles (ui-tree) whose string arguments are labels, not text shown on screen
NON_TEXT_ROLES = {"state", "state_remember", "animation", "theme", "effect", "scroll", "layout",
                  "divider", "progress"}
# resource names that belong to libraries merged into the app's resource table
LIB_RES = re.compile(r"^(abc_|m3c_|m3_|mtrl_|material_|androidx_|common_google|exo_|coil_|status_bar_notification|"
                     r"call_notification|fallback_menu_item|search_menu_title|default_popup_window_title|"
                     r"dropdown_menu|navigation_menu|not_set|close_drawer|close_sheet|in_progress|indeterminate|"
                     r"range_end|range_start|state_|template_percent|tooltip_|switch_role|selected$|"
                     r"off$|on$|suggestions_available|default_error_message|snackbar_|date_input|date_picker|"
                     r"time_picker|expanded$|collapsed$)")
PLACEHOLDER = re.compile(r"%(?:\d+\$)?[-#+ 0,(]*\d*(?:\.\d+)?[a-zA-Z%]|\{\d*\}")
CONFIDENCE = {"high": 3, "medium": 2, "low": 1}


# ------------------------------------------------------------------ DEX
@dataclass
class Ins:
    k: int            # instruction index (= ui-tree emit idx)
    pc: int           # code-unit offset (= R8 pc-encoded "line")
    op: str
    regs: list[str]
    arg: str          # last operand: string literal, int, or invoked method


def sig_of(em) -> str:
    return f"{em.get_class_name()}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"


def params_of(desc: str) -> list[str]:
    body = desc[desc.index("(") + 1:desc.index(")")]
    out, i = [], 0
    while i < len(body):
        j = i
        while body[j] == "[":
            j += 1
        if body[j] == "L":
            j = body.index(";", j)
        out.append(body[i:j + 1])
        i = j + 1
    return out


class Dex:
    def __init__(self, apk_path: str):
        self.apk, _, self.dx = AnalyzeAPK(apk_path)
        self.by_class: dict[str, list] = collections.defaultdict(list)
        for m in self.dx.get_methods():
            if not m.is_external():
                em = m.get_method()
                self.by_class[em.get_class_name()].append(em)
        self._cache: dict[str, list[Ins] | None] = {}

    def ins(self, sig: str) -> list[Ins] | None:
        if sig not in self._cache:
            em = next((e for e in self.by_class.get(sig.split("->")[0], []) if sig_of(e) == sig), None)
            self._cache[sig] = self._parse(em) if em is not None else None
        return self._cache[sig]

    @staticmethod
    def _parse(em) -> list[Ins] | None:
        code = em.get_code()
        if not code:
            return None
        out, pc = [], 0
        for k, i in enumerate(code.get_bc().get_instructions()):
            op, o = i.get_name(), i.get_output()
            parts = [p.strip() for p in o.split(",")] if o else []
            regs = [p for p in parts if re.fullmatch(r"[vp]\d+", p)]
            if "..." in o:                                   # invoke/range v0 ... v6
                m = re.match(r"\s*v(\d+)\s*\.\.\.\s*v(\d+)", o)
                if m:
                    regs = [f"v{x}" for x in range(int(m.group(1)), int(m.group(2)) + 1)]
            arg = o
            if op.startswith("invoke"):
                m = re.search(r"(L[^;]+;->[^(]+\([^)]*\)\S+)", o)
                arg = m.group(1).replace(" ", "") if m else o
            elif op.startswith("const-string"):
                arg = o.split(", ", 1)[1] if ", " in o else o
                arg = arg[1:-1] if arg.startswith('"') else arg
            elif op.startswith("const"):
                arg = o.split(", ")[-1].strip()
            out.append(Ins(k, pc, op, regs, arg))
            pc += i.get_length() // 2
        return out


def parse_unit(u: str):
    """Membership unit: a method, or one class-id case of an R8-merged method (sig@start-end)."""
    if "@" in u and u.rsplit("@", 1)[1].replace("-", "").isdigit():
        sig, r = u.rsplit("@", 1)
        a, b = r.split("-")
        return sig, (int(a), int(b))
    return u, None


# ------------------------------------------------------------------ mapping (labels only)
class Mapping:
    """R8 mapping.txt, parsed only for the classes asked for (method ranges are pc+1 encoded).
    Used for original names of units only; never to find or filter strings."""

    def __init__(self, path: str, want: set[str], prefixes: list[str]):
        want_dots = {w[1:-1].replace("/", ".") for w in want}
        self.cls: dict[str, str] = {}
        self.meth: dict[str, dict[str, list]] = collections.defaultdict(lambda: collections.defaultdict(list))
        self.prefixes = prefixes
        self._last = None
        cur = None
        for line in open(path, encoding="utf-8", errors="replace"):
            if line.startswith("#"):
                continue
            if not line.startswith(" "):
                if "->" in line and line.rstrip().endswith(":"):
                    orig, obf = (x.strip() for x in line.rstrip()[:-1].split("->"))
                    cur = (orig, obf) if obf in want_dots else None
                    if cur:
                        self.cls[obf] = orig
                continue
            if cur is None or "->" not in line or "(" not in line:
                continue
            left, obf = line.strip().rsplit("->", 1)
            m = re.match(r"(?:(\d+):(\d+):)?(\S+)\s+([^\s(]+)\(", left)
            if not m:
                continue
            a, b, _, name = m.groups()
            q = name if "." in name else f"{cur[0]}.{name}"
            nargs = len([x for x in left[left.index("(") + 1:left.index(")")].split(",") if x.strip()])
            rows = self.meth[cur[1]][obf.strip()]
            key = (cur[1], obf.strip(), a, b)
            if rows and a is not None and self._last == key:
                rows[-1] = rows[-1][:4] + (False,)           # same range continues: previous frame was inlined
            rows.append((int(a) if a else None, int(b) if b else None, q, nargs, True))
            self._last = key

    @staticmethod
    def _dots(t: str) -> str:
        return t[1:-1].replace("/", ".")

    def is_app(self, q: str) -> bool:
        return any(q.startswith(p) for p in self.prefixes)

    def method(self, sig: str, region) -> str | None:
        """Original method of a unit; for a merged lambda case, the frames covering its pc range."""
        cls, rest = sig.split("->")
        rows = self.meth.get(self._dots(cls), {}).get(rest.split("(")[0], [])
        n = len(params_of("(" + rest.split("(", 1)[1])) if "(" in rest else None
        same = [r for r in rows if n is None or r[3] in (n, n - 1)]       # instance methods: +this
        exact = [r for r in same if r[3] == n] or same
        if region is not None:       # one class-id case of a merged lambda: frames covering its pc range
            ranged = [r[2] for r in rows if r[0] is not None and r[0] <= region[1] and r[1] >= region[0] + 1]
            ranged = list(dict.fromkeys(ranged))
            if ranged:
                return ([q for q in ranged if self.is_app(q)] + ranged)[0]
        # each inline stack ends with the OUTER frame (the method itself); inlined callees
        # (getters, `fillMaxSize$default`, ...) come first in a stack and are skipped
        outer = [r for r in (exact or rows) if r[4]] or (exact or rows)
        freq = collections.Counter(r[2] for r in outer)
        if not freq:
            return None
        app = [q for q, _ in freq.most_common() if self.is_app(q)]
        return app[0] if app else freq.most_common(1)[0][0]


# ------------------------------------------------------------------ resources
def load_resources(apk: str):
    """(strings: id -> {locale: value}, names: id -> resource name) of the APK's resource table."""
    res = APK(apk).get_android_resources()
    strings: dict[int, dict[str, str]] = collections.defaultdict(dict)
    names: dict[int, str] = {}
    if res is None:
        return strings, names
    for pkg, locales in res.get_resolved_strings().items():
        for loc, vals in locales.items():
            for rid, v in vals.items():
                if isinstance(v, str):
                    strings[rid][loc] = v
                    if rid not in names:
                        try:
                            names[rid] = res.get_id(pkg, rid)[1]
                        except Exception:
                            names[rid] = f"0x{rid:08x}"
    return strings, names


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().casefold()


def pattern_of(s: str) -> str | None:
    """Regex for a format string (`Hello %1$s`), None when it has no placeholder."""
    if not PLACEHOLDER.search(s):
        return None
    out, last = [], 0
    for m in PLACEHOLDER.finditer(s):
        out.append(re.escape(s[last:m.start()]))
        out.append("%" if m.group(0) == "%%" else ".+?")
        last = m.end()
    out.append(re.escape(s[last:]))
    return "^" + "".join(out).replace("\\ ", " ") + "$"


def readable(s: str) -> bool:
    """A raw const-string that plausibly is text shown to the user (weak filter)."""
    s = s.strip()
    if len(s) < 3 or len(s) > 200 or sum(c.isalpha() for c in s) < 3:
        return False
    if re.search(r"https?://|^[\w.$/-]+\.(?:png|jpg|webp|json|xml|html|txt)$|^[a-z]+(?:\.[a-z0-9_$]+){2,}$|^L[\w/$]+;$", s):
        return False
    if " " in s:
        return not re.search(r"^[\w.-]+=|[{}<>]{2}|\bat \w+\.\w+", s)
    # one token: a capitalised word is text ("Cancel"); camelCase / snake_case / kebab-case are keys
    return bool(re.fullmatch(r"[A-Z][a-z]+[.!?:…]?", s))


# ------------------------------------------------------------------ extraction
def unit_texts(dex: Dex, tree: dict, strings, names, unit: str) -> list[dict]:
    """All fixed texts of one unit (method, or class-id case of a merged method)."""
    sig, region = parse_unit(unit)
    ins = dex.ins(sig)
    if not ins:
        return []
    inr = {i.k for i in ins if region is None or region[0] <= i.pc < region[1]}
    emits = [e for e in (tree["nodes"].get(sig) or {}).get("emits", []) if e["idx"] in inr]
    by_result = {}
    for e in emits:
        for a in e.get("args", []):
            m = re.match(r"result#(\d+) ", a.get("src", ""))
            if m:
                by_result.setdefault(int(m.group(1)), e)
    out, seen_lit = [], set()

    def widget(e):
        return {"widget": e.get("name"), "role": e.get("role"), "callee": e.get("callee")} if e else \
            {"widget": None, "role": None, "callee": None}

    # 1. string resources: const int = resource id, followed by the invoke that consumes it
    for p, i in enumerate(ins):
        if i.k not in inr or not i.op.startswith("const") or i.op.startswith("const-string") or not i.regs:
            continue
        try:
            rid = int(i.arg, 0)
        except ValueError:
            continue
        if rid not in strings:
            continue
        use = next((j for j in ins[p + 1:p + 12] if j.op.startswith("invoke") and i.regs[0] in j.regs), None)
        e = by_result.get(use.k) if use else None
        # R.string.x passed on to an app composable / lambda: the consumer is the next emit
        if e is None and use is not None:
            e = next((x for x in emits if x["idx"] >= use.k and x.get("callee") == use.arg), None)
        w = widget(e)
        w["via"] = use.arg if use else None
        name = names.get(rid, f"0x{rid:08x}")
        out.append({"kind": "string-resource", "confidence": "high", "k": i.k, "resource_id": f"0x{rid:08x}",
                    "resource_name": name, "library_resource": bool(LIB_RES.match(name)),
                    "values": dict(strings[rid]), **w})

    # 2. hardcoded literals passed to composables (ui-tree call arguments)
    for e in emits:
        for a in e.get("args", []):
            src = a.get("src", "")
            if not src.startswith('str "'):
                continue
            text = src[5:-1]
            role, nb = e.get("role"), e.get("named_by")
            if role in NON_TEXT_ROLES or nb in ("helper", "cwdb-library") or not text.strip():
                continue
            conf = "high" if role else "medium"
            if conf == "medium" and not readable(text):
                continue
            seen_lit.add(text)
            out.append({"kind": "hardcoded", "confidence": conf, "k": e["idx"], "text": text, **widget(e)})

    # 3. other readable const-string literals of the unit (weak: may be a template part or a key)
    for i in ins:
        if i.k in inr and i.op.startswith("const-string") and i.arg not in seen_lit and readable(i.arg):
            seen_lit.add(i.arg)
            out.append({"kind": "hardcoded", "confidence": "low", "k": i.k, "text": i.arg,
                        "widget": None, "role": None, "callee": None})
    return out


def build(apk: str, tree: dict, nav: dict, mapping_path: str | None, prefixes: list[str], min_conf: str) -> dict:
    t0 = time.time()
    dex = Dex(apk)
    strings, names = load_resources(apk)

    dests = nav["destinations"]
    shell = list(nav.get("shell_nodes", []))
    units = {u for d in dests for u in d["owned"] + d["shared"]} | set(shell)
    mapping = None
    if mapping_path:
        mapping = Mapping(mapping_path, {parse_unit(u)[0].split("->")[0] for u in units}, prefixes)

    cache: dict[str, list[dict]] = {}
    origin: dict[str, dict] = {}
    for u in sorted(units):
        cache[u] = unit_texts(dex, tree, strings, names, u)
        sig, region = parse_unit(u)
        o = {"unit": u}
        if mapping:
            q = mapping.method(sig, region)
            o["original"] = q
        origin[u] = o

    def occurrences(unit_list, owner):
        rows = []
        for u in unit_list:
            for t in cache[u]:
                r = {k: v for k, v in t.items() if k != "k"}
                r["text"] = t.get("text") or t["values"].get("DEFAULT") or next(iter(t["values"].values()), "")
                r["unit"] = u
                r["ownership"] = owner
                r.update({k: v for k, v in origin[u].items() if k != "unit"})
                rows.append(r)
        return rows

    # per-route occurrences, de-duplicated
    routes: dict[str, dict] = {}
    for d in dests:
        rows = occurrences(d["owned"], "owned") + occurrences(d["shared"], "shared")
        seen, uniq = set(), []
        for r in rows:
            key = (norm(r["text"]), r["kind"], r.get("resource_id"), r.get("widget"), r["unit"])
            if key not in seen and norm(r["text"]):
                seen.add(key)
                uniq.append(r)
        uniq.sort(key=lambda r: (-CONFIDENCE[r["confidence"]], r["ownership"] != "owned", r["text"]))
        routes[d["route"]] = {"graph": d["graph"], "label": d["label"], "kind": d["kind"],
                              "screen_composable": d.get("screen_composable"),
                              "units": {"owned": len(d["owned"]), "shared": len(d["shared"])},
                              "texts": uniq}
        if mapping:
            routes[d["route"]]["screen_composable_original"] = (
                mapping.method(d["screen_composable"], None) if d.get("screen_composable") else None)

    # units no route owns (app shell, or code ui-navigation could not assign to a destination)
    free_rows = occurrences(shell, "unassigned")
    free_keys = {norm(r["text"]) for r in free_rows}

    # anchors: one per distinct (casefolded, whitespace-normalised) default text
    def usable(r):
        if sum(c.isalpha() for c in r["text"]) < 2:      # "+", "|", "?": not distinctive
            return False
        return not r.get("library_resource") and CONFIDENCE[r["confidence"]] >= CONFIDENCE[min_conf]

    anchors: dict[str, dict] = {}
    dropped = 0
    for route, info in routes.items():
        for r in info["texts"]:
            if not usable(r):
                dropped += 1
                continue
            key = norm(r["text"])
            a = anchors.setdefault(key, {"text": r["text"], "values": {}, "pattern": pattern_of(r["text"]),
                                         "kinds": set(), "resources": set(), "routes": {}})
            a["kinds"].add(r["kind"])
            if r.get("resource_name"):
                a["resources"].add(r["resource_name"])
            for loc, v in (r.get("values") or {}).items():
                a["values"][loc] = v
            cur = a["routes"].get(route)
            if cur is None or CONFIDENCE[r["confidence"]] > CONFIDENCE[cur["confidence"]] or \
                    (r["ownership"] == "owned" and cur["ownership"] != "owned"):
                a["routes"][route] = {"confidence": r["confidence"], "ownership": r["ownership"],
                                      "widget": r.get("widget")}

    graph_routes: dict[str, list[str]] = collections.defaultdict(list)
    for route, info in routes.items():
        graph_routes[info["graph"]].append(route)

    out_anchors, index = [], collections.defaultdict(list)
    for n, (key, a) in enumerate(sorted(anchors.items(), key=lambda kv: kv[0])):
        rs = sorted(a["routes"])
        gs = sorted({routes[r]["graph"] for r in rs})
        aid = f"a{n:04d}"
        row = {"id": aid, "text": a["text"], "norm": key, "pattern": a["pattern"],
               "kinds": sorted(a["kinds"]), "resources": sorted(a["resources"]),
               "values": a["values"], "also_in_unassigned_units": key in free_keys,
               "route_count": len(rs), "graph_count": len(gs),
               "unique_to_route": len(rs) == 1, "unique_to_graph": len(gs) == 1,
               "weight": round(1 / len(rs), 4),
               "routes": [{"route": r, "graph": routes[r]["graph"], **a["routes"][r]} for r in rs]}
        out_anchors.append(row)
        for v in {key, *(norm(x) for x in a["values"].values())}:
            index[v].append(aid)

    graphs = {}
    for g, rts in sorted(graph_routes.items()):
        ids = [a["id"] for a in out_anchors if a["unique_to_graph"] and a["routes"][0]["graph"] == g]
        graphs[g] = {"routes": sorted(rts), "unique_anchor_ids": ids}
    for r, info in routes.items():
        mine = [a for a in out_anchors if any(x["route"] == r for x in a["routes"])]
        info["anchor_ids"] = [a["id"] for a in mine]
        info["unique_anchor_ids"] = [a["id"] for a in mine if a["unique_to_route"]]

    usable_a = out_anchors
    stats = {
        "routes": len(routes), "graphs": len(graphs), "units_scanned": len(units),
        "occurrences": sum(len(i["texts"]) for i in routes.values()),
        "occurrences_dropped_as_library": dropped,
        "anchors": len(out_anchors), "min_confidence": min_conf,
        "anchors_also_in_unassigned_units": sum(a["also_in_unassigned_units"] for a in out_anchors),
        "anchors_by_kind": dict(collections.Counter("+".join(a["kinds"]) for a in out_anchors)),
        "anchors_unique_to_route": sum(a["unique_to_route"] for a in usable_a),
        "anchors_unique_to_graph": sum(a["unique_to_graph"] for a in usable_a),
        "routes_without_unique_anchor": sorted(r for r, i in routes.items() if not i["unique_anchor_ids"]),
        "routes_without_any_anchor": sorted(r for r, i in routes.items() if not i["anchor_ids"]),
        "string_resources_in_apk": len(strings), "locales": sorted({l for v in strings.values() for l in v}),
        "seconds": round(time.time() - t0, 1),
    }
    return {
        "apk": Path(apk).name, "package": nav.get("package") or tree.get("package"),
        "mapping_used": bool(mapping_path), "app_prefixes": prefixes if mapping_path else None,
        "notes": ("kinds: string-resource = const resource id in the DEX (all locales in `values`); "
                  "hardcoded = string literal. confidence: high = resource, or literal passed to a named widget; "
                  "medium = literal passed to an app composable; low = other readable const-string. "
                  "Anchors drop library resources (abc_/m3c_/... resource names); the mapping only adds `original` names. "
                  "Anchors below --min-confidence (default medium) are kept in routes[].texts only. "
                  "`unassigned` lists texts of units no route owns: routes whose screen code ui-navigation could not "
                  "assign (e.g. R8-merged lambdas) are missing texts, and those texts show up here. "
                  "`pattern` is a regex for format strings with placeholders."),
        "stats": stats, "graphs": graphs, "routes": routes, "anchors": out_anchors,
        "index": dict(sorted(index.items())),
        "unassigned": {"units": len(shell),
                       "texts": [{"text": t, "kind": k, "confidence": c} for t, k, c in sorted(
                           {(r["text"], r["kind"], r["confidence"]) for r in free_rows
                            if r["confidence"] != "low" and not r.get("library_resource")})]},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk")
    ap.add_argument("ui_tree", help="ui-tree JSON of the APK")
    ap.add_argument("navigation", help="navigation JSON of the APK (ui-navigation)")
    ap.add_argument("--mapping", help="R8 mapping.txt: adds original names and app/library origin")
    ap.add_argument("--app-prefix", action="append", default=[], help="original package prefix of app code")
    ap.add_argument("--min-confidence", choices=["high", "medium", "low"], default="medium",
                    help="weakest confidence that becomes an anchor (default medium)")
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()

    tree = json.load(open(a.ui_tree))
    nav = json.load(open(a.navigation))
    prefixes = a.app_prefix or []
    if nav.get("package") and nav["package"] not in prefixes:
        prefixes = [nav["package"], *prefixes]
    res = build(a.apk, tree, nav, a.mapping, prefixes, a.min_confidence)

    out = Path(a.out_dir) / ("" if a.mapping else "no-mapping")
    if not a.mapping and Path(a.out_dir).name == "no-mapping":
        out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    f = out / f"{Path(a.apk).stem}.screen-text.json"
    f.write_text(json.dumps(res, indent=1, ensure_ascii=False))
    s = res["stats"]
    print(f"{f}: {s['routes']} routes / {s['graphs']} graphs, {s['anchors']} anchors "
          f"({s['anchors_unique_to_route']} unique to a route, {s['anchors_unique_to_graph']} to a graph), "
          f"{s['seconds']}s")


if __name__ == "__main__":
    main()
