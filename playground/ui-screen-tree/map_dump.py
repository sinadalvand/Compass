"""map_dump: map a runtime uiautomator dump (accessibility tree) onto static screen trees.

Patterns used (see README "Mapping a runtime dump"):
  1. resource-id anchor   runtime text -> string resource id(s) in ANY locale; static texts carry
                          the stringResource id (`text_res`), so German/English/... all match
  2. kind match           Text <-> TextView, onClick widget <-> clickable View / Button,
                          Icon/Image <-> leaf View, LazyColumn <-> container of repeated rows
  3. invisible statics    Column/Row/Box/Spacer/slots emit no accessibility node: skipped
  4. alternative branches content lambdas handed to one call (e.g. expanded / stacked) are tried
                          one at a time; the best-aligned branch is the one that was composed
  5. composition order    Compose builds the semantics tree in composition order, so the
                          pre-order token sequences are aligned (Needleman-Wunsch with gaps)
  6. data-driven items    rows inside a runtime list map to the static LazyColumn as items
  7. conditional nodes    static-only nodes (e.g. a back button not shown) are gaps

usage: python map_dump.py <dump.xml> <screen-tree.json> [more screen-tree.json ...] --apk APK
                          [--out-dir output]
writes <out-dir>/<dump stem>.mapping.json and .md (best screen first)
"""
from __future__ import annotations

import argparse
import collections
import itertools
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ANCHOR, KIND, COMPAT, MISMATCH, RES_CLASH, GAP = 6.0, 2.0, 1.0, -2.0, -3.0, -0.5


# ------------------------------------------------------------------ resources
def load_resources(apk: str):
    """{locale: {id: value}} and value -> {(locale, id)} over every locale."""
    from androguard.core.apk import APK
    res = APK(apk).get_android_resources()
    tables: dict[str, dict[int, str]] = collections.defaultdict(dict)
    for locales in res.get_resolved_strings().values():
        for loc, strings in locales.items():
            tables[loc].update(strings)
    rev: dict[str, set] = collections.defaultdict(set)
    for loc, strings in tables.items():
        for rid, v in strings.items():
            rev[norm(v)].add((loc, rid))
    return tables, rev


def norm(s) -> str:
    return re.sub(r"\s+", " ", str(s)).strip()


# ------------------------------------------------------------------ runtime side
def parse_bounds(b: str):
    x1, y1, x2, y2 = map(int, re.findall(r"-?\d+", b))
    return x1, y1, x2, y2


def runtime_tokens(xml_path: str, rev) -> tuple[list[dict], dict]:
    root = ET.parse(xml_path).getroot()
    nodes = [n for n in root.iter("node")]
    pkgs = collections.Counter(n.get("package") for n in nodes if n.get("text"))
    app_pkg = next((p for p, _ in pkgs.most_common() if not p.startswith(("com.android", "android"))), None)

    def info(n, depth):
        cls = n.get("class", "").split(".")[-1]
        return {"class": cls, "text": n.get("text") or "", "desc": n.get("content-desc") or "",
                "clickable": n.get("clickable") == "true", "scrollable": n.get("scrollable") == "true",
                "bounds": n.get("bounds"), "depth": depth}

    toks: list[dict] = []
    locales = collections.Counter()

    def texts_below(n):
        return [c.get("text") for c in n.iter("node") if c.get("text")]

    def res_of(text):
        hits = rev.get(norm(text), set())
        for loc, _ in hits:
            locales[loc] += 1
        return {rid for _, rid in hits}

    def visit(n, depth, inside_list=False):
        if n.get("package") != app_pkg:
            for c in n:
                visit(c, depth + 1, inside_list)
            return
        d = info(n, depth)
        kids = [c for c in n if c.tag == "node"]
        clickable_kids = [c for c in kids if c.get("clickable") == "true"]
        if not inside_list and len(clickable_kids) >= 2 and len(clickable_kids) >= len(kids) - 1:
            # repeated clickable rows: a (lazy) list; its rows are data-driven items
            rows = [{"texts": texts_below(c), "bounds": c.get("bounds")} for c in clickable_kids]
            toks.append({**d, "kind": "list", "res": set(), "items": rows})
            return
        if d["clickable"]:
            txt = texts_below(n)
            has_button = any(c.get("class", "").endswith("Button") for c in n.iter("node"))
            res = set().union(*[res_of(t) for t in txt]) if txt else set()
            toks.append({**d, "kind": "button" if (has_button or txt) else "click", "res": res,
                         "texts": txt})
            return                                             # merged semantics: children belong to it
        if d["text"] or d["desc"]:
            label = d["text"] or d["desc"]
            toks.append({**d, "kind": "text", "res": res_of(label), "texts": [label]})
        elif not kids:
            toks.append({**d, "kind": "image", "res": set(), "texts": []})
        for c in kids:
            visit(c, depth + 1, inside_list)

    visit(root, 0)
    for i, t in enumerate(toks):
        t["i"] = i
    return toks, {"package": app_pkg, "locale_votes": dict(locales.most_common(5))}


# ------------------------------------------------------------------ static side
INVISIBLE = {"layout", "slot", "screen-ref", "unresolved", "remember", "lib-call"}


def static_kind(n: dict) -> str | None:
    label = n.get("label") or ""
    if n["kind"] == "widget":
        if label == "Text":
            return "text"
        if label in ("Icon", "Image"):
            return "image"
        if label.startswith("Lazy"):
            return "list"
        if label.endswith("Button") or "Button" in label:
            return "button"
        return None
    if n["kind"] == "composable" and n.get("unboundaried"):
        callee = n.get("callee") or ""
        # a UI element returns nothing; Modifier builders / lambda constructors are not widgets
        if n.get("handlers") and callee.endswith(")V") and "-><init>" not in callee:
            return "button" if n.get("text") else "click"
    return None


def top_layout(n: dict) -> str | None:
    """First Row / Column met below a branch lambda (breadth-first): the branch's orientation."""
    queue = list(n.get("children", []))
    while queue:
        c = queue.pop(0)
        if c["kind"] == "layout" and c.get("label") in ("Row", "Column"):
            return c["label"]
        queue += c.get("children", [])
    return None


def runtime_orientation(pairs) -> str | None:
    """Column if the matched runtime nodes are stacked (x ranges overlap, y increasing), Row if
    they sit side by side (y ranges overlap)."""
    boxes = [parse_bounds(r["bounds"]) for s, r in pairs if s and r]
    if len(boxes) < 2:
        return None
    vertical = horizontal = 0
    for a, b in zip(boxes, boxes[1:]):
        x_overlap = min(a[2], b[2]) - max(a[0], b[0])
        y_overlap = min(a[3], b[3]) - max(a[1], b[1])
        vertical += x_overlap > 0 and y_overlap <= 0
        horizontal += y_overlap > 0 and x_overlap <= 0
    return "Column" if vertical > horizontal else "Row" if horizontal > vertical else None


def propagate_texts(n: dict) -> None:
    """A text handed to a composable (PageHeader(title, subtitle)) ends up in its Text children:
    give the Text descendants without a resource id of their own those ids, in order."""
    res = list(n.get("text_res") or [])
    if res and n["kind"] == "composable" and not n.get("unboundaried"):
        texts = [d for d in walk(n) if d is not n and static_kind(d) == "text" and not d.get("text_res")]
        for d, r in zip(texts, res):
            d["text_res"], d["inherited_from"] = [r], n["id"]
    for c in n.get("children", []):
        propagate_texts(c)


def walk(n: dict):
    yield n
    for c in n.get("children", []):
        yield from walk(c)


def alternative_groups(n: dict, out: list) -> None:
    lams = [c for c in n.get("children", []) if c["kind"] == "lambda" and any(static_kind(d) for d in walk(c))]
    if len(lams) >= 2:
        out.append((n["id"], lams))
    for c in n.get("children", []):
        alternative_groups(c, out)


def static_tokens(n: dict, drop: set[int], path=()) -> list[dict]:
    if id(n) in drop:
        return []
    out = []
    k = static_kind(n)
    if k and n["kind"] not in INVISIBLE:
        out.append({"kind": k, "res": {int(r, 16) for r in n.get("text_res") or []},
                    "label": n.get("label"), "id": n.get("id"), "original": n.get("original"),
                    "texts": n.get("text") or [], "path": " > ".join(path[-3:])})
        if k in ("button", "list"):
            return out                                       # merged / data-driven below
    name = (n.get("original") or n.get("label") or "").split(" | ")[0].rsplit(".", 1)[-1]
    for c in n.get("children", []):
        out += static_tokens(c, drop, path + ((name,) if n["kind"] in ("composable", "screen") else ()))
    return out


# ------------------------------------------------------------------ alignment
def score(s: dict, r: dict) -> float:
    if s["res"] and r["res"]:
        if s["res"] & r["res"]:
            return ANCHOR + (KIND if s["kind"] == r["kind"] else 0)
        return RES_CLASH
    if s["kind"] == r["kind"]:
        return KIND
    if {s["kind"], r["kind"]} <= {"button", "click"}:
        return COMPAT
    return MISMATCH


def align(S: list[dict], R: list[dict]):
    n, m = len(S), len(R)
    D = [[0.0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        D[i][0] = D[i - 1][0] + GAP
    for j in range(1, m + 1):
        D[0][j] = D[0][j - 1] + GAP
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            D[i][j] = max(D[i - 1][j - 1] + score(S[i - 1], R[j - 1]), D[i - 1][j] + GAP, D[i][j - 1] + GAP)
    pairs, i, j = [], n, m
    while i > 0 or j > 0:
        if i and j and D[i][j] == D[i - 1][j - 1] + score(S[i - 1], R[j - 1]):
            pairs.append((S[i - 1], R[j - 1]))
            i, j = i - 1, j - 1
        elif i and D[i][j] == D[i - 1][j] + GAP:
            pairs.append((S[i - 1], None))
            i -= 1
        else:
            pairs.append((None, R[j - 1]))
            j -= 1
    return D[n][m], pairs[::-1]


def map_screen(tree_json: dict, R: list[dict]) -> dict:
    root = tree_json["tree"]
    propagate_texts(root)
    groups: list = []
    alternative_groups(root, groups)
    # every combination of "one branch per group", plus "all branches"
    choices = [list(range(len(lams))) + [None] for _, lams in groups]
    best = None
    for combo in itertools.islice(itertools.product(*choices), 64):
        drop = {id(l) for (_, lams), pick in zip(groups, combo) if pick is not None
                for k, l in enumerate(lams) if k != pick}
        S = static_tokens(root, drop)
        sc, pairs = align(S, R)
        # tie-break between branches with the same token order: the branch whose top layout
        # (Row / Column) matches how the runtime nodes are laid out on screen
        orient = runtime_orientation(pairs)
        geo = sum(0.25 for (_, lams), p in zip(groups, combo)
                  if p is not None and orient and top_layout(lams[p]) == orient)
        if best is None or sc + geo > best["score"] + best["geometry"]:
            branch = [{"group": g, "chosen": (lams[p].get("original") or lams[p]["id"]) if p is not None else "all",
                       "layout": top_layout(lams[p]) if p is not None else None}
                      for (g, lams), p in zip(groups, combo)]
            best = {"score": sc, "geometry": geo, "orientation": orient, "pairs": pairs,
                    "branches": branch, "static_tokens": len(S)}
    runtime_res = [r for r in R if r["res"]]
    anchors = [(s, r) for s, r in best["pairs"] if s and r and s["res"] & r["res"]]
    best["anchors"] = len(anchors)
    best["runtime_text_tokens"] = len(runtime_res)
    best["anchor_coverage"] = round(len(anchors) / len(runtime_res), 3) if runtime_res else 0.0
    return best


# ------------------------------------------------------------------ output
def fmt_r(r):
    if r is None:
        return "—"
    t = " / ".join(r.get("texts") or [])[:45]
    extra = f" ({len(r['items'])} rows)" if r["kind"] == "list" else ""
    return f"`{r['class']}` {r['kind']}{extra} {t!r} {r['bounds']}"


def fmt_s(s):
    if s is None:
        return "—"
    o = (s.get("original") or "").split(" | ")[0].rsplit(".", 1)[-1]
    t = " / ".join(s.get("texts") or [])[:40]
    return f"`{s['label']}`{' = ' + o if o else ''} {s['kind']} {t!r}"


def evidence(s, r):
    if s and r:
        if s["res"] & r["res"]:
            return "resource id " + ", ".join(hex(x) for x in sorted(s["res"] & r["res"]))
        if s["res"] and r["res"]:
            return "kind only (resource ids differ)"
        return "kind + order" if s["kind"] == r["kind"] else "order (compatible kind)"
    return "static only (invisible / conditional)" if s else "runtime only"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dump")
    ap.add_argument("trees", nargs="+")
    ap.add_argument("--apk", required=True)
    ap.add_argument("--out-dir", default="output")
    a = ap.parse_args()

    tables, rev = load_resources(a.apk)
    R, rinfo = runtime_tokens(a.dump, rev)
    results = []
    for p in a.trees:
        tj = json.loads(Path(p).read_text())
        best = map_screen(tj, R)
        results.append({"tree": p, "route": tj["route"], **best})
    results.sort(key=lambda x: (x["anchor_coverage"], x["score"]), reverse=True)

    locale = next(iter(rinfo["locale_votes"]), None)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(a.dump).stem
    L = [f"# Runtime ↔ static mapping: `{Path(a.dump).name}`", "",
         f"Runtime package `{rinfo['package']}`, {len(R)} runtime tokens; locale votes {rinfo['locale_votes']} "
         f"(most likely `{locale}`).", "", "## Screen ranking", "",
         "| route | score | anchors / runtime text tokens | coverage | branch chosen |", "|---|---:|---:|---:|---|"]
    for x in results:
        br = "; ".join(f"{b['chosen'].split('.')[-1]} ({b['layout'] or '-'})" for b in x["branches"]) or "-"
        br += f"; runtime layout {x['orientation']}" if x.get("orientation") else ""
        L.append(f"| `{x['route']}` | {x['score']:.1f} | {x['anchors']} / {x['runtime_text_tokens']} | "
                 f"{x['anchor_coverage']:.0%} | {br} |")
    top = results[0]
    L += ["", f"## Node mapping for the best screen: `{top['route']}`", "",
          "| # | runtime (uiautomator) | static (screen-tree) | evidence |", "|---|---|---|---|"]
    for k, (s, r) in enumerate(top["pairs"], 1):
        L.append(f"| {k} | {fmt_r(r)} | {fmt_s(s)} | {evidence(s, r)} |")
    (out / f"{stem}.mapping.md").write_text("\n".join(L) + "\n")

    def ser(t):
        return None if t is None else {k: (sorted(hex(x) for x in v) if k == "res" else v) for k, v in t.items()}
    (out / f"{stem}.mapping.json").write_text(json.dumps(
        {"dump": a.dump, "runtime": rinfo, "locale": locale,
         "screens": [{**{k: v for k, v in x.items() if k != "pairs"},
                      "pairs": [{"static": ser(s), "runtime": ser(r), "evidence": evidence(s, r)}
                                for s, r in x["pairs"]]} for x in results]},
        indent=1, default=str))
    print("\n".join(L))
    print(f"-> {out}/{stem}.mapping.{{md,json}}")


if __name__ == "__main__":
    main()
