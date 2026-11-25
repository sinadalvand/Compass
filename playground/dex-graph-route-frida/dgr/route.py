"""Routes from the outermost UI (app start -> screens -> the widget whose handler runs it) down to a
target smali method.

GAPS (../../src/gaps/static) works backward from a target over the call graph to an entry method
(a listener's onClick, a lifecycle method), finds the UI id that registers the listener, and then the
ICC path from the main activity to that activity. A Compose app has no XML ids and one activity, so
each GAPS step is replaced by its Compose counterpart:

  GAPS                                   here
  backward call graph to entry method    backward DEX graph over (method, class-id case) units
                                         (`reach.Backward`: calls, interface dispatch, lambda
                                         creation of the right R8 class-id case) up to a screen's
                                         Content unit
  listener entry (onClick)               the HANDLER hop: the first edge (from the screen side) that
                                         leaves composition, i.e. a composable creates a lambda that
                                         is not a composable (onClick = { ... })
  UI id of the listener                  the WIDGET that receives that lambda, found top-down in the
                                         screen's widget tree (ui-screen-tree + ui-handlers logic);
                                         label = widget name + its text
  activity                               the screen (navigation destination / route)
  ICC path from main activity            shortest navigation path app start -> route over the
                                         route -> route edges (ui-navigation-path), each step with
                                         its own trigger widget
"""
from __future__ import annotations

import collections
import re

from .reach import MAX_PREDS

Unit = tuple  # (method sig, (pc_lo, pc_hi) | None)


def unit_str(u: Unit) -> str:
    return u[0] + (f"@{u[1][0]}-{u[1][1]}" if u[1] else "")


def parse_unit(s: str) -> Unit:
    if "@" in s and re.fullmatch(r"\d+-\d+", s.rsplit("@", 1)[1]):
        sig, r = s.rsplit("@", 1)
        a, b = (int(x) for x in r.split("-"))
        return (sig, (a, b))
    return (s, None)


def short(sig: str) -> str:
    return sig.split("(")[0]


# ---------------------------------------------------------------- target
def target_units(nav, sig: str) -> list[dict]:
    """One unit per distinct code region of the target. A method that switches on its R8 class id
    (an R8-merged lambda class) holds several unrelated functions: each case is its own target, with
    the class ids that select it (the default case also takes every id a creation site uses that
    the switch does not list)."""
    B, dex = nav.B, nav.dex
    if dex.get(sig) is None:
        raise SystemExit(f"target {sig!r} is not a method with code in this APK")
    disp = B.dispatch(sig)
    if not disp:
        return [{"sig": sig, "region": None, "class_ids": None, "case": None}]
    cls = sig.split("->")[0]
    used = {cid for _, _, cid in B.creators.get(cls, []) if cid is not None}
    by_reg = collections.defaultdict(list)
    for cid, reg in disp.items():
        by_reg[reg].append(cid)
    out = []
    for reg, ids in sorted(by_reg.items()):
        ids = sorted(i for i in ids if i != -1)
        default = -1 in disp and disp[-1] == reg
        if default:
            ids = sorted(set(ids) | (used - set(disp)))
        out.append({"sig": sig, "region": reg, "class_ids": ids, "case": "default" if default else ids[0]})
    return out


# ---------------------------------------------------------------- backward slice
class Slice:
    """Reverse reachability from the target unit, over the Backward graph. Expansion stops at a
    screen's Content unit (a UI terminal), at units without predecessors (non-UI entry points:
    lifecycle, DI, <clinit>, ...), at library hubs (> MAX_PREDS predecessors) and at max_depth."""

    def __init__(self, nav, start: Unit, max_depth: int, max_units: int):
        B = nav.B
        self.start = start
        self.preds: dict[Unit, list] = {}
        self.term: dict[Unit, tuple] = {}
        depth = {start: 0}
        q = collections.deque([start])
        while q and len(depth) < max_units:
            u = q.popleft()
            if u[0] in B.content:
                routes = [r for reg, r in B.content[u[0]] if reg is None or reg == u[1]]
                self.term[u] = ("screen", routes) if routes else ("screen-prefix", [r for _, r in B.content[u[0]]])
                continue
            if depth[u] >= max_depth:
                self.term[u] = ("depth", None)
                continue
            ps = [(v, why) for v, why in B.preds(u) if v[0].split("->")[0] not in B.skip]
            if not ps:
                self.term[u] = ("no-caller", None)
                continue
            if len(ps) > MAX_PREDS and u != start:
                self.term[u] = ("hub", len(ps))
                continue
            self.preds[u] = list(dict.fromkeys(ps))
            for v, _ in self.preds[u]:
                if v not in depth:
                    depth[v] = depth[u] + 1
                    q.append(v)
        self.depth = depth
        self.truncated = bool(q)
        # hops to the nearest screen terminal (to enumerate UI paths first and prune dead ends)
        succ = collections.defaultdict(list)
        for u, ps in self.preds.items():
            for v, _ in ps:
                succ[v].append(u)
        self.dist = {u: 0 for u, t in self.term.items() if t[0] == "screen"}
        q = collections.deque(self.dist)
        while q:
            v = q.popleft()
            for u in succ.get(v, ()):
                if u not in self.dist:
                    self.dist[u] = self.dist[v] + 1
                    q.append(u)

    def screen_paths(self, max_paths: int, max_len: int, budget=300_000) -> list[list]:
        """Simple paths target -> screen Content, enumerated shortest-first-ish (DFS ordered by the
        distance to a screen). -> [[(unit, via_to_next), ..., (target, 'target')]] outermost first."""
        out, steps = [], 0
        if self.start not in self.dist:
            return out
        stack = [(self.start, [(self.start, "target")], {self.start})]
        while stack and len(out) < max_paths and steps < budget:
            u, path, seen = stack.pop()
            steps += 1
            t = self.term.get(u)
            if t and t[0] == "screen":
                out.append(path[::-1])
                continue
            if len(path) >= max_len:
                continue
            nxt = [(v, why) for v, why in self.preds.get(u, ()) if v not in seen and v in self.dist]
            nxt.sort(key=lambda x: -self.dist[x[0]])               # stack: nearest popped first
            for v, why in nxt:
                stack.append((v, path + [(v, why)], seen | {v}))
        return out

    def other_entries(self, limit: int) -> list[dict]:
        """Shortest path to every non-UI terminal (no caller / hub / depth): where the target is run
        from outside any screen (Activity / Application / service code, DI, static init)."""
        par = {self.start: None}
        q = collections.deque([self.start])
        while q:
            u = q.popleft()
            for v, why in self.preds.get(u, ()):
                if v not in par:
                    par[v] = (u, why)
                    q.append(v)
        out = []
        for u, t in self.term.items():
            if t[0] in ("screen",) or u not in par:
                continue
            chain, x = [], u
            while x is not None:
                p = par[x]
                chain.append((x, p[1] if p else "target"))
                x = p[0] if p else None
            out.append({"kind": t[0], "unit": u, "chain": chain, "detail": t[1]})
        out.sort(key=lambda e: (len(e["chain"]), unit_str(e["unit"])))
        return out[:limit]


# ---------------------------------------------------------------- handler / widget
def trigger_hop(chain: list, nodes: dict) -> dict | None:
    """First edge (outermost first) that leaves composition: a ui-tree node (composable / content
    lambda) -> a unit that is not one. `creates X #id` = a lambda handed to a widget / effect;
    `call` = code run while the screen composes."""
    for j in range(len(chain) - 1):
        u, why = chain[j]
        v = chain[j + 1][0]
        if u[0] in nodes and v[0] not in nodes:
            m = re.match(r"creates (L[^;]+;)(?: #(-?\d+))?", why)
            return {"index": j, "from": u, "to": v, "via": why,
                    "lambda_class": m.group(1) if m else None,
                    "class_id": int(m.group(2)) if m and m.group(2) else None}
    return None


class Screens:
    """Per route: its widget tree (ScreenTree) and the event handlers of its widgets (Analyzer).
    Built on demand and cached."""

    def __init__(self, nav, hdex, strings: dict, mapping=None):
        self.nav, self.hdex, self.strings, self.mp = nav, hdex, strings, mapping
        self._rows: dict[str, list] = {}

    def rows(self, route: str) -> list[dict]:
        if route in self._rows:
            return self._rows[route]
        from .handlers import Analyzer
        from .screen_tree import ScreenTree
        nav, d = self.nav, self.nav.by_route.get(route)
        rows = []
        if d is not None and d.content.get("method"):
            sig, region = d.content["method"], d.content.get("region")
            region = tuple(region) if region else None
            mine = nav.screen_of.get(route)
            barrier = {x.content.get("method") for x in nav.dests if x is not d and x.content.get("method")
                       and x.content.get("method") != sig}
            barrier |= {nav.screen_of.get(x.route) for x in nav.dests if x is not d
                        and nav.screen_of.get(x.route) and nav.screen_of.get(x.route) != mine}
            barrier.discard(None)
            st = ScreenTree(nav.dex, nav.tree, barrier, False, 40, None, self.strings)
            root = st.unit(sig, region, "screen", 0, frozenset())
            if not root.get("children"):
                root["children"] = self._dex_children(st, sig, region)
            root.update(route=route)
            stree = {"apk": nav.tree.get("apk"), "package": nav.tree.get("package"), "route": route, "tree": root}
            try:
                rows = Analyzer(self.hdex, stree).run()
            except Exception as ex:                                  # never lose the route over a widget
                rows = [{"error": f"handler analysis failed: {ex!r}"}]
        self._rows[route] = rows
        return rows

    def _dex_children(self, st, sig: str, region) -> list[dict]:
        """ui-tree may record the emits of only one class-id case of an R8-merged Content method;
        for the other cases, take the app composables the region calls straight from the DEX (with
        their call site, so the handler analysis can follow parameters to the caller)."""
        m = self.nav.dex.get(sig)
        kids = []
        for i in (m.ins if m else []):
            if region and not (region[0] <= i.pc < region[1]):
                continue
            if i.op.startswith("invoke") and st.T.is_app(i.arg) and i.arg in self.nav.tree["nodes"]:
                for n in st.target(sig, region, i.arg, 1, frozenset(), kind="composable"):
                    n["call_id"] = f"{sig}#{i.k}"
                    kids.append(n)
        return kids

    def named_rows(self, route: str) -> list[dict]:
        """rows() plus original names (mapping loaded after the search: it is parsed only for the
        classes the results mention)."""
        rows = self.rows(route)
        if self.mp is None or not rows or "error" in rows[0]:
            return rows
        key = ("named", route)
        if key not in self._rows:
            from .handlers import annotate
            self._rows[key] = annotate(rows, self.mp, self.hdex)
        return self._rows[key]

    def widgets_for(self, route: str, hop: dict) -> list[dict]:
        """Widgets whose handler is the lambda created at the trigger hop (class + class id; the
        creating method when ui-handlers knows it). Wrapper lambdas that only forward to it
        (`onClick = { onAccept() }`) count too."""
        cls, cid, creator = hop["lambda_class"], hop["class_id"], hop["from"][0]
        if cls is None:
            return []
        hits = []
        for n, r in enumerate(self.rows(route)):
            lam = r.get("lambda") or {}
            cands = [(lam.get("class"), lam.get("class_id"), (lam.get("created_at") or "").split("#")[0])]
            cands += [(f.get("class"), f.get("class_id"), None) for f in lam.get("forwarded_by", [])]
            for c, i, at in cands:
                if c == cls and (cid is None or i is None or i == cid):
                    hits.append((0 if at == creator else 1, n))
                    break
        best = min((h[0] for h in hits), default=None)
        named = self.named_rows(route)
        return [named[n] for k, n in hits if k == best]


def widget_step(r: dict) -> dict:
    """One tappable widget. ui-handlers reports the LIBRARY widget that takes the lambda (material3
    Button); an app widget usually wraps it (e.g. a PrimaryButton composable) and holds the label text, so the
    nearest enclosing app composable with text is reported as `app_widget` / `text`."""
    w = r["widget"]
    pn = r.get("_path_nodes") or []
    po = w.get("path_original") or []
    text, app, app_orig = w.get("text"), None, None
    for j in range(len(pn) - 1, max(-1, len(pn) - 5), -1):        # the widget and up to 3 ancestors
        x = pn[j]
        if j < len(pn) - 1 and x.get("kind") == "composable" and app is None:
            app, app_orig = x.get("label"), (po[j] if j < len(po) else None)
        if not text and x.get("text"):
            text = x["text"]
        if text and app:
            break
    if r.get("consumed_inside"):
        app, app_orig = w.get("label"), (po[-1] if po else None)
    out = {"event": r["kind"], "widget": w.get("label"), "widget_original": w.get("original"),
           "app_widget": app, "app_widget_original": app_orig, "text": text,
           "widget_path": w.get("path"), "widget_path_original": w.get("path_original"),
           "consumed_inside": r.get("consumed_inside", False),
           "handler_param": r.get("handler_param", {}).get("position"), "call": r.get("call")}
    lam = r.get("lambda") or {}
    # class-level original names are not used: R8 merges unrelated classes, so a merged lambda
    # class carries some other class's name. The body's pc-region frames name the code itself.
    out["handler"] = {k: lam.get(k) for k in ("class", "class_id", "created_at", "created_in",
                                              "created_in_original", "reference_strings") if lam.get(k) is not None}
    if lam.get("body", {}).get("original_frames"):
        out["handler"]["body_original"] = lam["body"]["original_frames"][:3]
    return {k: v for k, v in out.items() if v not in (None, [], {}, False)}


def emit_receiver(tree: dict, hop: dict) -> dict | None:
    """When no widget handler matches: the ui-tree call in the creating composable that receives the
    lambda (LaunchedEffect / DisposableEffect / remember / an unnamed composable)."""
    node = tree["nodes"].get(hop["from"][0])
    cls = hop.get("lambda_class")
    if not node or not cls:
        return None
    for e in node["emits"]:
        for a in e.get("args", []):
            if a.get("src") == f"new-instance {cls}":
                return {"callee": e.get("callee"), "name": e.get("name"), "kind": e.get("kind"),
                        "named_by": e.get("named_by"), "arg": a.get("pos")}
    return None


def classify(hop: dict | None, widgets: list, receiver: dict | None) -> str:
    if hop is None:
        return "composition"                                  # the target itself runs while composing
    if widgets:
        return "ui-event"
    if hop["lambda_class"] is None:
        return "composition"
    name = ((receiver or {}).get("name") or "").lower()
    if "effect" in name:
        return "effect"
    if receiver and receiver.get("kind") in ("call", "composable") and not receiver.get("named_by"):
        return "ui-event-unresolved"           # handed to an app composable, widget not resolved
    return "lambda"


# ---------------------------------------------------------------- names
class Names:
    """Original names from mapping.txt (optional). Everything works without it: then names come
    from what survives R8 (routes, destination labels, widget names, texts, kept classes).

    A whole method is named by the OUTER mapping frame at the pc where the route leaves it (the call
    or lambda creation site): R8 full mode drops / reorders parameters, so matching mapping entries
    by argument count (what the vendored Mapping.method does) can pick an inlined helper such as
    `fillMaxSize$default`. A class-id case (merged lambda) is named by the frames over its region."""

    def __init__(self, mp, dex=None):
        self.mp, self.dex = mp, dex

    def _rows(self, sig: str) -> list:
        cls, rest = sig.split("->")
        return self.mp.meth.get(self.mp._dots(cls), {}).get(rest.split("(")[0], [])

    def at_pc(self, sig: str, pc: int) -> tuple[str | None, list[str]]:
        rows = [r for r in self._rows(sig) if r[0] is not None and r[0] <= pc + 1 <= r[1]]
        if not rows:
            return None, []
        outer = [r[2] for r in rows if r[4]]
        name = outer[-1] if outer else rows[-1][2]
        return name, [r[2] for r in rows if r[2] != name]

    def vote(self, sig: str, region=None) -> str | None:
        """Most common outer frame at the call sites of a method or of one class-id case (app names
        first). R8 gives several overloads / merged cases the same obfuscated name, so mapping rows
        are mixed; voting at this code's own call pcs favours its own frames."""
        m = self.dex.get(sig) if self.dex else None
        freq = collections.Counter()
        for i in (m.ins if m else []):
            if i.op.startswith("invoke") and (region is None or region[0] <= i.pc < region[1]):
                name, _ = self.at_pc(sig, i.pc)
                if name:
                    freq[name] += 1
        if not freq:
            return None
        app = [q for q, _ in freq.most_common() if self.mp.is_app(q)]
        return app[0] if app else freq.most_common(1)[0][0]

    def method_outer(self, sig: str) -> str | None:
        return self.vote(sig) or self.mp.method(sig)

    def unit(self, u: Unit, pc: int | None = None, target: bool = False) -> dict:
        """target=True: a merged-lambda case is named after the app function inlined into it (the
        seed), with the lambda it was written in as `lambda`."""
        if self.mp is None:
            return {}
        if u[1]:
            fr = self.mp.frames(u[0], u[1])
            v = self.vote(u[0], u[1])
            out = {"name": (fr[0] if fr else v) if target else (v or (fr[0] if fr else None))}
            lam = next((f for f in fr if self.mp.is_app(f) and "lambda" in f.rsplit(".", 1)[-1].lower()), None)
            if target and lam and lam != out["name"]:
                out["lambda"] = lam                       # the lambda the case's code was written in
            if len(fr) > 1:
                out["inlined_frames"] = fr[:6]
            return out
        if pc is not None:
            name, inner = self.at_pc(u[0], pc)
            if name:
                out = {"name": name}
                if inner:
                    out["inlined_at_call"] = inner[:4]
                return out
        return {"name": self.method_outer(u[0])}

    def node(self, nid: str | None) -> str | None:
        """Name of a screen-tree node id: 'sig', 'sig@a-b' (a case) or 'sig#k' (a call site)."""
        if self.mp is None or not nid or "->" not in nid:
            return None
        if "#" in nid:
            sig, k = nid.rsplit("#", 1)
            m = self.dex.get(sig) if self.dex else None
            if m and k.isdigit() and int(k) < len(m.ins):
                return self.at_pc(sig, m.ins[int(k)].pc)[0]
            return None
        u = parse_unit(nid)
        return self.unit(u).get("name")

    def method(self, sig: str | None) -> str | None:
        return self.method_outer(sig) if (self.mp and sig) else None

    def cls(self, c: str | None) -> str | None:
        return self.mp.class_name(c) if (self.mp and c) else None


def edge_pc(B, u: Unit, why: str, v: Unit) -> int | None:
    """pc in u of the call / lambda creation that leads to v (for naming the source frame)."""
    inside = (lambda pc: u[1] is None or u[1][0] <= pc < u[1][1])
    if why.startswith("creates"):
        m = re.match(r"creates (L[^;]+;)(?: #(-?\d+))?", why)
        cid = int(m.group(2)) if m and m.group(2) else None
        for csig, pc, c in B.creators.get(m.group(1) if m else "", []):
            if csig == u[0] and inside(pc) and (cid is None or c == cid):
                return pc
        return None
    for csig, pc in B.callers.get(v[0], []):
        if csig == u[0] and inside(pc):
            return pc
    return None


def role_of(u: Unit, nav, target: Unit, content_routes: dict) -> str:
    if u == target:
        return "target"
    if u in content_routes:
        return "screen-content"
    node = nav.tree["nodes"].get(u[0])
    if node is not None:
        return "content-lambda" if node.get("cls") == "LAMBDA_BODY" else "composable"
    return "method"


def all_classes(obj) -> set[str]:
    import json
    return set(re.findall(r"L[A-Za-z0-9_$/]+;", json.dumps(obj, default=str)))
