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
                # 7.0: a Content method shared by several destinations (Navigation 3 entry provider, R8-merged
                # lambda) is split into class-id regions; a region-exact destination wins over destinations
                # registered with the whole method, which would otherwise claim every other region's code too
                exact = [r for reg, r in B.content[u[0]] if reg is not None and reg == u[1]]
                routes = exact or [r for reg, r in B.content[u[0]] if reg is None]
                self.term[u] = ("screen", routes) if routes else ("screen-prefix", [r for _, r in B.content[u[0]]])
                continue
            if depth[u] >= max_depth:
                self.term[u] = ("depth", None)
                continue
            # 1-compass-static: a unit whose only caller is itself (e.g. an obfuscated `super.onCreate`
            # that resolves back to the same method) is an entry point, not an endless loop
            ps = [(v, why) for v, why in B.preds(u) if v[0].split("->")[0] not in B.skip and v != u]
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
    # v9: an R8-merged lambda class is a ui-tree node when some of its cases are composable lambdas; a `creates X
    # #id` edge into one class-id case of it (a region) still hands a plain handler to a widget
    for j in range(len(chain) - 1):
        u, why = chain[j]
        v = chain[j + 1][0]
        m = re.match(r"creates (L[^;]+;) #(-?\d+)", why or "")
        if m and u[0] in nodes and v[1] is not None:
            return {"index": j, "from": u, "to": v, "via": why, "lambda_class": m.group(1),
                    "class_id": int(m.group(2)), "merged_case_node": True}
    return None


SHELL = "<app-shell>"
ACTIVITY = "<activity:"
SHELL_NODES = 6000        # v13: node budget of one activity's shell tree (apps without a navigation graph)


def is_shell(route: str | None) -> bool:
    """v13: UI outside every navigation destination: the launcher activity's own content (`<app-shell>`) or the
    content of another activity (`<activity:fully.qualified.Name>`)."""
    return route == SHELL or (route or "").startswith(ACTIVITY)


def shell_activity(route: str | None) -> str | None:
    return route[len(ACTIVITY):-1] if (route or "").startswith(ACTIVITY) else None


class Screens:
    """Per route: its widget tree (ScreenTree) and the event handlers of its widgets (Analyzer).
    Built on demand and cached."""

    def __init__(self, nav, hdex, strings: dict, mapping=None):
        self.nav, self.hdex, self.strings, self.mp = nav, hdex, strings, mapping
        self._rows: dict[str, list] = {}
        self.launcher: str | None = None           # v13: launcher activity (class descriptor)
        self.activities: dict[str, str] = {}       # class descriptor -> manifest name
        self._shell: dict[str, dict] | None = None
        self.shell_errors: dict[str, str] = {}

    # -- v13: the app shell is a screen per activity (what the activity's own code composes)
    def set_activities(self, launcher: str | None, activities) -> None:
        d = lambda n: f"L{n.replace('.', '/')};"  # noqa: E731
        self.launcher = d(launcher) if launcher else None
        self.activities = {d(a): a for a in activities or []}

    def _barrier(self, d=None) -> set:
        nav = self.nav
        mine = nav.screen_of.get(d.route) if d is not None else None
        sig = d.content.get("method") if d is not None else None
        barrier = {x.content.get("method") for x in nav.dests if x is not d and x.content.get("method")
                   and x.content.get("method") != sig}
        barrier |= {nav.screen_of.get(x.route) for x in nav.dests if x is not d
                    and nav.screen_of.get(x.route) and nav.screen_of.get(x.route) != mine}
        barrier.discard(None)
        return barrier

    def _activity_classes(self, cls: str) -> list[str]:
        """The activity class and its app superclasses in the DEX (a base activity may call setContent)."""
        out, c, H = [], cls, self.nav.B.H
        while c and c in self.nav.dex.by_class and c not in out and len(out) < 3:
            out.append(c)
            c = next((p for p in H.sup.get(c, [])[:1]), None)
            if c in self.activities and c != cls:
                break                                  # another manifest activity: it has its own shell
        return out

    def _activity_tree(self, cls: str) -> dict:
        """ScreenTree of one activity: the composable lambdas its own methods create (`setContent { }`, also read
        from a ComposableSingletons field) and the app composables they call. Destinations are barriers."""
        from .screen_tree import ScreenTree
        from .screens import _field_ids
        nav = self.nav
        st = ScreenTree(nav.dex, nav.tree, self._barrier(), False, 40, None, self.strings)
        st.budget = SHELL_NODES
        kids, seen = [], set()

        def add(nodes):
            for n in nodes:
                if n.get("kind") in ("unresolved", "screen-ref") or n.get("id") in seen:
                    continue
                seen.add(n.get("id"))
                kids.append(n)
        own = []
        for c in self._activity_classes(cls):
            for m in nav.dex.methods(c):
                if m.sig in nav.tree["nodes"]:
                    own.append(m.sig)                  # a composable member function: a root only if nothing calls it
                    continue
                add(st.dex_body(m.sig, None, 1, frozenset()))
                for i in m.ins:
                    if i.op.startswith("sget-object"):
                        for lam in _field_ids(nav.dex, i.arg.split(" ")[0]):
                            for b in st._lambda_bodies(lam):
                                add(st.target(m.sig, None, b, 1, frozenset(), kind="lambda"))
        units = set()

        def walk(n):
            if n.get("id"):
                units.add(n["id"].split("@")[0].split("#")[0])
            for c in n.get("children") or []:
                walk(c)
        for k in kids:
            walk(k)
        for sig in own:
            if sig not in units:
                n = st.unit(sig, None, "composable", 1, frozenset())
                add([n])
                walk(n)
        return {"kind": "screen", "id": cls + "->shell()V", "label": cls, "children": kids, "_units": units,
                "_st": st, "_truncated": st.budget is not None and st.budget < 0}

    def shell_index(self) -> dict[str, dict]:
        """route -> {activity, tree, units}: `<app-shell>` for the launcher activity, `<activity:Name>` for every
        other activity that composes something. Built once (in the parent, before the workers fork)."""
        if self._shell is None:
            out = {}
            for cls, name in sorted(self.activities.items()):
                if cls not in self.nav.dex.by_class:
                    continue
                try:
                    t = self._activity_tree(cls)
                except Exception as ex:                # never lose the APK over one activity
                    import traceback
                    tb = traceback.extract_tb(ex.__traceback__)[-1]
                    self.shell_errors[name] = f"{ex!r} at {tb.filename.rsplit('/', 1)[-1]}:{tb.lineno}"
                    t = {"kind": "screen", "id": cls + "->shell()V", "label": cls, "children": [], "_units": set(),
                         "_st": None, "error": repr(ex)}
                if not t["children"] and cls != self.launcher:
                    continue
                route = SHELL if cls == self.launcher else f"{ACTIVITY}{name}>"
                out[route] = {"activity": name, "cls": cls, "tree": t, "units": t["_units"]}
            if SHELL not in out:
                out[SHELL] = {"activity": self.activities.get(self.launcher), "cls": self.launcher,
                              "tree": {"kind": "screen", "id": "shell", "label": SHELL, "children": [], "_units": set(), "_st": None},
                              "units": set()}
            self._shell = out
        return self._shell

    def add_shell_roots(self, route: str, units: list) -> int:
        """v13: composables that start a shell chain but that no activity tree holds (the static tree does not link
        them to `setContent`: a page behind a navigation the tool did not resolve, a composable handed around as a
        value). Their widgets belong to the shell all the same: each becomes one more root of its tree."""
        x = self.shell_index().get(route)
        if x is None:
            return 0
        t, n = x["tree"], 0
        st = t.get("_st")
        if st is None:
            from .screen_tree import ScreenTree
            st = ScreenTree(self.nav.dex, self.nav.tree, self._barrier(), False, 40, None, self.strings)
            st.budget = SHELL_NODES
            t["_st"] = st
            if t.get("id") == "shell":
                t["id"] = (x.get("cls") or "Lapp;") + "->shell()V"

        def walk(node):
            if node.get("id"):
                x["units"].add(node["id"].split("@")[0].split("#")[0])
            for c in node.get("children") or []:
                walk(c)
        for sig, region in list(dict.fromkeys(units))[:60]:
            if sig in x["units"] or sig not in self.nav.tree["nodes"]:
                continue
            kind = "lambda" if self.nav.tree["nodes"][sig].get("cls") == "LAMBDA_BODY" else "composable"
            try:
                node = st.unit(sig, tuple(region) if region else None, kind, 1, frozenset())
            except Exception:
                continue
            node["orphan_root"] = True
            t.setdefault("children", []).append(node)
            walk(node)
            n += 1
        self._rows.pop(route, None)
        return n

    def shell_route_of(self, sig: str) -> str:
        """The shell (activity) whose content holds the composable `sig`: the launcher's when it does, else the
        first other activity's; a composable no activity tree holds goes to the activity whose code is met first
        backwards from it, else to the launcher shell."""
        idx = self.shell_index()
        if sig in idx[SHELL]["units"]:
            return SHELL
        for route, x in idx.items():
            if route != SHELL and sig in x["units"]:
                return route
        if len(idx) > 1:
            m = self.nav.dex.get(sig)
            try:
                own = self.nav.B.nearest_owner(sig, m.ins[0].pc if m and m.ins else 0, set(self.activities),
                                               max_depth=25, max_units=4000)
            except Exception:
                own = None
            for route, x in idx.items():
                if own and x["cls"] == own:
                    return route
        return SHELL

    def _shell_rows(self, route: str) -> list[dict]:
        from .handlers import Analyzer
        x = self.shell_index().get(route)
        if not x or not x["tree"].get("children"):
            return []
        root = x["tree"]
        tree = {k: v for k, v in root.items() if not k.startswith("_")}
        tree["route"] = route
        stree = {"apk": self.nav.tree.get("apk"), "package": self.nav.tree.get("package"), "route": route, "tree": tree}
        try:
            rows = Analyzer(self.hdex, stree).run()
            if root.get("_st") is not None and expand_lazy_params(root["_st"], tree, rows):
                rows = Analyzer(self.hdex, stree).run()
        except Exception as ex:
            rows = [{"error": f"handler analysis failed: {ex!r}"}]
        return rows

    def rows(self, route: str) -> list[dict]:
        if route in self._rows:
            return self._rows[route]
        if is_shell(route):                                         # v13
            self._rows[route] = self._shell_rows(route)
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
                if expand_lazy_params(st, root, rows):            # v12: list content handed in as a parameter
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

    # -- v9: parameter flow (the hop lambda is handed to an app composable that wraps it)
    def widgets_via_param(self, route: str, callee: str | None, pos: int | None) -> tuple[list[dict], list[dict]]:
        """The hop lambda is argument `pos` of the app composable `callee` (`received_by`). Follow that parameter
        inside `callee` (and further app composables it is passed to): every lambda created there that captures
        it (`onClick = { onOpen(id) }`) is a handler; the screen's widgets whose handler is such a wrapper are the
        components to touch. Returns (widget rows, the flow steps that led to them)."""
        if not callee or pos is None:
            return [], []
        wraps, flow = param_wrappers(self.nav.dex, callee, pos, self.nav.tree["nodes"])
        if not wraps:
            return [], flow
        rows, named = self.rows(route), None
        hits = []
        for n, r in enumerate(rows):
            lam = r.get("lambda") or {}
            cands = [(lam.get("class"), lam.get("class_id"))] + [(f.get("class"), f.get("class_id"))
                                                                for f in lam.get("forwarded_by", [])]
            if any((c, i) in wraps for c, i in cands if c):          # exact class id (None only matches None)
                hits.append(n)
        if hits:
            named = self.named_rows(route)
        return [named[n] for n in hits], flow


def expand_lazy_params(st, root: dict, rows: list) -> bool:
    """v12: a LazyColumn / LazyRow / grid / pager whose content lambda was not created at the call (passed in as a
    parameter: Breezy's settings, Reply's inbox) has no item children after ScreenTree.lazy_items; the handler
    analysis knows that lambda (class + class id). Attach its body (that case) under the list node. True if any."""
    from .screen_tree import LAZY_CONTAINERS
    from .dex import class_id_dispatch
    nodes = {}

    def walk(n):
        nodes.setdefault(n.get("id"), []).append(n)
        for c in n.get("children") or []:
            walk(c)
    walk(root)
    done = False
    for r in rows:
        w = (r or {}).get("widget") or {}
        lam = (r or {}).get("lambda") or {}
        if (w.get("label") or "").split("-")[0] not in LAZY_CONTAINERS or not lam.get("class"):
            continue
        for n in nodes.get(w.get("node_id")) or []:
            if any(c.get("in_lazy_item") for c in n.get("children") or []):
                continue
            kids = []
            for b in st.dex.methods(lam["class"]):
                if b.name in ("<init>", "<clinit>") or not b.desc.startswith("(Ljava/lang/Object;)"):
                    continue
                disp = class_id_dispatch(b)
                region = None
                if disp and lam.get("class_id") is not None:
                    region = disp[1].get(lam["class_id"], disp[1].get(-1))
                    if region is None:
                        continue
                u = st.unit(b.sig, tuple(region) if region else None, "lambda", 1, frozenset(), class_id=lam.get("class_id"))
                if u.get("children"):
                    kids.append(u)
            if kids:
                st.mark_lazy(kids)
                n.setdefault("children", []).extend(kids)
                done = True
    return done


def own_case(m, screen_sig: str | None):
    """v10: a destination whose Content is an R8-merged lambda method without a region (Habitized onboarding_third:
    `Lw3/F;->i`, all cases): the class-id case that calls the destination's screen composable. Without it the screen
    tree takes in every other destination of the merged method (onboarding_third listed backup / home widgets)."""
    from .dex import class_id_dispatch
    if m is None or not screen_sig:
        return None
    disp = class_id_dispatch(m)
    if not disp:
        return None
    hits = {cid: r for cid, r in disp[1].items()
            if any(r[0] <= i.pc < r[1] and i.op.startswith("invoke") and i.arg == screen_sig for i in m.ins)}
    return next(iter(hits.values())) if len(hits) == 1 else None


def _arg_index(op: str, callee: str, reg_pos: int) -> int | None:
    """Register position in an invoke -> parameter index of the callee (receiver excluded, wide = 2 regs)."""
    from .dex import params_of
    try:
        ps = params_of(callee[callee.index("("):])
    except ValueError:
        return None
    slot = 0 if "static" in op else 1
    if reg_pos < slot:
        return None
    for k, p in enumerate(ps):
        if slot == reg_pos:
            return k
        slot += 2 if p in ("J", "D") else 1
        if slot > reg_pos:
            return None
    return None


def _consumer(m, k: int, cls: str, val) -> dict | None:
    """The first call after instruction k that takes the new `cls` instance as an argument (the widget composable
    that receives the wrapper lambda): {widget_smali, call_site, arg}."""
    for j in m.ins[k + 1:k + 60]:
        if not j.op.startswith("invoke") or "-><init>(" in j.arg:
            continue
        for rp, r in enumerate(j.regs):
            v = val(j.k, r)
            if v and v[0] == "new" and v[1] == cls:
                return {"widget_smali": j.arg, "call_site": f"{m.sig}#{j.k}", "arg": _arg_index(j.op, j.arg, rp)}
    return None


def _ctor_field(dex, ctor: str, k: int) -> str | None:
    """The field `<init>` stores its parameter k in (`iput-object pK, p0, L->f`)."""
    from .dex import track
    m = dex.get(ctor)
    if m is None:
        return None
    val = track(m, params=True)
    for i in m.ins:
        if i.op.startswith("iput") and i.regs and val(i.k, i.regs[0]) == ("param", k):
            return i.arg.split(" ")[0]
    return None


def field_wrappers(dex, cls: str, fld: str, cid, nodes: dict, depth: int, seen) -> tuple[set, list]:
    """Inside the methods of wrapper `cls` (its class-id case when merged): lambdas created from the value of field
    `fld` (iget-object this.fld -> new L(.., v, ..)) and app composables it is passed to (followed as parameters)."""
    from .dex import class_id_dispatch
    if depth > 4 or (cls, fld) in seen:
        return set(), []
    seen.add((cls, fld))
    out, flow = set(), [{"field": fld}]
    for m in dex.methods(cls):
        if m.name == "<init>":
            continue
        disp = class_id_dispatch(m) if cid is not None else None
        region = disp[1].get(cid) if disp else None
        held: set = set()
        val = None
        for i in m.ins:
            if region and not (region[0] <= i.pc < region[1]) and i.pc >= min(r[0] for r in disp[1].values()):
                continue
            if i.op.startswith("iget-object") and i.arg.split(" ")[0] == fld and i.regs:
                held.add(i.regs[0])
                continue
            if i.op.startswith("move-object") and len(i.regs) == 2:
                (held.add if i.regs[1] in held else held.discard)(i.regs[0])
                continue
            if not i.op.startswith("invoke") or not (set(i.regs) & held):
                if i.regs and not i.op.startswith(("invoke", "if-", "check-cast")):
                    held.discard(i.regs[0])
                continue
            if "-><init>(" in i.arg and i.op.startswith("invoke-direct"):
                c2 = i.arg.split("->")[0]
                from .dex import track
                val = val or track(m)
                last = val(i.k, i.regs[-1])
                c_id = last[1] if i.arg.endswith("I)V") and last and last[0] == "const" else None
                out.add((c2, c_id))
                flow.append({"wrapper": c2, "class_id": c_id, "at": f"{m.sig}#{i.k}",
                             "consumer": _consumer(m, i.k, c2, val)})
            elif i.arg in nodes:
                for rp, r in enumerate(i.regs):
                    if r in held:
                        k = _arg_index(i.op, i.arg, rp)
                        if k is not None:
                            o2, f2 = param_wrappers(dex, i.arg, k, nodes, depth + 1, seen)
                            out |= o2; flow += f2
    return out, flow


def param_wrappers(dex, callee: str, pos: int, nodes: dict, depth: int = 0, seen=None) -> tuple[set, list]:
    """Lambdas (class, class_id) created inside `callee` (or deeper app composables) that capture parameter
    `pos`, plus the flow steps (method, param index, how). class_id is the int constructor argument of an
    R8-merged lambda class, None otherwise."""
    from .dex import track
    seen = seen if seen is not None else set()
    if depth > 4 or (callee, pos) in seen:
        return set(), []
    seen.add((callee, pos))
    m = dex.get(callee)
    if m is None:
        return set(), []
    val = track(m, params=True)
    out, flow = set(), [{"method": callee, "param": pos}]
    for i in m.ins:
        if not i.op.startswith("invoke") or not i.regs:
            continue
        vs = [val(i.k, r) for r in i.regs]
        if ("param", pos) not in vs:
            continue
        if "-><init>(" in i.arg and i.op.startswith("invoke-direct"):
            cls = i.arg.split("->")[0]
            if cls.startswith(("Landroidx/compose/runtime/", "Lkotlin/")) and "Lambda" not in cls:
                continue
            desc = i.arg[i.arg.index("("):]
            last = vs[-1]                                 # R8-merged lambda: the class id is the last ctor arg
            cid = last[1] if desc.endswith("I)V") and last and last[0] == "const" and isinstance(last[1], int) else None
            out.add((cls, cid))
            flow.append({"wrapper": cls, "class_id": cid, "at": f"{callee}#{i.k}",
                         "consumer": _consumer(m, i.k, cls, val)})
            # the wrapper keeps the parameter in a field: lambdas its own code creates from that field
            # (a content lambda `{ Row { Button(onClick = onAdd) } }`) are handlers too
            for rp, v in enumerate(vs):
                if v == ("param", pos):
                    k = _arg_index(i.op, i.arg, rp)
                    fld = _ctor_field(dex, i.arg, k) if k is not None else None
                    if fld:
                        o2, f2 = field_wrappers(dex, cls, fld, cid, nodes, depth + 1, seen)
                        out |= o2; flow += f2
            # the wrapper itself may be handed further down: follow it as a new value
            for j in m.ins[i.k + 1:]:
                if j.op.startswith("invoke-static") and j.arg in nodes and j.arg != callee:
                    jv = [val(j.k, r) for r in j.regs]
                    for rp, v in enumerate(jv):
                        if v and v[0] == "new" and v[1] == cls:
                            k = _arg_index(j.op, j.arg, rp)
                            if k is not None:
                                o2, f2 = param_wrappers(dex, j.arg, k, nodes, depth + 1, seen)
                                out |= o2; flow += f2
        elif i.arg in nodes or (i.op.startswith("invoke-static") and not i.arg.startswith(("Landroidx/", "Lkotlin/"))):
            for rp, v in enumerate(vs):
                if v == ("param", pos):
                    k = _arg_index(i.op, i.arg, rp)
                    if k is not None:
                        o2, f2 = param_wrappers(dex, i.arg, k, nodes, depth + 1, seen)
                        out |= o2; flow += f2
    return out, flow


def widget_step(r: dict) -> dict:
    """One tappable widget. ui-handlers reports the LIBRARY widget that takes the lambda (material3
    Button); an app widget usually wraps it (e.g. an app `PrimaryButton`) and holds the label text, so the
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
    from .guide import instance_of
    inst = instance_of(lam)                                  # v10: part of the component id (v12: + handler case)
    if inst:
        out["instance"] = inst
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
        seed, e.g. onAcceptTerms), with the lambda it was written in as `lambda`."""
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
