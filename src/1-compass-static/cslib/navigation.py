"""Navigation model of a Compose APK: destinations (routes), graphs, route -> route edges with their
call chains, the app start route(s) and entry points.

Adapted from ../ui-navigation-path/ui_navigation_path.py `analyse()`: same detection and the same
reverse DEX graph (`reach.Backward`), but the internals (destinations, the Backward graph, edges with
chains) are kept as objects so the route search can reuse them instead of a JSON file."""
from __future__ import annotations

import collections
from dataclasses import dataclass, field

from . import detect, nav_shape
from .dex import Dex
from .graphs import find_graphs
from .reach import Backward, drop_definition_sinks, index_sinks
from .screens import _idx_range


def screen_composable(dex: Dex, tree: dict, d) -> str | None:
    """First app composable the destination's content calls INSIDE its class-id region.

    Adapted from ui-navigation-path, which ignores the region: R8 merges several destinations'
    Content into one method (one class-id case each), so the first call of the whole method is the
    screen of only one of them. ui-tree may also hold emits for one case only; then the region is
    read from the DEX."""
    sig, region = d.content.get("method"), d.content.get("region")
    node = tree["nodes"].get(sig)
    if not node:
        return None
    nodes = tree["nodes"]
    lib = {e["callee"] for n in nodes.values() for e in n["emits"] if e.get("named_by") and e.get("callee")}

    def screenish(c):
        return c in nodes and c not in lib and nodes[c]["cls"] != "LAMBDA_BODY"

    rng = _idx_range(dex, sig, tuple(region)) if region else None
    calls = sorted((e["idx"], e["callee"]) for e in node["emits"]
                   if screenish(e.get("callee")) and (rng is None or rng[0] <= e["idx"] < rng[1]))
    if calls:
        return calls[0][1]
    m = dex.get(sig) if region else None
    for i in (m.ins if m else []):
        if region[0] <= i.pc < region[1] and i.op.startswith("invoke") and screenish(i.arg):
            return i.arg
    return None


@dataclass
class Nav:
    dex: Dex
    tree: dict
    dests: list
    graphs: list
    B: Backward
    edges: list[dict] = field(default_factory=list)       # {from, to, kind, sink, chain}
    entry: list[dict] = field(default_factory=list)       # sinks no screen reaches
    starts: set[str] = field(default_factory=set)         # app start route(s)
    by_route: dict = field(default_factory=dict)          # route -> Destination
    screen_of: dict = field(default_factory=dict)         # route -> screen composable sig
    unresolved_routes: dict = field(default_factory=dict)  # registration method -> count (route not resolved)
    hosts: list = field(default_factory=list)             # NavHost / NavDisplay calls found via compose-widget-db
    sinks_to: dict = field(default_factory=dict)          # v10: route -> [(sink method, pc)]

    @property
    def adj(self) -> dict[str, set[str]]:
        a = collections.defaultdict(set)
        for e in self.edges:
            if e["to"]:
                a[e["from"]].add(e["to"])
        return a

    def nav_path(self, route: str) -> tuple[list[str], str]:
        """Shortest route sequence app-start -> route (BFS over nav edges). Falls back to an entry
        point (bottom bar, deep link, start resolver) when the start route cannot reach it.
        -> ([routes...], origin) with origin 'app-start' | 'entry-point:<method>' | 'unreachable'."""
        adj = self.adj
        seeds = [(s, "app-start") for s in sorted(self.starts)]
        # 1-compass-static: on a tie, an entry inside a handler lambda (a tab / menu click) beats the
        # composable or coroutine that only reads the destination (e.g. to build a tab list)
        ents = sorted((p for p in self.entry if p.get("to")), key=lambda p: "$lambda$" not in p["method"])
        seeds += [(p["to"], f"entry-point:{p['method']}") for p in ents]
        best = None
        for seed, origin in seeds:
            prev, q = {seed: None}, collections.deque([seed])
            while q:
                v = q.popleft()
                if v == route:
                    break
                for w in sorted(adj.get(v, ())):
                    if w not in prev:
                        prev[w] = v
                        q.append(w)
            if route in prev:
                p, x = [], route
                while x is not None:
                    p.append(x)
                    x = prev[x]
                p.reverse()
                # the real app start wins over entry points of equal length
                if best is None or len(p) < len(best[0]) or (len(p) == len(best[0]) and origin == "app-start"
                                                              and best[1] != "app-start"):
                    best = (p, origin)
        return best if best else ([route], "unreachable")

    def edge(self, a: str, b: str) -> dict | None:
        return next((e for e in self.edges if e["from"] == a and e["to"] == b), None)


def own_regions(dex, tree: dict, dests: list) -> int:
    """v10: a destination whose Content is an R8-merged lambda method but has no region (Habitized: six destinations
    share `Lw3/F;->i`, region None) owns only its class-id case. The case is read at the registration:
    `new Lw3/F(N, ..)` handed to the ComposableLambda `new LV/a(<lambda_key>, .., it)` -> case N. Without it the
    screen tree and the backward search give each of them every other destination's widgets and edges (v9:
    onboarding_third listed backup / home widgets; its Continue -> home edge was attributed to `progress`).
    Only when a merged method serves exactly one region-less destination is the case found from the screen
    composable it calls."""
    from .clickable import ctor_class_id
    from .dex import class_id_dispatch, track
    from .route import own_case
    users = collections.Counter(d.content.get("method") for d in dests if d.content.get("method")
                                and not d.content.get("region"))
    n = 0
    for d in dests:
        c = d.content
        if not c.get("method") or c.get("region"):
            continue
        cm = dex.get(c["method"])
        disp = class_id_dispatch(cm) if cm is not None else None
        if not disp:
            continue
        cid = c.get("class_id")
        if cid is None and c.get("lambda_key") is not None and c.get("lambda_class"):
            cid = _registered_case(dex, d, c["lambda_class"], c["lambda_key"], ctor_class_id, track)
        reg = None
        if cid is not None:
            reg = disp[1].get(cid) or disp[1].get(-1)
        elif users[c["method"]] == 1:
            reg = own_case(cm, screen_composable(dex, tree, d))
        if reg:
            c["region"] = list(reg)
            c["region_from"] = "registration case (v10)" if cid is not None else "own-case (v10)"
            if cid is not None:
                c["class_id"] = cid
            n += 1
    return n


def _registered_case(dex, d, lam_cls: str, key: int, ctor_class_id, track):
    rm = dex.get((d.registration or {}).get("method") or "")
    if rm is None:
        return None
    val = None
    for i in rm.ins:
        if not (i.op.startswith("const") and i.regs and i.arg.lstrip("-").isdigit() and int(i.arg) == key):
            continue
        val = val or track(rm)
        for j in rm.ins[i.k + 1:i.k + 5]:
            if j.op.startswith("invoke-direct") and "-><init>(" in j.arg and i.regs[0] in j.regs:
                for r in j.regs[1:]:
                    v = val(j.k, r)
                    if v and v[0] == "new" and v[1] == lam_cls:
                        ctor = next((x.arg for x in rm.ins[max(0, j.k - 12):j.k] if x.op.startswith("invoke-direct")
                                     and x.arg.startswith(lam_cls + "-><init>(")), None)
                        return ctor_class_id(ctor, [None] + list(v[2] or [])) if ctor else None
    return None


def launcher_composition(tree: dict, main_activity: str | None) -> set | None:
    """ui-tree composables the launcher activity composes (forward over ui-tree edges from the
    activity's own composables, e.g. its setContent lambda). None when unknown."""
    if not main_activity:
        return None
    cls = f"L{main_activity.replace('.', '/')};"
    pre = cls[:-1] + "$"
    roots = [n for n in tree["nodes"] if n.split("->")[0] == cls or n.split("->")[0].startswith(pre)]
    if not roots:
        return None
    adj = collections.defaultdict(set)
    for e in tree.get("edges") or []:
        adj[e["from"]].add(e["to"])
    seen, q = set(roots), collections.deque(roots)
    while q:
        for v in adj.get(q.popleft(), ()):
            if v not in seen:
                seen.add(v)
                q.append(v)
    return seen


def build(dex: Dex, tree: dict, main_activity: str | None = None, activities: list | None = None) -> Nav:
    """`main_activity`: the launcher activity (manifest name, kept by R8). A top-level Navigation 3
    host starts the app only when the launcher activity composes it (a library's own NavDisplay in
    another activity, e.g. a licenses screen, does not)."""
    launched = launcher_composition(tree, main_activity)
    launcher_cls = f"L{main_activity.replace('.', '/')};" if main_activity else None
    acts = {f"L{a.replace('.', '/')};" for a in (activities or [])}
    nav2, reg_callees = detect.nav2_destinations(dex, tree)
    dests = nav2 + detect.destination_objects(dex, tree) + detect.typed_destinations(dex, tree)
    # Navigation 3 entry providers written as `when (key) { K -> NavEntry(key) { … } }` (no entry<K> DSL)
    seen_lam = {(d.route, d.content.get("lambda_class")) for d in dests}
    dests += [d for d in detect.when_destinations(dex, tree)
              if (d.route, d.content.get("lambda_class")) not in seen_lam]
    # 1-compass-static: name-free Navigation detection anchored on compose-widget-db's NavHost / NavDisplay
    # (same code for noR8 and R8full; replaces the name-keyed nav_named.detect)
    cl = detect.composable_lambda_classes(tree, dex)
    key_classes = {d.registration.get("class") for d in dests if d.kind in ("type-safe", "nav3-entry")} - {None}
    named, named_regs, graph_routes, host_starts, unresolved, hosts = nav_shape.detect(dex, tree, cl, key_classes)
    known = {d.route for d in dests} | {d.content.get("lambda_class") for d in dests}
    dests += [d for d in named if d.route not in known and d.content.get("lambda_class") not in known]
    reg_callees = set(reg_callees) | named_regs
    own_regions(dex, tree, dests)                       # v10: merged Content without a region -> its own case
    graphs = find_graphs(dex, dests)
    by_cls = {g.cls: g for g in graphs}
    aliases = {}
    for g, st in graph_routes.items():                     # navigate("graph") opens its start route
        x, n = st, 0
        while x in graph_routes and n < 5:
            x, n = graph_routes[x], n + 1
        aliases[g] = x
    trans = detect.transitions(dex, tree, dests, reg_callees, aliases=aliases,
                               strings=nav_shape.StringValues(dex))
    sinks = drop_definition_sinks(dex, tree, dests, graphs, index_sinks(dex, tree, dests, graphs, trans))
    skip = detect.nav_library_classes(dex)
    B = Backward(dex, tree, dests, graphs, sinks, skip)

    def graph_start(gcls: str, depth=0) -> str | None:
        g = by_cls.get(gcls)
        if g is None or depth > 5:
            return None
        return g.start or (graph_start(g.start_graph, depth + 1) if g.start_graph else None)

    best: dict[tuple, dict] = {}
    entry = []
    for msig, ss in sinks.items():
        for s_ in ss:
            to = s_["target"] if s_["kind"] != "graph" else graph_start(s_["target"])
            found = B.screens_reaching(msig, s_["pc"])
            if not found:
                entry.append({"method": msig, "pc": s_["pc"], "to": to, "kind": s_["kind"], "via": s_["via"]})
            for route, path in found.items():
                e = {"from": route, "to": to, "kind": s_["kind"],
                     "sink": {"method": msig, "pc": s_["pc"], "via": s_["via"]}, "chain": path}
                key = (route, to)
                if key not in best or len(path) < len(best[key]["chain"]):
                    best[key] = e
    # Navigation 3: each NavDisplay shows its own back stack, started with `start_key`. A host composed
    # inside a destination's content (a nested NavDisplay: a tab with its own sub-screens) is reached
    # from that destination: edge enclosing -> start key. A host no destination composes (the app frame)
    # starts the app.
    routes = {d.route for d in dests}
    by_label = {d.label: d.route for d in dests if d.label}
    nav3_starts, top = set(), []
    for h in hosts:
        sk = h.get("start_key")
        if not sk:
            continue
        sk = by_label.get(sk[5:], sk) if sk.startswith("type:") else sk
        if sk not in routes:
            continue
        own_cls = set(h.get("builders") or [])
        own_units = frozenset((d.content["method"], tuple(d.content["region"]) if d.content.get("region") else None)
                              for d in dests if d.content.get("method") and (
                                  (d.registration.get("method") or "") == h["method"]
                                  or (d.registration.get("method") or "").split("->")[0] in own_cls))
        reached = B.screens_reaching(h["method"], h["pc"], transparent=own_units)
        h["enclosing"] = sorted(reached)
        # (a nested host may start with the enclosing entry's own key: Tomato's `entry<Settings.Main> {
        # SettingsScreenRoot() }` shows a NavDisplay whose stack starts at Settings.Main again)
        # an enclosing route whose every registration is this host's own (in the host method or its
        # builder lambdas) is not an enclosing screen: R8 merges entry content lambdas with the host's
        # lambda, so the backward search "reaches" the host from its own entries
        regs_of = collections.defaultdict(set)
        for d in dests:
            regs_of[d.route].add(d.registration.get("method") or "")
        reached = {r: p for r, p in reached.items()
                   if not (regs_of[r] and all(x == h["method"] or x.split("->")[0] in own_cls for x in regs_of[r]))}
        h["enclosing"] = sorted(reached)
        found = {r: p for r, p in reached.items() if r != sk}
        if not reached:
            h["launcher"] = (h["method"] in launched) if launched is not None else None
            if acts and launcher_cls:
                # the Activity whose code is met first backwards (BFS) from the host call: a library's
                # NavDisplay in its own activity (oss-licenses) is not the app start
                h["activity"] = B.nearest_owner(h["method"], h["pc"], acts)
                if h["activity"] and h["activity"] != launcher_cls:
                    h["launcher"] = False
            top.append((h, sk))
    # a top-level host the launcher does not compose is dropped only when the launcher composes some
    # other host (ui-tree may miss edges; then every top-level host counts)
    any_launched = launched is not None and any(x["method"] in launched for x in hosts)
    for h, sk in top:
        if h.get("activity") and h["activity"] != launcher_cls:
            continue                         # composed by another activity
        if h["launcher"] is not False or not any_launched:
            nav3_starts.add(sk)
        for route, path in found.items():
            e = {"from": route, "to": sk, "kind": "nested-host",
                 "sink": {"method": h["method"], "pc": h["pc"], "via": f"{h['host']} start key"}, "chain": path}
            key = (route, sk)
            if key not in best or len(path) < len(best[key]["chain"]):
                best[key] = e
    roots = [g.cls for g in graphs if g.parent is None]
    nav = Nav(dex, tree, dests, graphs, B,
              edges=sorted(best.values(), key=lambda e: (e["from"], str(e["to"]))),
              entry=entry, starts=({graph_start(r) for r in roots} | {aliases.get(h, h) for h in host_starts}
                                   | nav3_starts) - {None})
    nav.unresolved_routes = unresolved
    nav.hosts = hosts
    nav.sinks_to = collections.defaultdict(list)          # v10: route -> [(method, pc)] of every sink opening it
    for msig, ss in sinks.items():
        for s_ in ss:
            to = s_["target"] if s_["kind"] != "graph" else graph_start(s_["target"])
            if to:
                nav.sinks_to[to].append((msig, s_["pc"]))
    nav.by_route = {d.route: d for d in dests}
    nav.screen_of = {d.route: screen_composable(dex, tree, d) for d in dests if d.content.get("method")}
    return nav
