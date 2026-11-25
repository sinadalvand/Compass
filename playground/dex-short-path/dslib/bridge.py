"""Bridge the composition graph (ui-tree nodes) to an arbitrary target method in the DEX.

The ui-graph only has composable boundaries and their node-callees, so a plain business function
(e.g. `Navigator.toX`) is not a node. This module resolves such a target in the DEX and finds
the graph method-nodes whose code reaches it by a bounded reverse BFS over:

  * direct / virtual / static call edges (callee sig as written at the call site), and
  * lambda-creation edges: a method that does `new-instance Lc;` of a small, rarely-built class is
    treated as a caller of that class's instance methods (the lambda body runs later).

The precision rules match what ui-navigation-path learned about R8: no broad same-name dispatch
expansion (it links unrelated overrides), creation edges only for plain lambda classes built at few
sites, and a hub cutoff. The BFS stops at the first graph node on each branch; that node's call tail
(node -> ... -> target) is returned so paths can show the DEX hops after the widget.
"""
from __future__ import annotations

import collections

from .dex import Dex

MAX_CREATION_SITES = 3          # a class built at more sites is a reusable helper, not a lambda
MAX_LAMBDA_METHODS = 6          # a plain lambda class is small
CALLER_HUB = 60                 # a callee with more callers is a library hub: don't climb it
MAX_IMPLS = 8                   # resolve an interface/virtual call to at most this many implementors


class _Hierarchy:
    """Subtype map, so an interface / virtual call routes to its real implementors (not to every
    same-name method). Copied idea from ui-navigation-path's reach.Hierarchy."""
    def __init__(self, dex: Dex):
        self.dex = dex
        self.subs = collections.defaultdict(set)
        for cls in dex.by_class:
            ci = dex.class_info(cls)
            if ci is None:
                continue
            for p in [ci.get_superclassname(), *(ci.get_interfaces() or [])]:
                if p:
                    self.subs[p].add(cls)
        self._desc = {}

    def descendants(self, cls: str) -> set:
        if cls not in self._desc:
            out, todo = set(), [cls]
            while todo:
                c = todo.pop()
                for x in self.subs.get(c, ()):
                    if x not in out:
                        out.add(x)
                        todo.append(x)
            self._desc[cls] = out
        return self._desc[cls]


def resolve_dex_targets(dex: Dex, target: str, mp) -> list[str]:
    """Signatures in the DEX matching target: exact sig, Lcls;->name, or (with mapping) a method
    whose original simple name equals `target` (substring only as a last resort)."""
    sigs = []
    for cls, ems in dex.by_class.items():
        for em in ems:
            sig = f"{cls}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"
            if sig == target or f"{cls}->{em.get_name()}" == target or sig.split("(")[0] == target:
                sigs.append(sig)
    if sigs:
        return sigs
    if mp is not None:
        exact, contains = [], []
        for cls, ems in dex.by_class.items():
            for em in ems:
                sig = f"{cls}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"
                o = mp.method(sig)
                if not o:
                    continue
                if o == target or o.rsplit(".", 1)[-1] == target or o.endswith("." + target):
                    exact.append(sig)
                elif target in o:
                    contains.append(sig)
        return exact or contains
    return sigs


def _creation_sites(dex: Dex) -> collections.Counter:
    c = collections.Counter()
    for m in dex.methods():
        for i in m.ins:
            if i.op == "new-instance":
                c[i.arg] += 1
    return c


def _callers(dex: Dex):
    """callee sig -> {caller sig}, over call edges plus restricted lambda-creation edges."""
    direct = collections.defaultdict(set)
    H = _Hierarchy(dex)
    sites = _creation_sites(dex)
    instance_methods = collections.defaultdict(list)
    for cls, ems in dex.by_class.items():
        for em in ems:
            if em.get_name() in ("<init>", "<clinit>"):
                continue
            if "static" in em.get_access_flags_string():
                continue                                   # a merged static (e.g. a screen fn): not the lambda body
            instance_methods[cls].append(f"{cls}->{em.get_name()}{em.get_descriptor().replace(' ', '')}")
    for m in dex.methods():
        for i in m.ins:
            if i.op.startswith("invoke"):
                direct[i.arg].add(m.sig)                    # callee exactly as written
                if i.op.startswith(("invoke-virtual", "invoke-interface", "invoke-super")):
                    cls, nd = i.arg.split("->", 1)          # route to real implementors (subtype-bounded)
                    impls = [f"L{c[1:]};->{nd}" if not c.startswith("L") else f"{c}->{nd}"
                             for c in H.descendants(cls)]
                    impls = [im for im in impls if dex.get(im) is not None]
                    if len(impls) <= MAX_IMPLS:
                        for im in impls:
                            direct[im].add(m.sig)
            elif i.op == "new-instance":
                cls = i.arg
                bodies = instance_methods.get(cls, [])
                if bodies and len(bodies) <= MAX_LAMBDA_METHODS and sites[cls] <= MAX_CREATION_SITES:
                    for b_ in bodies:
                        direct[b_].add(m.sig)
    return direct


def bridge(dex: Dex, targets: list[str], graph_methods: set[str], app_prefixes=None, max_depth=12,
           max_nodes=20000) -> dict[str, list[str]]:
    """{graph node sig : shortest call tail [node, ..., target]} for nodes that reach a target."""
    callers = _callers(dex)
    parent, depth = {}, {}
    q = collections.deque()
    for t in targets:
        parent[t] = None
        depth[t] = 0
        q.append(t)
    hits = {}
    while q and len(parent) < max_nodes:
        u = q.popleft()
        if u in graph_methods and u not in targets:
            tail, x = [], u
            while x is not None:
                tail.append(x)
                x = parent[x]
            tcls = {t.split("->")[0] for t in targets}
            mids = tail[1:-1]                              # hops strictly between node and target
            if len(tail) <= 10 and not any(h.split("->")[0] in tcls for h in mids):
                hits.setdefault(u, tail)
            continue                                       # stop at the first graph node on this branch
        if depth[u] >= max_depth:
            continue
        cs = callers.get(u, ())
        if len(cs) > CALLER_HUB:
            continue                                       # library hub: climbing it reaches everything
        for c in cs:
            if c not in parent:
                parent[c] = u
                depth[c] = depth[u] + 1
                q.append(c)
    return hits
