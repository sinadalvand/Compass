# Vendored from ../ui-navigation-path/navpath/graphs.py (1-compass-static: Kt facades are not graphs)
"""Navigation graphs (Compose Destinations NavGraphs, or any class shaped like one), found by
structure: a class whose `()List` methods read destination singletons (its routes) and/or other
graph singletons (nested graphs). Route = route literal in its <clinit>/()String methods, start =
the destination (or graph) singleton its <clinit> reads, label = its toString literal."""
from __future__ import annotations

from dataclasses import dataclass, field

from .detect import ROUTE_RE, Destination
from .dex import Dex


@dataclass
class Graph:
    cls: str
    label: str | None = None
    route: str | None = None
    routes: list[str] = field(default_factory=list)         # member destination routes (order kept)
    nested: list[str] = field(default_factory=list)         # nested graph classes
    start: str | None = None                                # route of the start destination
    start_graph: str | None = None                          # or a nested graph class
    singleton_fields: list[str] = field(default_factory=list)
    parent: str | None = None


def _static_fields_of_type(dex: Dex, cls: str) -> list[str]:
    """Static fields of `cls` holding an instance of `cls` (the graph singleton)."""
    out = []
    for m in dex.methods(cls):
        if m.name != "<clinit>":
            continue
        for i in m.ins:
            if i.op.startswith("sput-object") and i.arg.startswith(cls + "->") and i.arg.endswith(" " + cls):
                out.append(i.arg.split(" ")[0])
    return out


def find_graphs(dex: Dex, dests: list[Destination]) -> list[Graph]:
    field_to_route = {f: d.route for d in dests for f in d.instance_fields}
    dest_classes = {d.registration.get("class") for d in dests}
    graphs: dict[str, Graph] = {}

    # 1. graphs = classes whose List methods read destination singletons
    for cls in list(dex.by_class):
        if cls in dest_classes or cls.endswith("Kt;"):
            # 1-compass-static: a Kotlin file facade (`MainNavTabsKt`, non-minified builds) is never a
            # graph object; its List of destinations is e.g. a bottom-bar tab list (real navigation)
            continue
        routes = []
        for m in dex.methods(cls):
            if not m.desc.endswith(")Ljava/util/List;"):
                continue
            for i in m.ins:
                if i.op.startswith("sget-object"):
                    r = field_to_route.get(i.arg.split(" ")[0])
                    if r and r not in routes:
                        routes.append(r)
        if routes:
            graphs[cls] = Graph(cls, routes=routes)

    # 2. parent graphs = classes whose List methods read graph singletons (repeat for deeper nesting)
    changed = True
    while changed:
        changed = False
        gfield = {f: c for c in graphs for f in (graphs[c].singleton_fields or _static_fields_of_type(dex, c))}
        for c in graphs:
            graphs[c].singleton_fields = [f for f, g in gfield.items() if g == c]
        for cls in list(dex.by_class):
            nested = []
            for m in dex.methods(cls):
                if not m.desc.endswith(")Ljava/util/List;"):
                    continue
                for i in m.ins:
                    if i.op.startswith("sget-object"):
                        g = gfield.get(i.arg.split(" ")[0])
                        if g and g != cls and g not in nested:
                            nested.append(g)
            if nested:
                if cls not in graphs:
                    graphs[cls] = Graph(cls)
                    changed = True
                if set(nested) - set(graphs[cls].nested):
                    graphs[cls].nested = list(dict.fromkeys(graphs[cls].nested + nested))
                    changed = True

    # 3. route, label, start
    for g in graphs.values():
        gf = {f: c for c in graphs for f in graphs[c].singleton_fields}
        for m in dex.methods(g.cls):
            for k, i in enumerate(m.ins):
                if i.op.startswith("const-string"):
                    s = i.arg
                    if m.name == "toString" or (m.desc == "()Ljava/lang/String;" and s[:1].isupper()):
                        g.label = g.label or s
                    elif ROUTE_RE.match(s) and m.name == "<clinit>":
                        g.route = g.route or s
            if m.name == "<clinit>":
                for i in m.ins:
                    if i.op.startswith("sget-object"):
                        f = i.arg.split(" ")[0]
                        if f in field_to_route and g.start is None:
                            g.start = field_to_route[f]
                        elif f in gf and gf[f] != g.cls and g.start_graph is None:
                            g.start_graph = gf[f]
    for g in graphs.values():
        for n in g.nested:
            graphs[n].parent = g.cls
    return list(graphs.values())
