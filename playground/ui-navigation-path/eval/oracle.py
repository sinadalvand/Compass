"""Source-side ground truth for navigation (evaluation only, never used by the tool).

Routes:  composable / dialog / bottomSheet ( route ) and navigation(route = ...) graphs, with
         `route` a literal or a constant (const val, object / enum entry with a literal argument,
         Enum.X.name, helper fun returning a template); Compose Destinations @Destination funcs.
         Type-safe routes composable<T> are listed as `type:T` (the tool does not support them).
Edges:   every navigate(...) call whose target resolves to a known route, attributed to
         (a) the enclosing composable(route) { ... } block, or
         (b) the screen function registered in such a block (call inside its body / file).
Routes are compared by their BASE: the part before `/{`, `?`, `/$` (`detail/{id}` -> `detail`).
"""
from __future__ import annotations

import re
from pathlib import Path

REG = re.compile(r"\b(composable|dialog|bottomSheet|navigation|entry)\s*(<\s*([\w.]+)\s*>)?\s*[({]")
# .navigate( / bare navigate( (inside an extension fun); add / push: Navigation 3 back stacks (typed keys only)
NAV = re.compile(r"(?:\.(?:navigate|add|push)|(?<![\w.])(?:navigate|push|add))\s*\(")
STR = re.compile(r'"((?:[^"\\]|\\.)*)"')


def base(route: str) -> str:
    r = route.strip()
    r = re.split(r"/\{|\?|/\$|\$\{?[A-Za-z_]", r)[0]
    return r.rstrip("/")


def kt_files(src: Path):
    for p in src.rglob("*.kt"):
        s = str(p)
        if "/build/" in s or "/test/" in s or "androidTest" in s:
            continue
        yield p


def balanced(text: str, i: int, open_c="(", close_c=")") -> int:
    """index after the bracket matching text[i] (== open_c); strings are skipped."""
    depth, j, n = 0, i, len(text)
    while j < n:
        c = text[j]
        if c == '"':
            j += 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


class Constants:
    """identifier -> literal (last path segment), from the whole source tree."""

    def __init__(self, texts: dict):
        self.map: dict[str, str] = {}
        self.funcs: dict[str, str] = {}
        for t in texts.values():
            for m in re.finditer(r'\bval\s+(\w+)\s*(?::\s*String)?\s*=\s*"([^"]*)"', t):
                self.map.setdefault(m.group(1), m.group(2))
            for m in re.finditer(r'\b(?:data\s+)?object\s+(\w+)\s*:\s*([\w.]+)\s*\(\s*(?:\w+\s*=\s*)?"([^"]*)"', t):
                self.map.setdefault(m.group(1), m.group(3))
                self.map[f"{m.group(2).split('.')[-1]}.{m.group(1)}"] = m.group(3)   # Owner.Name
            for m in re.finditer(r'\b(?:data\s+)?object\s+(\w+)[^{\n]*\{[^}]*?override\s+val\s+route\s*(?::\s*String)?\s*=\s*"([^"]*)"', t):
                self.map.setdefault(m.group(1), m.group(2))
            for m in re.finditer(r'^\s*([A-Z][A-Za-z0-9_]*)\s*\(\s*(?:\w+\s*=\s*)?"([^"]*)"', t, re.M):
                self.map.setdefault(m.group(1), m.group(2))     # enum entries X("x", ...)
            for m in re.finditer(r'\bfun\s+(\w+)\s*\([^)]*\)\s*(?::\s*String)?\s*=\s*"([^"]*)"', t):
                self.funcs.setdefault(m.group(1), m.group(2))

    def resolve(self, expr: str) -> str | None:
        e = expr.strip()
        e = re.sub(r"^route\s*=\s*", "", e)
        if not e:
            return None
        m = STR.match(e)
        if m:
            lit = m.group(1)
            inner = re.match(r"\$\{([^}]*)\}(.*)", lit)
            if inner:                                          # "${Routes.X.name}/$id"
                head = self.resolve(inner.group(1))
                return (head + inner.group(2)) if head else None
            return lit
        e = e.split(",")[0].strip()
        call = re.match(r"([\w.]+)\s*\(", e)
        if call:                                               # DetailRoutes.exerciseDetail(id)
            f = call.group(1).split(".")[-1]
            return self.funcs.get(f)
        parts = [p for p in re.split(r"\.", e) if p]
        if not parts or not re.fullmatch(r"[\w]+", parts[-1]):
            return None
        if parts[-1] == "name" and len(parts) >= 2:
            return parts[-2]                                   # Enum.X.name -> "X"
        if parts[-1] in ("route", "routeName", "path", "destination") and len(parts) >= 2:
            parts = parts[:-1]
        if len(parts) >= 2 and f"{parts[-2]}.{parts[-1]}" in self.map:
            return self.map[f"{parts[-2]}.{parts[-1]}"]
        return self.map.get(parts[-1])


def typed_target(arg: str, typed: set) -> str | None:
    """navigate(Route.Detail(id)) / navigate(Route.Home) / backStack.add(TopicNavKey(id))."""
    m = re.match(r"\s*((?:\w+\.)*)(\w+)\s*(\(|$|,)", arg)
    if m and m.group(2) in typed:
        return f"type:{m.group(2)}"
    return None


def oracle(src: Path) -> dict:
    texts = {p: p.read_text(errors="replace") for p in kt_files(src)}
    C = Constants(texts)
    routes, typed, graphs = {}, set(), set()
    blocks = []                                                 # (file, start, end, route)
    screen_fn = {}                                              # screen function -> route
    for p, t in texts.items():
        for m in REG.finditer(t):
            kind, typ = m.group(1), m.group(3)
            if typ:
                name = typ.split(".")[-1]
                typed.add(name)
                # the content block: composable<T>(args) { ... } or entry<T> { ... }
                k = m.end() - 1
                if t[k] == "(":
                    k = balanced(t, k)
                    while k < len(t) and t[k] in " \t\n":
                        k += 1
                if k < len(t) and t[k] == "{" and kind != "navigation":
                    end = balanced(t, k, "{", "}")
                    blocks.append((p, k, end, f"type:{name}"))
                    fn = re.search(r"\b([A-Z]\w*)\s*\(", t[k:end])
                    if fn:
                        screen_fn.setdefault(fn.group(1), f"type:{name}")
                continue
            if t[m.end() - 1] != "(":
                continue
            close = balanced(t, m.end() - 1)
            args = t[m.end():close - 1]
            if typ:
                typed.add(typ.split(".")[-1])
                continue
            rexpr = None
            if kind == "navigation":
                mm = re.search(r"\broute\s*=\s*([^,)]+)", args)
                rexpr = mm.group(1) if mm else None
            else:
                mm = re.search(r"\broute\s*=\s*([^,)]+)", args)
                rexpr = mm.group(1) if mm else args.split(",")[0]
            r = C.resolve(rexpr) if rexpr else None
            if not r or not base(r):
                continue
            if kind == "navigation":
                graphs.add(base(r))
                continue
            routes.setdefault(base(r), r)
            # the lambda block of this registration
            k = close
            while k < len(t) and t[k] in " \t\n":
                k += 1
            if k < len(t) and t[k] == "{":
                end = balanced(t, k, "{", "}")
                blocks.append((p, k, end, base(r)))
                body = t[k:end]
                fn = re.search(r"\b([A-Z]\w*)\s*\(", body)
                if fn:
                    screen_fn.setdefault(fn.group(1), base(r))
        for m in re.finditer(r"@Destination\b[^\n]*\n(?:\s*@\w+[^\n]*\n)*\s*(?:internal\s+|private\s+)?fun\s+(\w+)", t):
            name = m.group(1)
            snake = re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
            routes.setdefault(snake, snake)
            screen_fn.setdefault(name, snake)
    for t in typed:
        routes.setdefault(f"type:{t}", f"type:{t}")

    # function bodies per file: name -> (start, end)
    edges, unresolved = set(), 0
    helper_targets: dict[str, set] = {}                         # fun toAbout() = navigate(...)
    dynamic_sources: set[str] = set()                           # navigate(variable) inside a screen
    pending_helpers = []                                        # (file, pos, helper name, targets)
    for p, t in texts.items():
        funs = []
        for m in re.finditer(r"\bfun\s+(?:[\w.<>]+\.)?(\w+)\s*\(", t):
            close = balanced(t, m.end() - 1)
            k = t.find("{", close)
            eq = t.find("=", close)
            if k == -1 or (eq != -1 and eq < k and "\n" not in t[close:eq]):
                continue
            funs.append((m.group(1), k, balanced(t, k, "{", "}")))
        for m in NAV.finditer(t):
            close = balanced(t, m.end() - 1)
            arg = t[m.end():close - 1].strip()
            dest = re.search(r"(\w+)Destination\b", arg)
            target = typed_target(arg, typed)
            if target:
                pass
            elif "navigate" not in m.group(0):
                continue                                        # add / push only for typed keys
            elif dest and not arg.startswith('"'):
                target = re.sub(r"(?<!^)(?=[A-Z])", "_", dest.group(1)).lower()
            else:
                r = C.resolve(arg)
                target = base(r) if r else None
            pos = m.start()
            src_route = next((b[3] for b in blocks if b[0] == p and b[1] <= pos < b[2]), None)
            enclosing = sorted([f for f in funs if f[1] <= pos < f[2]], key=lambda f: f[1])
            if src_route is None:
                for f in enclosing:
                    if f[0] in screen_fn:
                        src_route = screen_fn[f[0]]
                        break
            if not target or target not in routes:
                unresolved += 1
                if src_route:
                    dynamic_sources.add(src_route)
                continue
            if src_route:
                edges.add((src_route, target))
            elif enclosing:                                     # a helper: attribute at its call sites
                helper_targets.setdefault(enclosing[-1][0], set()).add(target)
            else:
                unresolved += 1
    # one level of helper indirection: calls of helper funcs inside registration blocks / screens
    if helper_targets:
        names = "|".join(re.escape(h) for h in helper_targets)
        call_re = re.compile(r"\b(" + names + r")\s*\(")
        for p, t in texts.items():
            funs = []
            for m in re.finditer(r"\bfun\s+(?:[\w.<>]+\.)?(\w+)\s*\(", t):
                close = balanced(t, m.end() - 1)
                k = t.find("{", close)
                if k != -1:
                    funs.append((m.group(1), k, balanced(t, k, "{", "}")))
            for m in call_re.finditer(t):
                pos = m.start()
                if re.search(r"fun\s+(?:[\w.<>]+\.)?$", t[max(0, pos - 40):pos]):
                    continue                                    # the definition itself
                src_route = next((b[3] for b in blocks if b[0] == p and b[1] <= pos < b[2]), None)
                if src_route is None:
                    for f in sorted([f for f in funs if f[1] <= pos < f[2]], key=lambda f: f[1]):
                        if f[0] in screen_fn:
                            src_route = screen_fn[f[0]]
                            break
                if src_route:
                    for tg in helper_targets[m.group(1)]:
                        edges.add((src_route, tg))
    edges_t = transitive_edges(texts, C, routes, blocks, screen_fn, typed)
    return {"routes": sorted(routes), "graphs": sorted(graphs), "typed_routes": sorted(typed),
            "edges_transitive": sorted(edges_t),
            "screen_functions": screen_fn, "edges": sorted(edges), "unresolved_navigate_calls": unresolved,
            "dynamic_sources": sorted(dynamic_sources), "helpers": {k: sorted(v) for k, v in helper_targets.items()}}


KEYWORDS = {"if", "for", "while", "when", "return", "fun", "remember", "listOf", "mutableStateOf", "setOf",
            "mapOf", "let", "also", "apply", "run", "with", "require", "check", "println", "error", "TODO"}
CALLBACK = re.compile(r"\b(on\w+|navigate\w*|go\w*)\s*(?:\?\.invoke)?\(\s*([^()]+?)\s*\)")


def transitive_edges(texts: dict, C: Constants, routes: dict, blocks: list, screen_fn: dict, typed=frozenset()) -> set:
    """Route R -> T if, starting from R's registration block (nested route blocks blanked) and
    following calls to functions defined in the app's source (names defined <= 3 times; other
    routes' screen functions are barriers), a navigate(T) or a callback call carrying T's route
    value (onNavigateTo(X.route)) is reached. A source-level mirror of the tool's claim."""
    bodies: dict[str, list[str]] = {}
    for p, t in texts.items():
        for m in re.finditer(r"\bfun\s+(?:[\w.<>]+\.)?(\w+)\s*\(", t):
            close = balanced(t, m.end() - 1)
            k = t.find("{", close)
            eq = t.find("=", close)
            if k == -1:
                continue
            if eq != -1 and eq < k and "\n" not in t[close:eq]:
                end = t.find("\n", eq)
                bodies.setdefault(m.group(1), []).append(t[eq:end if end != -1 else len(t)])
                continue
            bodies.setdefault(m.group(1), []).append(t[k:balanced(t, k, "{", "}")])
    defined = {n for n, b in bodies.items() if len(b) <= 3 and n not in KEYWORDS}

    def targets_in(text: str) -> set:
        out = set()
        for m in NAV.finditer(text):
            close = balanced(text, m.end() - 1)
            arg = text[m.end():close - 1].strip()
            dest = re.search(r"(\w+)Destination\b", arg)
            tt = typed_target(arg, typed)
            if tt:
                tg = tt
            elif "navigate" not in m.group(0):
                continue
            elif dest and not arg.startswith('"'):
                tg = re.sub(r"(?<!^)(?=[A-Z])", "_", dest.group(1)).lower()
            else:
                r = C.resolve(arg)
                tg = base(r) if r else None
            if tg in routes:
                out.add(tg)
        for m in CALLBACK.finditer(text):
            r = C.resolve(m.group(2))
            if r and base(r) in routes:
                out.add(base(r))
        return out

    edges = set()
    by_route = {}
    for b in blocks:
        by_route.setdefault(b[3], []).append(b)
    for route, bl in by_route.items():
        own_fn = {f for f, r in screen_fn.items() if r == route}
        barrier = {f for f, r in screen_fn.items() if r != route}
        texts_r = []
        for p, a, z, _ in bl:
            t = texts[p][a:z]
            for q, a2, z2, r2 in blocks:            # blank nested registrations of other routes
                if q == p and a < a2 and z2 <= z and r2 != route:
                    t = t[:a2 - a] + " " * (z2 - a2) + t[z2 - a:]
            texts_r.append(t)
        seen, todo, found = set(), [], set()
        for t in texts_r:
            found |= targets_in(t)
            todo += [x for g in re.findall(r"\b([A-Za-z_]\w*)\s*\(|::(\w+)", t) for x in g if x in defined]
        while todo and len(seen) < 400:
            n = todo.pop()
            if n in seen or (n in barrier and n not in own_fn):
                continue
            seen.add(n)
            for body in bodies.get(n, []):
                found |= targets_in(body)
                todo += [x for g in re.findall(r"\b([A-Za-z_]\w*)\s*\(|::(\w+)", body) for x in g if x in defined]
        for tg in found:
            edges.add((route, tg))
    return edges
