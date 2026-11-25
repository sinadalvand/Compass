"""Stage D: what each detected boundary emits, and the UI tree that links them.

Structure is name-free: a composable call is an invoke that receives the Composer (Stage B scan),
an inline layout is a node role site (Stage A), `remember` is the remembered_value role, a slot is
a call on a function-typed param; content edges go new-instance -> BRIDGE -> body (Stage B links).
Names enter only through the `Namer`: the YAML widget table (callee name in the DEX) or the key
catalogue (callee group key, built from other apps' builds; data/keycat.json).
"""

from dataclasses import asdict, dataclass, field

from androguard.core.analysis.analysis import Analysis

from .boundaries import Boundary, _Roles, method_id
from .composer import ComposerResolution
from .dalvik import composer_param, method_ref, param_registers, parse_params, registers, scan
from .patterns import Family

SCORED = ('RESTARTABLE', 'NONRESTARTABLE', 'LAMBDA_BODY')
BODY = SCORED + ('WEAK',)
PRIMITIVE = set('ZBSCIJFD')
LAYOUT_ROLES = ('node_end',)                     # one per emitted inline layout node (R8: inlined end(Z)V #1)
FOLLOW_DEPTH = 3                                 # class -> bridge -> forwarder(s) -> body


@dataclass
class Arg:
    pos: int                     # declared param index of the callee
    type: str                    # declared param type of the callee (as spelled; renamed on R8)
    src: str                     # new-instance Lx; | param:i | sget/iget Lc;->f | result#k Lc;->m(..) | str "…" | other op


@dataclass
class Emit:
    kind: str                    # composable | wrapper | call | slot | layout | remember | named
    idx: int                     # instruction index in the body
    callee: str | None = None    # 'Lc;->m(proto)' as spelled
    role: str | None = None
    name: str | None = None
    named_by: str | None = None  # yaml | keycat | None
    key: int | None = None       # callee first_key (library composable)
    args: list[Arg] = field(default_factory=list)
    route: str | None = None
    content: list[str] = field(default_factory=list)    # body methods reached from content args
    handlers: list[Arg] = field(default_factory=list)   # function args that lead to no composable body


class Namer:
    """YAML table by name (callee name present), else compose-widget-db by callee method (key or body
    fingerprint, --cwdb), else key catalogue by the callee's first_key (--keycat)."""

    def __init__(self, family: Family, keycat: dict | None = None, methods: dict | None = None):
        w = family.raw.get('widgets', {})
        self.known = w.get('known', []) + w.get('runtime_allow', [])
        self.ignore = w.get('ignore', [])
        self.strip = w.get('name_mangling', {}).get('strip_after', ['-', '$'])
        self.keycat = {int(k): v for k, v in (keycat or {}).items()}
        self.methods = methods or {}     # 'Lcls;->m(desc)' -> (name, role, named_by) from compose-widget-db

    def base(self, name: str) -> str:
        for c in self.strip:
            name = name.split(c, 1)[0]
        return name

    def _row(self, rows: list[dict], cls: str, name: str) -> dict | None:
        b = self.base(name)
        return next((r for r in rows if r['cls'] == cls and ('name_prefix' not in r or b == r['name_prefix'])), None)

    def ignored(self, cls: str, name: str) -> bool:
        return self._row(self.ignore, cls, name) is not None

    def by_name(self, cls: str, name: str) -> dict | None:
        return self._row(self.known, cls, name)

    def name(self, cls: str, name: str, key: int | None, full: str | None = None) -> tuple[str | None, str | None, str | None]:
        """(name, role, named_by)"""
        row = self.by_name(cls, name)
        if row:
            return row['name_prefix'], row['role'], 'yaml'
        if full is not None and full in self.methods:
            return self.methods[full]
        entry = self.keycat.get(key) if key is not None else None
        if entry:
            return entry['name'], entry.get('role'), 'keycat'
        return None, None, None


def _field(out: str) -> str:
    return out.split(', ')[-1].split(' ')[0]


def _walk(em, start_defs: dict[int, str]):
    """Linear walk. Yields ('call', idx, ins, ref, defs) at invokes, ('put', idx, field, src) at
    object field stores and ('ret', idx, src) at return-object; defs[reg] = where the value came from."""
    defs = dict(start_defs)
    last = None
    for idx, ins in enumerate(em.get_instructions()):
        op = ins.get_name()
        regs = registers(ins)
        if op.startswith('invoke'):
            ref = method_ref(ins)
            yield 'call', idx, ins, ref, defs
            last = (idx, ref.full if ref else None)
            continue
        if op in ('sput-object', 'iput-object') and regs:
            yield 'put', idx, _field(ins.get_output()), defs.get(regs[0], 'unknown')
            continue
        if op == 'return-object' and regs:
            yield 'ret', idx, defs.get(regs[0], 'unknown')
            continue
        if not regs or op.startswith(('if-', 'iput', 'sput', 'aput', 'return', 'throw', 'fill-', 'monitor',
                                       'goto', 'packed-switch', 'sparse-switch', 'check-cast')):
            continue
        dst = regs[0]
        out = ins.get_output()
        if op == 'new-instance':
            defs[dst] = 'new-instance ' + out.split(', ')[-1]
        elif op.startswith('const-string'):
            defs[dst] = 'str ' + out.split(', ', 1)[-1]
        elif op.startswith('sget'):
            defs[dst] = 'sget ' + _field(out)
        elif op.startswith('iget'):
            defs[dst] = 'iget ' + _field(out)
        elif op.startswith('move-result'):
            defs[dst] = f'result#{last[0]} {last[1]}' if last else 'result#? ?'
        elif op.startswith('move') and len(regs) > 1:
            defs[dst] = defs.get(regs[1], f'other {op}')
        elif op.startswith('const'):
            defs[dst] = 'const ' + out.split(', ')[-1]
        else:
            defs[dst] = f'other {op}'


def _args(ins, ref, defs: dict[int, str], static: bool, skip: set[str]) -> list[Arg]:
    """Trace the object args of a call to their sources. Skipped: primitives, the receiver, the
    Composer (`skip` types) and object args loaded from a const (null for a defaulted param)."""
    regs = registers(ins)
    if not static:
        regs = regs[1:]
    out, r = [], 0
    for pos, t in enumerate(parse_params(ref.proto)):
        if r >= len(regs):
            break
        src = defs.get(regs[r], 'unknown')
        if t not in PRIMITIVE and t not in skip and not src.startswith('const '):
            out.append(Arg(pos, t, src))
        r += 2 if t in ('J', 'D') else 1
    return out


def _call_idx(src: str) -> int | None:
    if src.startswith('result#'):
        head = src.split(' ', 1)[0][7:]
        return int(head) if head.isdigit() else None
    return None


class Emitter:
    def __init__(self, dx: Analysis, res: ComposerResolution, boundaries: list[Boundary], family: Family,
                 namer: Namer, app: set[str]):
        self.dx, self.res, self.family, self.namer, self.app = dx, res, family, namer, app
        self.records = {b.method: b for b in boundaries}
        self.roles = _Roles(res.roles)
        self.sites: dict[str, list] = {}
        for s in res.sites:
            self.sites.setdefault(s.caller, []).append(s)
        self.methods = {method_id(m): m for m in dx.get_methods() if not m.is_external()}
        self._stores: dict[str, list[str]] | None = None

    # ---- per-method walk ---------------------------------------------------------------------

    def calls(self, mid: str) -> tuple[dict[int, tuple], list]:
        """{idx: (ref, args, static)} of every invoke, and the walk events, for any internal method."""
        m = self.methods.get(mid)
        if m is None or m.get_method().get_code() is None:
            return {}, []
        em = m.get_method()
        start = {reg: f'param:{i}' for i, reg in enumerate(param_registers(em))}
        calls, events = {}, []
        for ev in _walk(em, start):
            events.append(ev)
            if ev[0] == 'call' and ev[3] is not None:
                _, idx, ins, ref, defs = ev
                static = ins.get_name().startswith('invoke-static')
                calls[idx] = (ref, _args(ins, ref, defs, static, self.res.types), static, ins, dict(defs))
        return calls, events

    def emits(self, mid: str) -> list[Emit]:
        m = self.methods.get(mid)
        if m is None or mid not in self.records:
            return []
        em = m.get_method()
        cp = composer_param(em, self.res.types)
        trailing = set(param_registers(em)[cp[0] + 1:cp[0] + 1 + cp[2]]) if cp else set()   # int masks only
        forwards = {i for i, _ in scan(em, cp[1] if cp else None, trailing, self.res.types).forwards}
        calls, _ = self.calls(mid)
        out: list[Emit] = []
        for idx, (ref, args, static, ins, defs) in sorted(calls.items()):
            if ref.cls in self.res.types:
                continue                                      # Composer role calls: layouts / remember below
            if idx in forwards:
                if self.namer.ignored(ref.cls, ref.name):
                    continue
                recv = None if static else defs.get(registers(ins)[0], '')
                if recv and recv.startswith('param:'):
                    out.append(Emit('slot', idx, ref.full, recv, args=args))
                    continue
                callee = self.records.get(ref.full)
                key = callee.first_key if callee else None
                name, role, by = self.namer.name(ref.cls, ref.name, key, ref.full)
                kind = 'call' if callee is not None and not by and ref.full in self.app else 'composable'
                out.append(self._with_route(Emit(kind, idx, ref.full, role, name, by, key, args)))
                continue
            row = self.namer.by_name(ref.cls, ref.name)            # named non-Composer emits (modifiers, measure policies)
            if row and not self.namer.ignored(ref.cls, ref.name):
                out.append(self._with_route(Emit('named', idx, ref.full, row['role'], row['name_prefix'], 'yaml',
                                                 args=args)))
        for s in self.sites.get(mid, []):
            if any(self.roles.hit(s, r) for r in LAYOUT_ROLES):
                out.append(Emit('layout', s.index, role=self._layout_role(out, s.index)))
            elif self.roles.hit(s, 'remembered_value'):
                out.append(Emit('remember', s.index, role='state_remember'))
        return sorted(out, key=lambda e: e.idx)

    def _with_route(self, e: Emit) -> Emit:
        cls, rest = e.callee.split('->', 1)
        row = self.namer.by_name(cls, rest.split('(', 1)[0])
        if row and row.get('route_string_arg') is not None:
            e.route = next((a.src[4:].strip('"') for a in e.args if a.pos == row['route_string_arg']
                            and a.src.startswith('str ')), None)
        return e

    @staticmethod
    def _layout_role(emits: list[Emit], idx: int) -> str:
        """Kind of an inline layout node: the nearest measure-policy marker before its end, if named."""
        prev = [e for e in emits if e.role and e.role.startswith('layout_') and e.idx < idx]
        return prev[-1].role if prev else 'layout'

    # ---- content resolution ------------------------------------------------------------------

    def body_of_class(self, cls: str) -> str | None:
        """The composable body behind a lambda object class: its own body method, else its BRIDGE's
        target, through FORWARDER chains (Stage B links)."""
        ca = self.dx.get_class_analysis(cls) if cls else None
        if ca is None or ca.is_external():
            return None
        for m in ca.get_methods():
            mid = method_id(m)
            r = self.records.get(mid)
            for _ in range(FOLLOW_DEPTH):
                if r is None:
                    break
                if r.cls in BODY:
                    return r.method
                nxt = r.links.get('target')
                r = self.records.get(nxt) if nxt else None
        return None

    def field_stores(self) -> dict[str, list[str]]:
        """field -> classes of lambda objects stored into it by a wrapper call in some <clinit>
        (singleton content lambdas: <clinit> field = wrapper(key, tracked, new-instance X))."""
        if self._stores is None:
            self._stores = {}
            for mid, m in self.methods.items():
                if m.name != '<clinit>':
                    continue
                calls, events = self.calls(mid)
                for ev in events:
                    if ev[0] != 'put':
                        continue
                    k = _call_idx(ev[3])
                    if k is not None and k in calls:
                        xs = [a.src[13:] for a in calls[k][1] if a.src.startswith('new-instance ')]
                        if xs:
                            self._stores.setdefault(ev[2], []).extend(xs)
        return self._stores

    def resolve(self, src: str, calls: dict[int, tuple], depth: int = 0) -> tuple[str | None, int | None]:
        """(body method, wrapper call idx) behind an arg source, or (None, None)."""
        if depth > 2:
            return None, None
        if src.startswith('new-instance '):
            return self.body_of_class(src[13:]), None
        if src.startswith(('sget ', 'iget ')):
            for x in self.field_stores().get(src[5:], []):
                b = self.body_of_class(x)
                if b:
                    return b, None
            return None, None
        k = _call_idx(src)
        if k is not None and k in calls:
            for a in calls[k][1]:                             # wrapper(key, tracked, new-instance X, …)
                if a.src.startswith('new-instance '):
                    b = self.body_of_class(a.src[13:])
                    if b:
                        return b, k
            getter = src.split(' ', 1)[1] if ' ' in src else ''
            g_calls, g_events = self.calls(getter)            # singleton getter: returns a stored field
            for ev in g_events:
                if ev[0] == 'ret':
                    b, _ = self.resolve(ev[2], g_calls, depth + 1)
                    if b:
                        return b, None
        return None, None

    def builder(self, cls: str) -> tuple[list[str], list[tuple[str, str | None]], list[tuple[str, str]]]:
        """One level into a plain Function arg (NavHost builder, LazyColumn DSL): (content bodies,
        routes as (route, content body), route candidates) created in its invoke or the one static method
        it forwards to. A candidate is a const-string passed to an unnamed call together with a content body
        (R8: the route call is renamed, its string is not)."""
        ca = self.dx.get_class_analysis(cls) if cls else None
        if ca is None or ca.is_external():
            return [], [], []
        targets = []
        for m in ca.get_methods():
            if m.name in ('<init>', '<clinit>') or m.is_external():
                continue
            mid = method_id(m)
            calls, _ = self.calls(mid)
            statics = [c[0].full for c in calls.values() if c[2]]
            targets += [mid] + ([statics[0]] if len(statics) == 1 else [])
        bodies, routes, candidates = [], [], []
        for t in dict.fromkeys(targets):
            calls, _ = self.calls(t)
            for idx, (ref, args, *_rest) in sorted(calls.items()):
                found = [b for a in args for b in [self.resolve(a.src, calls)[0]] if b]
                row = self.namer.by_name(ref.cls, ref.name)
                route_pos = row.get('route_string_arg') if row else None
                route = next((a.src[4:].strip('"') for a in args if route_pos is not None and a.pos == route_pos
                              and a.src.startswith('str ')), None)
                if route is not None:
                    routes.append((route, found[0] if found else None))
                elif row is None and found:
                    candidates += [(a.src[4:].strip('"'), found[0]) for a in args if a.src.startswith('str ')]
                bodies += found
        return list(dict.fromkeys(bodies)), routes, candidates


def emits(dx: Analysis, res: ComposerResolution, boundaries: list[Boundary], family: Family,
          namer: Namer, app: set[str] | None = None) -> dict[str, list[Emit]]:
    """Emits of every scored boundary (or of `app` only); `app` boundaries become `call` edges."""
    em = Emitter(dx, res, boundaries, family, namer,
                 app if app is not None else {b.method for b in boundaries if b.cls in SCORED})
    targets = [b.method for b in boundaries if b.cls in SCORED and (app is None or b.method in app)]
    return {mid: em.emits(mid) for mid in targets}


def tree(dx: Analysis, res: ComposerResolution, boundaries: list[Boundary], family: Family,
         namer: Namer, app: set[str] | None = None) -> dict:
    """UI tree: nodes = scored boundaries with their emits; edges call / content / builder; routes."""
    em = Emitter(dx, res, boundaries, family, namer,
                 app if app is not None else {b.method for b in boundaries if b.cls in SCORED})
    records = em.records
    nodes, edges, routes, candidates = {}, [], [], []
    unwrapped: set[tuple[str, str]] = set()        # (caller, wrapper callee): call edges that were wrappers
    for b in boundaries:
        if b.cls not in SCORED or (app is not None and b.method not in app):
            continue
        es = em.emits(b.method)
        calls, _ = em.calls(b.method)
        for e in es:
            if e.kind == 'call':
                edges.append({'from': b.method, 'to': e.callee, 'kind': 'call'})
            if e.kind not in ('composable', 'call', 'named'):
                continue
            for a in e.args:
                body, wrapper_idx = em.resolve(a.src, calls)
                if body:
                    e.content.append(body)
                    edges.append({'from': b.method, 'to': body, 'kind': 'content', 'via': e.name or e.callee})
                    if wrapper_idx is not None:                   # the wrapper call itself is no widget
                        for w in es:
                            # R8 full mode can move the wrapper's Composer parameter, which makes the wrapper
                            # (rememberComposableLambda) a boundary itself: its call then arrives as 'call'
                            if w.idx == wrapper_idx and w.kind in ('composable', 'call') and not w.name:
                                if w.kind == 'call':
                                    unwrapped.add((b.method, w.callee))
                                w.kind = 'wrapper'
                    continue
                if a.src.startswith('new-instance '):
                    bodies, rs, cands = em.builder(a.src[13:])
                    for body in bodies:
                        edges.append({'from': b.method, 'to': body, 'kind': 'builder', 'via': e.name or e.callee})
                    for route, body in rs:
                        routes.append({'from': b.method, 'route': route, 'content': body})
                    for route, body in cands:
                        candidates.append({'from': b.method, 'route': route, 'content': body})
                    if not bodies and not rs:
                        e.handlers.append(a)                      # a plain Function object: recorded, not resolved
                elif a.src.startswith('param:') and not a.type.startswith('Ljava/'):
                    e.handlers.append(a)                          # pass-through handler (Input's onValueChange)
        nodes[b.method] = {'cls': b.cls, 'first_key': b.first_key,
                           'emits': [{k: v for k, v in asdict(x).items() if v not in (None, [], {})} for x in es]}
    known = set(records)
    for ed in edges:
        ed['to_known'] = ed['to'] in known
    edges = [x for x in edges if not (x['kind'] == 'call' and (x['from'], x['to']) in unwrapped)]
    helpers = _helpers(nodes)
    if helpers:
        for n in nodes.values():
            for e in n['emits']:
                if e['kind'] == 'call' and e.get('callee') in helpers:
                    e['kind'], e['named_by'] = 'composable', 'helper'
        edges = [x for x in edges if not (x['kind'] == 'call' and x['to'] in helpers)]
    return {'family': family.name, 'nodes': nodes, 'edges': edges, 'routes': routes, 'route_candidates': candidates,
            'helpers': sorted(helpers)}


def _helpers(nodes: dict) -> set[str]:
    """Composable helpers with no UI below them: keyless, never named, and every emit is a `remember`, an unnamed
    leaf composable call without content lambdas, or a call to another helper (greatest fixpoint).

    R8 full mode moves the Composer parameter of library helpers such as Updater.set, LaunchedEffect,
    MaterialTheme.typography or animateFloat (and drops their $changed ints); with the position-free
    composer_param they are boundaries, and calls to them would be expanded as app code. Calls to helpers are
    marked kind 'composable' / named_by 'helper' instead (as before they were boundaries)."""
    named = {e['callee'] for n in nodes.values() for e in n['emits'] if e.get('name') and e.get('callee')}
    cand = {m for m, n in nodes.items() if n.get('first_key') is None and m not in named}

    def ok(e: dict, h: set[str]) -> bool:
        k = e['kind']
        if k == 'remember':
            return True
        if k == 'composable':
            return not e.get('name') and not e.get('content')
        if k == 'call':
            return e.get('callee') in h and not e.get('content')
        return False
    h = set(cand)
    changed = True
    while changed:
        changed = False
        for m in list(h):
            if not all(ok(e, h) for e in nodes[m]['emits']):
                h.discard(m)
                changed = True
    return h
