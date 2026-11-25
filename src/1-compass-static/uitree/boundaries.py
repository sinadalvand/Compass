"""classify methods into composable boundary classes.

Input is the Composer types, roles, call sites; every
predicate is a role or a shape, never a name. See
the thesis notes (Step 3, boundary classifier) for the predicate table.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from androguard.core.analysis.analysis import Analysis

from .composer import ComposerResolution
from .dalvik import MethodScan, composer_param, param_registers, pass_through, scan
from .patterns import Family
from .roles import CallSite, Role

SKIP_ROLES = ('should_execute', 'skipping', 'skip_to_end')        # P6: a skip check of its own
P4_ROLES = SKIP_ROLES + ('changed',)
NESTED_ROLES = ('replace_open', 'movable_open')
CHAIN_DEPTH = 4       # bridge -> forwarder -> restart lambda -> composable

CONFIDENCE = {'RESTARTABLE': 1.0, 'LAMBDA_BODY': 0.9, 'NONRESTARTABLE': 0.7, 'WEAK': 0.3,
              'RESTART_LAMBDA': 0.0, 'BRIDGE': 0.0, 'FORWARDER': 0.0}
BOUNDARY_CLASSES = ('RESTARTABLE', 'NONRESTARTABLE', 'LAMBDA_BODY', 'WEAK')
AUX_CLASSES = ('RESTART_LAMBDA', 'BRIDGE', 'FORWARDER')       # links between boundaries, not boundaries


@dataclass
class Boundary:
    method: str                  # 'Lcls;->name(proto)' as spelled in the DEX (join key, Step 4)
    cls: str                     # BOUNDARY_CLASSES | AUX_CLASSES
    confidence: float
    first_key: int | None        # group key (cross-build join key, Step 7)
    composer_reg: int | None
    trailing_ints: int
    returns: str
    evidence: list[str] = field(default_factory=list)
    links: dict[str, str] = field(default_factory=dict)
    family: str = ''


def method_id(m) -> str:
    return f'{m.class_name}->{m.name}{m.get_method().get_descriptor().replace(" ", "")}'


class _Roles:
    """Match call sites against the resolved roles."""

    def __init__(self, roles: dict[str, Role | None]):
        self.roles = roles

    def hit(self, site: CallSite, role: str) -> bool:
        r = self.roles.get(role)
        if r is None or site.key not in (r.members or [r.key]):
            return False
        return r.const_arg is None or site.const_arg == r.const_arg

    def closes_scope(self, site: CallSite) -> bool:
        """restart_close whose tested result receives update_scope (call or field store)."""
        r = self.roles.get('update_scope')
        if not self.hit(site, 'restart_close') or r is None or site.result_call is None:
            return False
        kind, cls, name, sig = site.result_call
        if kind == 'field':
            return r.via == 'field' and name == r.name and cls in r.classes
        return r.via is None and f'{name}{sig}' == r.key


@dataclass
class _Facts:
    m: object
    cp: tuple[int, int, int] | None
    sc: MethodScan
    sites: list[CallSite]


def _candidates(dx: Analysis, types: set[str], by_caller: dict[str, list[CallSite]]) -> list[_Facts]:
    """Methods with a Composer param, a call on T, or a call into such a method (bridges)."""
    shaped: set[str] = set()
    internal = []
    for m in dx.get_methods():
        if m.is_external() or m.get_method().get_code() is None:
            continue
        internal.append(m)
        if composer_param(m.get_method(), types):
            shaped.add(method_id(m))
    out = []
    for m in internal:
        mid = method_id(m)
        em = m.get_method()
        cp = composer_param(em, types)
        if cp is None and mid not in by_caller and not any(
                not t.is_external() and method_id(t) in shaped for _, t, _ in m.get_xref_to()):
            continue
        trailing = set(param_registers(em)[cp[0] + 1:cp[0] + 1 + cp[2]]) if cp else set()   # int masks only
        out.append(_Facts(m, cp, scan(em, cp[1] if cp else None, trailing, types), by_caller.get(mid, [])))
    return out


def _classify_one(f: _Facts, roles: _Roles) -> Boundary | None:
    em = f.m.get_method()
    desc = em.get_descriptor().replace(' ', '')
    ev: list[str] = []
    p1 = f.cp is not None
    p1l = not p1 and bool(f.sc.casts)
    if not (p1 or p1l):
        return None
    if p1:
        ev.append(f'P1 composer param {f.cp[0]}, {f.cp[2]} trailing int')
    else:
        ev.append(f'P1λ check-cast to {f.sc.casts[0][2]}')
    ordered = sorted(f.sites, key=lambda s: s.index)

    first_key = None
    p2r = next((s for s in ordered if roles.hit(s, 'restart_open') and s.first_on_param
                and s.const_arg is not None), None)
    if p2r:
        first_key = p2r.const_arg
        ev.append(f'P2r key={first_key}')
    p2p = None
    if not p2r and ordered and roles.hit(ordered[0], 'replace_open') and ordered[0].const_arg is not None:
        p2p = ordered[0]
        first_key = p2p.const_arg
        ev.append(f'P2p key={first_key}')
    p3 = any(roles.closes_scope(s) for s in ordered)
    if p3:
        ev.append('P3 restart_close -> update_scope (' + (roles.roles['update_scope'].via or 'call') + ')')
    p4 = sorted({r for s in ordered for r in P4_ROLES if roles.hit(s, r)})
    if p4 or f.sc.masks:
        ev.append('P4 ' + ', '.join(p4 + ([f'{f.sc.masks} mask ops'] if f.sc.masks else [])))
    if any(roles.hit(s, r) for s in ordered for r in NESTED_ROLES):
        ev.append('P5 nested groups')
    skip_check = any(r in SKIP_ROLES for r in p4)
    p7 = p1 and not ordered and bool(f.sc.forwards)
    if p7:
        ev.append(f'P7 forwards composer to {len(f.sc.forwards)} call(s)')

    links: dict[str, str] = {}
    if p1 and p2r and p3:
        cls = 'RESTARTABLE'
    elif skip_check and not p2r and not p3:
        cls = 'LAMBDA_BODY'
    elif p1l and p2p and not p3:
        cls = 'LAMBDA_BODY'                  # R8: body folded into an erased synthetic method, no skip check left
    elif p1l and ordered and not p2r and not p3:
        cls = 'LAMBDA_BODY'                  # erased lambda body (cast to T) with Composer calls but no skip check
                                             # the roles recognise (older runtimes: skip roles unresolved)
    elif p1l and not ordered and len(f.sc.forwards) == 1:
        cls = 'BRIDGE'
        links['target'] = f.sc.forwards[0][1].full
    elif p1 and not ordered and (fwd := pass_through(em)) is not None:
        cls = 'FORWARDER'                    # hands every param unchanged to one call (synthetic forwarder/accessor)
        links['target'] = fwd.full
        ev.append('F pass-through')
    elif p1 and not p2r and not p3 and (ordered or p7):
        cls = 'NONRESTARTABLE'
    else:
        cls = 'WEAK'
    conf = CONFIDENCE[cls]
    if cls == 'NONRESTARTABLE' and not ordered:
        conf = 0.5                           # forwarder only (marker-only body)
    elif cls == 'LAMBDA_BODY' and not skip_check:
        conf = 0.6 if p2p else 0.5           # erased body: group opened (0.6) / only Composer calls (0.5)
    return Boundary(method_id(f.m), cls, conf, first_key, f.cp[1] if p1 else None,
                    f.cp[2] if p1 else 0, desc[desc.index(')') + 1:], ev, links)


def _link_restart_lambdas(dx: Analysis, records: dict[str, Boundary], facts: dict[str, _Facts],
                          roles: _Roles) -> None:
    """L1: the object allocated between restart_close and update_scope leads to the restart lambda.

    A composable with an early return closes its restart scope on every exit path, each with its
    own restart lambda: follow every close site, not just the first.
    """
    for mid, b in list(records.items()):
        if b.cls != 'RESTARTABLE':
            continue
        f = facts[mid]
        for close in sorted(s.index for s in f.sites if roles.closes_scope(s)):
            alloc = next((t for i, t in f.sc.allocs if i > close), None)
            chain = _restart_chain(dx, alloc, mid, facts)
            if not chain:
                continue
            if 'restart_lambda' not in b.links:
                b.links['restart_lambda'] = chain[-1]
            b.evidence.append(f'L1 restart lambda via {alloc}')
            for c in chain:
                r = records.get(c)
                if r is None:
                    continue
                r.links['restart_of'] = mid
                if facts[c].sites:
                    # R8full merges lambda classes: the chain method also holds folded content bodies
                    # (it calls the Composer itself; a restart lambda only passes it on) -> keep its class
                    r.evidence.append('L1 target, own Composer calls: kept')
                elif r.cls not in ('BRIDGE', 'FORWARDER'):
                    r.cls, r.confidence = 'RESTART_LAMBDA', CONFIDENCE['RESTART_LAMBDA']
                    r.evidence.append('L1 target')


def _restart_chain(dx: Analysis, alloc: str | None, mid: str, facts: dict[str, _Facts]) -> list[str]:
    """Methods from the allocated class's forwarding method down to (excluding) the composable `mid`."""
    ca = dx.get_class_analysis(alloc) if alloc else None
    if ca is None or ca.is_external():
        return []
    start = next((method_id(m) for m in ca.get_methods()
                  if method_id(m) in facts and facts[method_id(m)].sc.forwards), None)
    chain, cur = [], start
    while cur and cur != mid and len(chain) < CHAIN_DEPTH and cur in facts:
        chain.append(cur)
        targets = [r.full for _, r in facts[cur].sc.forwards]
        # R8 merges synthetic lambda classes: one method may forward to several bodies
        cur = mid if mid in targets else (targets[0] if len(targets) == 1 else None)
    return chain if cur == mid else []


def classify(dx: Analysis, res: ComposerResolution, family: Family) -> list[Boundary]:
    if not res.types:
        return []
    by_caller: dict[str, list[CallSite]] = defaultdict(list)
    for s in res.sites:
        by_caller[s.caller].append(s)
    roles = _Roles(res.roles)
    facts = {method_id(f.m): f for f in _candidates(dx, res.types, by_caller)}
    records: dict[str, Boundary] = {}
    for mid, f in facts.items():
        b = _classify_one(f, roles)
        if b is not None:
            b.family = family.name
            records[mid] = b
    _link_restart_lambdas(dx, records, facts, roles)
    return sorted(records.values(), key=lambda b: b.method)

