"""Stage A, part 2: label the Composer's methods by how they are used.

Every call on a Composer type T becomes a CallSite; the role signatures of the
pattern family (composer.roles in data/<family>.yaml) are then matched
against the call sites' shape and context. No method or class name is read.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from androguard.core.analysis.analysis import Analysis

from .dalvik import composer_param, first_call_on, method_ref, parse_params, registers
from .patterns import Family

NEIGHBOURS = 2        # next_call / prev_call look this many Composer calls ahead / back
RESULT_WINDOW = 3     # instructions after move-result in which the result must be tested
GUARDED_BLOCK = 40    # non-move instructions after that test searched for the call / field store on the result
GOTO_HOPS = 1         # unconditional jumps followed inside the guarded block (D8 shared tails)
MIN_SUPPORT = 0.3     # mean feature support a candidate needs to get a role

_PRIM = set('ZBSCIJFDV')
_COND = re.compile(r'^if-(eq|ne)z$')


# ---- descriptor shapes ------------------------------------------------------

def _shape(t: str, types: set[str], scope_type: str | None) -> str:
    """Type -> what a role desc can say about it after renaming."""
    if t in types:
        return 'T*'
    if scope_type and t == scope_type:
        return 'U'
    if t.lstrip('[') in _PRIM or t.lstrip('[').startswith('Ljava/'):
        return t
    return 'L'


def _parse_types(s: str) -> list[str]:
    """Types of a desc fragment; 'T*' and 'U' are placeholders."""
    out, i = [], 0
    s = s.replace(' ', '')
    while i < len(s):
        if s.startswith('T*', i):
            out.append('T*')
            i += 2
            continue
        j = i
        while s[j] == '[':
            j += 1
        if s[j] == 'L':
            j = s.index(';', j)
        out.append(s[i:j + 1])
        i = j + 1
    return out


def _yaml_shape(desc: str) -> tuple[tuple[str, ...], str]:
    params, ret = desc[1:].split(')', 1)

    def f(t):
        return t if t in ('T*', 'U') or t.lstrip('[') in _PRIM or t.lstrip('[').startswith('Ljava/') else 'L'
    return tuple(sorted(f(t) for t in _parse_types(params))), f(ret)


def _site_shape(proto: str, types: set[str], scope_type: str | None) -> tuple[tuple[str, ...], str]:
    params = parse_params(proto)
    ret = proto[proto.index(')') + 1:]
    return tuple(sorted(_shape(t, types, scope_type) for t in params)), _shape(ret, types, scope_type)


def _shape_matches(want: tuple, got: tuple, scope_type: str | None) -> bool:
    (wp, wr), (gp, gr) = want, got
    if wr == 'U' and scope_type is None:     # U not known yet: any non-T, non-java reference
        wr = 'L'
    return wp == gp and wr == gr


# ---- call sites -------------------------------------------------------------

@dataclass
class CallSite:
    caller: str                  # 'Lcls;->name(proto)'
    index: int                   # instruction index in the caller
    cls: str                     # declaring class at the call site (interface or impl)
    name: str
    proto: str                   # raw proto, no spaces
    const_arg: int | None        # value of the single int/boolean argument, if it is a literal
    first_on_param: bool         # first call on the caller's Composer parameter
    result_tested: bool          # result is null/zero-tested within RESULT_WINDOW
    # ('call', cls, name, proto) or ('field', cls, field, type): what the tested result receives;
    # R8 inlines update_scope into a plain iput-object on the scope object.
    result_call: tuple[str, str, str, str] | None = None
    prev: list[str] = field(default_factory=list)     # keys of the previous Composer calls, nearest first
    next: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f'{self.name}{self.proto}'


def _literal(ins) -> int | None:
    for op in ins.get_operands():
        if getattr(op[0], 'name', None) == 'LITERAL':
            return op[1]
    return None


def collect_call_sites(dx: Analysis, types: set[str]) -> list[CallSite]:
    sites: list[CallSite] = []
    for m in dx.get_methods():
        if m.is_external() or not any(c.name in types for c, _, _ in m.get_xref_to()):
            continue
        em = m.get_method()
        if em.get_code() is None:
            continue
        cp = composer_param(em, types)
        fc = first_call_on(em, cp[1]) if cp else None
        caller = f'{m.class_name}->{m.name}{em.get_descriptor().replace(" ", "")}'
        ins = list(em.get_instructions())
        addr, a = [], 0                                    # byte address of each instruction
        for x in ins:
            addr.append(a)
            a += x.get_length()
        consts: dict[int, int] = {}
        mine: list[CallSite] = []
        for i, x in enumerate(ins):
            op = x.get_name()
            regs = registers(x)
            if op.startswith('invoke'):
                ref = method_ref(x)
                if ref is not None and ref.cls in types:
                    args = regs[1:] if not op.startswith('invoke-static') else regs
                    const = consts.get(args[0]) if len(args) == 1 and ref.proto[1] in 'IZ' else None
                    tested, rcall = _result_use(ins, addr, i)
                    mine.append(CallSite(caller, i, ref.cls, ref.name, ref.proto, const,
                                         fc is not None and fc.index == i, tested, rcall))
                continue
            if not regs or op.startswith(('if-', 'iput', 'sput', 'aput', 'return', 'throw', 'fill-', 'monitor')):
                continue
            dst = regs[0]
            consts.pop(dst, None)
            if op.startswith('const') and not op.startswith(('const-string', 'const-class', 'const-wide')):
                lit = _literal(x)
                if lit is not None:
                    consts[dst] = lit
            elif op.startswith('move') and len(regs) > 1 and regs[1] in consts:
                consts[dst] = consts[regs[1]]
        keys = [s.key for s in mine]
        for n, s in enumerate(mine):
            s.prev = keys[max(0, n - NEIGHBOURS):n][::-1]
            s.next = keys[n + 1:n + 1 + NEIGHBOURS]
        sites.extend(mine)
    return sites


def _result_use(ins, addr: list[int], i: int) -> tuple[bool, tuple[str, str, str, str] | None]:
    """Is the call's result tested by if-eqz/if-nez, and what does it receive then?"""
    if i + 1 >= len(ins) or not ins[i + 1].get_name().startswith('move-result'):
        return False, None
    r = registers(ins[i + 1])[0]
    for j in range(i + 2, min(i + 2 + RESULT_WINDOW, len(ins))):
        if _COND.match(ins[j].get_name()) and registers(ins[j])[0] == r:
            # Follow the guarded block: the scope object gets the restart lambda after
            # the lambda's constructor args are copied (any number of moves).
            start = j + 1
            if ins[j].get_name() == 'if-nez':              # inverted form: the guarded block is the branch target
                target = addr[j] + 2 * ins[j].get_operands()[-1][1]
                start = addr.index(target) if target in addr else start
            held = {r}                                     # registers holding the result (follows move-object)
            k, seen, hops = start, 0, 0
            while k < len(ins) and seen < GUARDED_BLOCK:
                x = ins[k]
                op = x.get_name()
                regs = registers(x)
                # register moves don't count: a composable with many params copies each into the restart
                # lambda's constructor registers first (nodeloc `ReplyRow`: 35 params, > GUARDED_BLOCK moves)
                seen += 0 if op.startswith('move') and not op.startswith('move-result') else 1
                k += 1
                if op.startswith('goto') and hops < GOTO_HOPS:
                    # D8 shares the update_scope tail between exit paths: jump to it
                    target = addr[k - 1] + 2 * x.get_operands()[-1][1]
                    if target not in addr:
                        break
                    k, hops = addr.index(target), hops + 1
                    continue
                if op.startswith(('return', 'goto', 'throw')):
                    break
                if op.startswith('invoke') and regs[:1] and regs[0] in held:
                    ref = method_ref(x)
                    if ref is not None:
                        return True, ('call', ref.cls, ref.name, ref.proto)
                if op.startswith('iput-object') and regs[1:2] and regs[1] in held:
                    cls, rest = x.get_output().split(', ')[-1].split('->', 1)
                    name, ftype = rest.split(' ', 1)
                    return True, ('field', cls, name, ftype)
                if not regs or op.startswith(('invoke', 'iput', 'if-', 'check-cast')):
                    continue
                copy = op.startswith('move-object') and regs[1] in held
                held.discard(regs[0])                      # any other write to a holder clears it
                if copy:
                    held.add(regs[0])
                if not held:
                    break
            return True, None
    return False, None


# ---- role labelling ---------------------------------------------------------

@dataclass
class Role:
    name: str                    # as found in the DEX (obfuscated on R8 builds)
    key: str                     # name + proto
    classes: list[str]           # declaring classes seen at call sites
    sites: int
    support: float               # mean share of call sites satisfying the role's features
    const_arg: int | None = None # set when the role is the inlined_as form
    via: str | None = None       # 'inlined' (inlined_as form) or 'field' (update_scope as iput-object)
    members: list[str] = field(default_factory=list)   # multi-desc roles (changed)
    runner_up: str | None = None


_DEPS = ('paired_with', 'next_call', 'prev_call', 'not_prev_call', 'merge_with')


def label_roles(sites: list[CallSite], family: Family, types: set[str]
                ) -> tuple[dict[str, Role | None], str | None, list[str]]:
    """Return (roles, U, evidence)."""
    by_key: dict[str, list[CallSite]] = defaultdict(list)
    for s in sites:
        by_key[s.key].append(s)
    per_method: dict[str, Counter] = defaultdict(Counter)   # key or key#const -> caller -> count
    for s in sites:
        per_method[s.key][s.caller] += 1
        if s.const_arg is not None:
            per_method[f'{s.key}#{s.const_arg}'][s.caller] += 1

    roles: dict[str, Role | None] = {}
    scope_type: str | None = None
    taken: set[tuple[str, int | None]] = set()
    evidence: list[str] = []
    unknown = {k for spec in family.roles.values() for k in spec} - {
        'desc', 'descs', 'first_in_method', 'arg_is_const', 'followed_by', 'on', 'inlined_as',
        'args', 'present_in_c0', *_DEPS}
    if unknown:
        evidence.append(f'role keys not understood (ignored): {sorted(unknown)}')

    def ref_ok(v) -> bool:
        return not (isinstance(v, str) and v in family.roles and v not in roles)

    def neighbour_match(target: str, keys: list[str]) -> bool:
        if target in family.roles:
            r = roles.get(target)
            want = {r.key, *r.members} if r else set()
            return any(k in want for k in keys)
        shape = _yaml_shape(target)
        return any(_shape_matches(shape, _site_shape(k[k.index('('):], types, scope_type), scope_type)
                   for k in keys)

    def score(spec: dict, key: str, const: int | None) -> float | None:
        ss = [s for s in by_key[key] if const is None or s.const_arg == const]
        if not ss:
            return None
        parts, veto = [], 1.0
        if spec.get('first_in_method'):
            parts.append(sum(s.first_on_param for s in ss) / len(ss))
        if spec.get('arg_is_const'):
            parts.append(sum(s.const_arg is not None for s in ss) / len(ss))
        if spec.get('followed_by'):
            parts.append(sum(s.result_call is not None for s in ss) / len(ss))
        if 'next_call' in spec:
            parts.append(sum(neighbour_match(spec['next_call'], s.next) for s in ss) / len(ss))
        if 'prev_call' in spec:
            parts.append(sum(neighbour_match(spec['prev_call'], s.prev) for s in ss) / len(ss))
        if 'not_prev_call' in spec:
            veto *= sum(not neighbour_match(spec['not_prev_call'], s.prev[:1]) for s in ss) / len(ss)
        if 'paired_with' in spec:
            a = roles.get(spec['paired_with'])
            if a is None:
                return None
            anchor = per_method[a.key if a.const_arg is None else f'{a.key}#{a.const_arg}']
            mine = per_method[key if const is None else f'{key}#{const}']
            # both directions: the anchor's methods call us as often, and our calls sit in those methods
            fwd = sum(mine[c] == n for c, n in anchor.items()) / len(anchor)
            back = sum(n for c, n in mine.items() if anchor[c] == n) / sum(mine.values())
            parts.append((fwd * back) ** 0.5)
        return (sum(parts) / len(parts) if parts else 1.0) * veto

    def resolve(role: str, spec: dict) -> Role | None:
        nonlocal scope_type
        if spec.get('merge_with'):
            return roles.get(spec['merge_with'])
        if spec.get('on') == 'U':
            # The call made on restart_close's tested result.
            rc = roles.get('restart_close')
            calls = Counter(s.result_call for s in by_key[rc.key] if s.result_call) if rc else Counter()
            if not calls:
                return None
            (kind, cls, name, sig), n = calls.most_common(1)[0]
            proto = sig if kind == 'call' else f'({sig})V'      # a field store acts like a setter
            if spec.get('desc') and not _shape_matches(_yaml_shape(spec['desc']),
                                                       _site_shape(proto, types, scope_type), scope_type):
                return None
            key = f'{name}{proto}' if kind == 'call' else f'{name}:{sig}'
            return Role(name, key, [cls], n, round(n / rc.sites, 3), via='field' if kind == 'field' else None)
        forms = [(d, None) for d in ([spec['desc']] if spec.get('desc') else spec.get('descs', []))]
        if spec.get('inlined_as'):
            forms.append((spec['inlined_as']['desc'], spec['inlined_as'].get('const_arg')))
        cands = []
        for desc, const in forms:
            shape = _yaml_shape(desc)
            for key, ss in by_key.items():
                if (key, const) in taken or (key, None) in taken:
                    continue
                if not _shape_matches(shape, _site_shape(ss[0].proto, types, scope_type), scope_type):
                    continue
                sc = score(spec, key, const)
                if sc is not None and sc >= MIN_SUPPORT:
                    n = len(ss) if const is None else sum(s.const_arg == const for s in ss)
                    cands.append((sc * n, sc, n, key, const))
        if not cands:
            return None
        cands.sort(reverse=True)
        _, sc, n, key, const = cands[0]
        ss = by_key[key]
        r = Role(ss[0].name, key, sorted({s.cls for s in ss}), n, round(sc, 3), const,
                 via='inlined' if const is not None else None,
                 runner_up=cands[1][3] + (f'#{cands[1][4]}' if cands[1][4] is not None else '')
                 if len(cands) > 1 else None)
        if 'descs' in spec:          # every matching overload is a member (changed(Object|I|J|Z|F...))
            r.members = sorted({c[3] for c in cands})
            r.sites = sum(c[2] for c in cands)
        return r

    pending = dict(family.roles)
    while pending:
        ready = [r for r, spec in pending.items() if all(ref_ok(spec.get(d)) for d in _DEPS)
                 and (spec.get('on') != 'U' or 'restart_close' in roles)]
        if not ready:                # dependency cycle: take the first one, unresolved deps ignored
            ready = [next(iter(pending))]
        for role in ready:
            spec = pending.pop(role)
            r = resolve(role, spec)
            roles[role] = r
            if r is None:
                continue
            if not spec.get('merge_with'):
                taken.update((k, r.const_arg) for k in (r.members or [r.key]))
            if role == 'restart_close':
                scope_type = r.key[r.key.index(')') + 1:]
                evidence.append(f'U (restart_close return type) = {scope_type}')
            evidence.append(f'{role}: {r.key}' + (f' #{r.const_arg}' if r.const_arg is not None else '')
                            + f'  sites={r.sites} support={r.support} runner-up={r.runner_up}')
        for role in [r for r in roles if roles[r] is None and r in family.roles]:
            if f'{role}: unresolved' not in evidence:
                evidence.append(f'{role}: unresolved')
    return {r: roles.get(r) for r in family.roles}, scope_type, evidence
