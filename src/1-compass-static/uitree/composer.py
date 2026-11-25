"""Stage A: resolve the (possibly obfuscated) Composer type and its method roles.

Name-free: the Composer is the reference type that sits in front of one or
more trailing `int` masks in thousands of method signatures, and whose first
call in those methods is `T.m(I)` with a literal group key. Its methods are
then labelled by call-site shape (roles.py, signatures from the pattern family).
"""

from collections import Counter
from dataclasses import dataclass, field

from androguard.core.analysis.analysis import Analysis

from .dalvik import first_call_on, param_registers, parse_params
from .patterns import Family
from .roles import CallSite, Role, collect_call_sites, label_roles

@dataclass
class ComposerResolution:
    top: str | None
    types: set[str]                          # top + its hierarchy (interface/impl)
    votes: list[tuple[str, int]]             # most common candidate types
    candidate_methods: int                   # methods with (..., T, I...) shape for top
    const_key_methods: int                   # ... whose first call on T takes a const int
    first_calls: list[tuple[str, int]] = field(default_factory=list)  # 'name(proto)' on T -> count
    roles: dict[str, Role | None] = field(default_factory=dict)       # family role -> method on T
    scope_type: str | None = None            # U: what restart_close returns (ScopeUpdateScope)
    call_sites: int = 0                      # calls on T scanned for role labelling
    sites: list[CallSite] = field(default_factory=list, repr=False)   # those calls (Stage B input, not serialised)
    evidence: list[str] = field(default_factory=list)


def _expand_hierarchy(dx: Analysis, top: str) -> set[str]:
    """Add internal superclass/interfaces of `top` and every internal class below it (transitively).

    Runtime 1.11 implements Composer two levels down (impl -> internal interface -> Composer), and R8
    narrows return types to that single implementation (`(I)T` -> `(I)Impl`), so descendants must be T.
    """
    types = {top}
    ca = dx.get_class_analysis(top)
    if ca is not None and not ca.is_external():
        vm = ca.get_vm_class()
        for name in [vm.get_superclassname(), *(vm.get_interfaces() or [])]:
            sup = dx.get_class_analysis(name)
            if sup is not None and not sup.is_external():
                types.add(name)
    parents = {}
    for c in dx.get_classes():
        if not c.is_external():
            vm = c.get_vm_class()
            parents[c.name] = {vm.get_superclassname(), *(vm.get_interfaces() or [])}
    below, frontier = set(), {top}
    while frontier:
        frontier = {c for c, ps in parents.items() if ps & frontier and c not in below and c not in types}
        below |= frontier
    return types | below


def resolve_composer(dx: Analysis, family: Family | None = None) -> ComposerResolution:
    """Vote for T; with a family, also label T's methods by role."""
    votes: Counter[str] = Counter()
    shape: Counter[str] = Counter()
    const_key: Counter[str] = Counter()
    first_calls: dict[str, Counter[str]] = {}

    for m in dx.get_methods():
        if m.is_external():
            continue
        em = m.get_method()
        if em.get_code() is None:
            continue
        ps = parse_params(em.get_descriptor())
        if len(ps) < 2 or ps[-1] != 'I':
            continue
        # Composer = last reference param; everything after it must be int masks.
        k = len(ps) - 1
        while k >= 0 and ps[k] == 'I':
            k -= 1
        if k < 0 or not ps[k].startswith('L'):
            continue
        t = ps[k]
        shape[t] += 1
        fc = first_call_on(em, param_registers(em)[k])
        if fc and fc.const_int_arg:
            votes[t] += 3
            const_key[t] += 1
            first_calls.setdefault(t, Counter())[f'{fc.ref.cls}->{fc.ref.name}{fc.ref.proto}'] += 1
        else:
            votes[t] += 1

    # No Compose in this APK unless the winner is a class the APK defines (the runtime ships inside the app;
    # framework types like String / View are external) and at least one candidate's first call on it takes a
    # constant key (the restart group). Every Compose build in the corpus has >= 71 such methods; a no-Compose
    # app (Trail-Sense) has 0 and its shape vote is won by String / View.
    internal = Counter({t: v for t, v in votes.items()
                        if (ca := dx.get_class_analysis(t)) is not None and not ca.is_external()})
    if not internal or const_key[internal.most_common(1)[0][0]] == 0:
        res = ComposerResolution(None, set(), votes.most_common(5), 0, 0)
        res.evidence.append('no Composer: no internal candidate type with a const-key first call'
                            + (f' (shape-vote winner {votes.most_common(1)[0][0]})' if votes else ''))
        return res
    votes = internal
    top, n = votes.most_common(1)[0]
    res = ComposerResolution(
        top=top,
        types=_expand_hierarchy(dx, top),
        votes=votes.most_common(5),
        candidate_methods=shape[top],
        const_key_methods=const_key[top],
        first_calls=first_calls.get(top, Counter()).most_common(6),
    )
    runner = votes.most_common(2)[1:]
    res.evidence.append(f'vote winner {top} ({n}); runner-up {runner[0][0]} ({runner[0][1]})'
                        if runner else f'vote winner {top} ({n}); no runner-up')
    res.evidence.append(f'hierarchy {sorted(res.types)}')
    if family is not None:
        sites = collect_call_sites(dx, res.types)
        res.sites = sites
        res.call_sites = len(sites)
        res.roles, res.scope_type, ev = label_roles(sites, family, res.types)
        res.evidence.extend(ev)
    return res
