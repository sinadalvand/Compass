"""Small helpers over Androguard's DEX method/instruction objects."""

from dataclasses import dataclass, field

from androguard.core.dex import EncodedMethod

# How many instructions from the start of a method to look at for the first
# call on the composer. Debug builds put moves, a key const, a sourceInformation
# const-string and a static trace call before the restart-group call.
PREFIX_LIMIT = 24
# Plus, per declared parameter: a register move and a null check (const-string +
# invoke-static) of object params. Methods with many params push the first call
# far past the fixed window (34 instructions for 16 params).
PREFIX_PER_PARAM = 3


def parse_params(descriptor: str) -> list[str]:
    """'(Z Lfoo; I)V' -> ['Z', 'Lfoo;', 'I'].

    Androguard separates parameter types with spaces; the raw DEX form does
    not. Both are handled.
    """
    inner = descriptor[1:descriptor.index(')')].replace(' ', '')
    out, i = [], 0
    while i < len(inner):
        j = i
        while inner[j] == '[':
            j += 1
        if inner[j] == 'L':
            j = inner.index(';', j)
        out.append(inner[i:j + 1])
        i = j + 1
    return out


def param_registers(em: EncodedMethod) -> list[int]:
    """Register number of each declared parameter (wide types use 2 slots).

    Parameters are passed in the last `ins_size` registers, `this` first for
    instance methods.
    """
    code = em.get_code()
    reg = code.get_registers_size() - code.get_ins_size()
    if 'static' not in em.get_access_flags_string():
        reg += 1
    regs = []
    for t in parse_params(em.get_descriptor()):
        regs.append(reg)
        reg += 2 if t in ('J', 'D') else 1
    return regs


@dataclass
class MethodRef:
    cls: str     # 'Lpkg/Cls;'
    name: str    # 'm'
    proto: str   # '(I)Lpkg/Cls;' (no spaces)

    @property
    def full(self) -> str:
        return f'{self.cls}->{self.name}{self.proto}'


def method_ref(ins) -> MethodRef | None:
    """Parse the method reference operand of an invoke-* instruction."""
    for op in ins.get_operands():
        if isinstance(op[0], int) and len(op) == 3 and '->' in str(op[2]):
            cls, rest = op[2].split('->', 1)
            name, proto = rest.split('(', 1)
            return MethodRef(cls, name, '(' + proto.replace(' ', ''))
    return None


def registers(ins) -> list[int]:
    return [op[1] for op in ins.get_operands() if getattr(op[0], 'name', None) == 'REGISTER']


@dataclass
class FirstCall:
    ref: MethodRef
    const_int_arg: bool   # the single argument was loaded by const*/const/16/...
    index: int            # instruction index within the method


def prefix_limit(em: EncodedMethod) -> int:
    return PREFIX_LIMIT + PREFIX_PER_PARAM * len(parse_params(em.get_descriptor()))


def first_call_on(em: EncodedMethod, reg: int, limit: int | None = None) -> FirstCall | None:
    """First invoke in the method prefix whose receiver is `reg` (or a copy of it).

    Follows move-object copies of the register and records which registers
    hold a value from a const instruction, so `T.m(I)` with a literal key is
    recognised regardless of what R8 named `m`.
    """
    if em.get_code() is None:
        return None
    limit = prefix_limit(em) if limit is None else limit
    aliases = {reg}
    consts: set[int] = set()
    for idx, ins in enumerate(em.get_instructions()):
        if idx >= limit:
            break
        op = ins.get_name()
        regs = registers(ins)
        if op.startswith('move-object') or op.startswith('move/') or op == 'move':
            dst, src = regs[0], regs[1]
            aliases.discard(dst)
            consts.discard(dst)
            if src in aliases:
                aliases.add(dst)
            if src in consts:
                consts.add(dst)
        elif op == 'check-cast':
            # R8 devirtualises Composer -> ComposerImpl with a cast in place;
            # the register still holds the composer.
            continue
        elif op.startswith('const') and not op.startswith(('const-string', 'const-class')) and 'wide' not in op:
            aliases.discard(regs[0])
            consts.add(regs[0])
        elif op.startswith('invoke-'):
            ref = method_ref(ins)
            if ref is None:
                continue
            if op.startswith(('invoke-interface', 'invoke-virtual')) and regs and regs[0] in aliases:
                args = regs[1:]
                const_arg = ref.proto.startswith('(I)') and len(args) == 1 and args[0] in consts
                return FirstCall(ref, const_arg, idx)
            # A static call that consumes the composer (sourceInformation*,
            # isTraceInProgress, ...) is fine to skip past.
        elif op.startswith(('return', 'throw', 'goto', 'if-')):
            break
        else:
            # Any other write invalidates what we know about its target.
            if regs:
                aliases.discard(regs[0])
                consts.discard(regs[0])
    return None


def composer_param(em: EncodedMethod, types: set[str]) -> tuple[int, int, int] | None:
    """(param index, register, trailing int count) of the Composer parameter.

    The Compose compiler emits (..., Composer, $changed:I[, $changed1, $default...]). R8 full mode
    reorders parameters and drops unused ones, so the Composer can sit anywhere and the int masks
    can be gone or moved: `Spacer` became `(Composer, Modifier)V`, and `LaunchedEffect`
    `(Object, Composer, Object)V`. The Composer is
    therefore the one parameter whose type is in `types`, wherever it is; the trailing int count
    (int masks right after it) is 0 when R8 moved or removed them. Methods with two or more
    Composer-typed parameters are not composables (runtime internals) and return None.
    """
    if em.get_code() is None:
        return None
    ps = parse_params(em.get_descriptor())
    at = [i for i, p in enumerate(ps) if p in types]
    if len(at) != 1:
        return None
    k = at[0]
    n = 0
    while k + 1 + n < len(ps) and ps[k + 1 + n] == 'I':
        n += 1
    return k, param_registers(em)[k], n


def _strip_probes(ins: list) -> list:
    """Drop coverage probes: a `boolean[]` fetched by a static call (`check-cast [Z`) and `aput-boolean`
    writes into it, with their const indexes/values (JaCoCo-instrumented debug builds: nowinandroid)."""
    arrays = {registers(x)[0] for x in ins if x.get_name() == 'check-cast' and x.get_output().endswith('[Z')}
    if not arrays:
        return ins
    out, pending = [], []
    for k, x in enumerate(ins):
        op = x.get_name()
        nxt = ins[k + 1] if k + 1 < len(ins) else None
        if op == 'check-cast' and registers(x)[0] in arrays:
            continue
        if op == 'aput-boolean' and registers(x)[1:2] and registers(x)[1] in arrays:
            pending = []                                   # the consts before it were the probe's index/value
            continue
        if op.startswith('move-result') and registers(x)[0] in arrays:
            out.pop()                                      # the static call that fetched the probe array
            continue
        if op.startswith('const'):
            pending.append(x)
            continue
        out += pending + [x]
        pending = []
    return out + pending


def pass_through(em: EncodedMethod) -> MethodRef | None:
    """The target if the method only hands all its params, unchanged and in order, to one invoke.

    Shape: `invoke-* <every param register>` [`move-result*`] `return*` (synthetic forwarders and
    accessors; a real body null-checks, computes masks or passes other args).
    """
    code = em.get_code()
    if code is None:
        return None
    ins = _strip_probes(list(em.get_instructions()))
    if not 2 <= len(ins) <= 3 or not ins[0].get_name().startswith('invoke') or not ins[-1].get_name().startswith('return'):
        return None
    params = list(range(code.get_registers_size() - code.get_ins_size(), code.get_registers_size()))
    if registers(ins[0]) != params:
        return None
    if len(ins) == 3:
        if not ins[1].get_name().startswith('move-result') or registers(ins[1]) != registers(ins[2]):
            return None
    elif ins[-1].get_name() != 'return-void':
        return None
    return method_ref(ins[0])


@dataclass
class MethodScan:
    masks: int = 0                                                  # and-int* on a value derived from a trailing int
    forwards: list[tuple[int, MethodRef]] = field(default_factory=list)   # invokes that get the Composer as an argument
    casts: list[tuple[int, int, str]] = field(default_factory=list)       # (index, register, type) check-cast into `types`
    allocs: list[tuple[int, str]] = field(default_factory=list)          # (index, type) new-instance
    statics: list[tuple[int, MethodRef]] = field(default_factory=list)   # (index, target) invoke-static
    size: int = 0                                                   # instruction count


_NO_DEST = ('if-', 'iput', 'sput', 'aput', 'return', 'throw', 'fill-', 'monitor', 'goto', 'switch',
            'packed-switch', 'sparse-switch', 'nop', 'check-cast')
_ARITH = ('and-int', 'or-int', 'xor-int', 'shl-int', 'shr-int', 'ushr-int')


def _type_operand(ins) -> str | None:
    for op in ins.get_operands():
        if isinstance(op[0], int) and len(op) == 3 and str(op[2]).startswith(('L', '[')):
            return op[2]
    return None


def scan(em: EncodedMethod, composer_reg: int | None, trailing_regs: set[int], types: set[str]) -> MethodScan:
    """One linear pass: Composer aliases (incl. check-cast into T), mask taint, allocations, static calls.

    Shallow on purpose (no CFG): aliases follow move*, masks follow move* and
    int arithmetic, any other write clears what we knew about its target.
    """
    out = MethodScan()
    if em.get_code() is None:
        return out
    comp = {composer_reg} if composer_reg is not None else set()
    mask = set(trailing_regs)
    returns_t = False            # the previous invoke returns a Composer (restart_open reassigns it)
    for idx, ins in enumerate(em.get_instructions()):
        out.size += 1
        op = ins.get_name()
        regs = registers(ins)
        if op.startswith('invoke'):
            ref = method_ref(ins)
            if ref is None:
                continue
            returns_t = ref.proto[ref.proto.index(')') + 1:] in types
            args = regs if op.startswith('invoke-static') else regs[1:]
            if comp & set(args):
                out.forwards.append((idx, ref))
            if op.startswith('invoke-static'):
                out.statics.append((idx, ref))
            continue
        if op == 'check-cast':
            t = _type_operand(ins)
            if t in types:
                out.casts.append((idx, regs[0], t))
                comp.add(regs[0])
            continue
        if op == 'new-instance':
            out.allocs.append((idx, _type_operand(ins)))
        if op.startswith('and-int') and len(regs) > 1 and mask & set(regs[1:]):
            out.masks += 1
        if not regs or op.startswith(_NO_DEST):
            continue
        dst, srcs = regs[0], set(regs[1:])
        if op.startswith(_ARITH) and op.endswith('/2addr'):
            srcs.add(dst)
        was_comp, was_mask = bool(comp & srcs), bool(mask & srcs)
        comp.discard(dst)
        mask.discard(dst)
        if op.startswith('move') and not op.startswith('move-result') and was_comp \
                or op == 'move-result-object' and returns_t:
            comp.add(dst)
        if (op.startswith('move') and not op.startswith('move-result') or op.startswith(_ARITH)) and was_mask:
            mask.add(dst)
    return out
