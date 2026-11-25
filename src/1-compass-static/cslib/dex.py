# Vendored from playground/dex-graph-route-frida/dgr/dex.py (+ Dex.from_analysis)
"""DEX access for navigation detection: instructions with pcs, a linear register tracker and
switch decoding (R8 merges classes and dispatches with a switch on a class-id field)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from androguard.misc import AnalyzeAPK
from loguru import logger

logger.remove()

INVOKE_RE = re.compile(r"(L[^;]+;)->([^(]+)(\(.*)$")


def sig_of(em) -> str:
    return f"{em.get_class_name()}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"


def params_of(desc: str) -> list[str]:
    """'(Ljava/lang/String;IZ)V' -> ['Ljava/lang/String;', 'I', 'Z']"""
    body = desc[1:desc.index(")")]
    out, i = [], 0
    while i < len(body):
        j = i
        while body[j] == "[":
            j += 1
        if body[j] == "L":
            j = body.index(";", j)
        out.append(body[i:j + 1])
        i = j + 1
    return out


@dataclass
class Ins:
    k: int            # instruction index (= ui-tree emit idx)
    pc: int           # code-unit offset (= R8 pc-encoded "line")
    op: str
    regs: list[str]
    arg: str          # last operand: string literal, type, field or method
    raw: object = field(repr=False, default=None)


@dataclass
class Method:
    sig: str
    cls: str
    name: str
    desc: str
    ins: list[Ins]
    nregs: int
    nins: int

    def callee(self, i: Ins) -> str | None:
        return i.arg if i.op.startswith("invoke") else None


def _parse(em) -> Method | None:
    code = em.get_code()
    if not code:
        return None
    out, pc = [], 0
    for k, i in enumerate(code.get_bc().get_instructions()):
        op = i.get_name()
        o = i.get_output()
        parts = [p.strip() for p in o.split(",")] if o else []
        regs = [p for p in parts if re.fullmatch(r"[vp]\d+", p)]
        if "..." in o:                                   # invoke/range v0 ... v6
            m = re.match(r"\s*v(\d+)\s*\.\.\.\s*v(\d+)", o)
            if m:
                regs = [f"v{x}" for x in range(int(m.group(1)), int(m.group(2)) + 1)]
        arg = o
        if op.startswith("invoke"):
            m = re.search(r"(L[^;]+;->[^(]+\([^)]*\)\S+)", o)
            arg = m.group(1).replace(" ", "") if m else o
            if not m:                                    # 1-compass-static: invoke-custom / -polymorphic
                op = "x-" + op                           # (no Class->method target): not a plain call
        elif op.startswith("const-string"):
            arg = o.split(", ", 1)[1] if ", " in o else o
            arg = arg[1:-1] if arg.startswith('"') else arg
        elif op in ("new-instance", "const-class", "check-cast"):
            arg = o.split(", ")[-1].strip()
        elif op.startswith(("sget", "sput", "iget", "iput")):
            arg = o.split(", ")[-1].strip()
        elif op.startswith("const"):
            arg = o.split(", ")[-1].strip()
        out.append(Ins(k, pc, op, regs, arg, i))
        pc += i.get_length() // 2
    return Method(sig_of(em), em.get_class_name(), em.get_name(),
                  em.get_descriptor().replace(" ", ""), out,
                  code.get_registers_size(), code.get_ins_size())


class Dex:
    @classmethod
    def from_analysis(cls, apk, dx) -> "Dex":
        """Reuse an androguard (APK, Analysis) pair already loaded (1-compass-static: one load per APK)."""
        self = cls.__new__(cls)
        self.apk, self.dx = apk, dx
        self._init_index()
        return self

    def __init__(self, apk_path: str):
        self.apk, _, self.dx = AnalyzeAPK(apk_path)
        self._init_index()

    def _init_index(self) -> None:
        self._cache: dict[str, Method | None] = {}
        self.by_class: dict[str, list] = {}
        for m in self.dx.get_methods():
            if m.is_external():
                continue
            em = m.get_method()
            self.by_class.setdefault(em.get_class_name(), []).append(em)

    def methods(self, cls: str | None = None):
        ems = self.by_class.get(cls, []) if cls else [e for v in self.by_class.values() for e in v]
        for em in ems:
            m = self.get(sig_of(em), em)
            if m:
                yield m

    def get(self, sig: str, em=None) -> Method | None:
        if sig not in self._cache:
            if em is None:
                cls = sig.split("->")[0]
                em = next((e for e in self.by_class.get(cls, []) if sig_of(e) == sig), None)
            self._cache[sig] = _parse(em) if em is not None else None
        return self._cache[sig]

    def class_info(self, cls: str):
        ca = self.dx.get_class_analysis(cls)
        return ca.get_vm_class() if ca and not ca.is_external() else None


# ---------------------------------------------------------------- register tracking
def param_regs(m: Method) -> dict[str, int]:
    """Register -> parameter index (receiver excluded) at method entry."""
    ps = params_of(m.desc)
    size = sum(2 if p in ("J", "D") else 1 for p in ps)
    slot = m.nregs - m.nins + (0 if m.nins == size else 1)
    out = {}
    for k, p in enumerate(ps):
        out[f"v{slot}"] = k
        slot += 2 if p in ("J", "D") else 1
    return out


def track(m: Method, params: bool = False):
    """Register values before each instruction: ('const', int) | ('str', s) | ('class', t) |
    ('new', cls, ctor_args) | ('sget', field) | ('result', callee) | ('array', type, elems) | None.
    With `params`, parameter registers start as ('param', index) (receiver excluded).

    Control flow is approximated: in a method that dispatches on its class id (R8 merged
    class), an instruction sees the shared prefix before the switch plus its own case only."""
    seed = {r: ("param", k) for r, k in param_regs(m).items()} if params else None
    disp = class_id_dispatch(m)
    if not disp:
        return _track_linear(m, m.ins, seed)
    first = min(r[0] for r in disp[1].values())
    prefix = [i for i in m.ins if i.pc < first]
    per_region = {}
    for region in set(disp[1].values()):
        seq = prefix + [i for i in m.ins if region[0] <= i.pc < region[1]]
        per_region[region] = _track_linear(m, seq, seed)
    whole = _track_linear(m, m.ins, seed)

    def value_at(k: int, reg: str):
        pc = m.ins[k].pc
        for region, f in per_region.items():
            if region[0] <= pc < region[1]:
                return f(k, reg)
        return whole(k, reg)
    return value_at


def _track_linear(m: Method, seq: list[Ins], seed: dict | None = None):
    vals: dict[str, tuple] = dict(seed or {})
    pending_new: dict[str, tuple] = {}
    last_invoke, last_args = None, []
    last_array = None                                          # filled-new-array result (Navigation 3 back stacks)
    snap: dict[int, dict] = {}
    for i in seq:
        snap[i.k] = dict(vals)
        op = i.op
        if op.startswith("const-string"):
            vals[i.regs[0]] = ("str", i.arg)
        elif op.startswith("const") and not op.startswith("const-class") and i.regs:
            try:
                vals[i.regs[0]] = ("const", int(i.arg, 0))
            except ValueError:
                vals.pop(i.regs[0], None)
        elif op == "const-class":
            vals[i.regs[0]] = ("class", i.arg)
        elif op == "new-instance":
            vals[i.regs[0]] = ("new", i.arg, None)
        elif op.startswith("sget-object"):
            vals[i.regs[0]] = ("sget", i.arg)
        elif op == "sget" and i.regs and "/R$" in i.arg:      # 1-compass-static: non-final R.string.x
            vals[i.regs[0]] = ("sget", i.arg)
        elif op.startswith(("move-object", "move/", "move ")) and len(i.regs) == 2:
            if i.regs[1] in vals:
                vals[i.regs[0]] = vals[i.regs[1]]
            else:
                vals.pop(i.regs[0], None)
        elif op == "check-cast":
            pass
        # arrays (vararg calls: rememberNavBackStack(Home), mutableStateListOf(Home), listOf(a, b))
        elif op == "new-array" and i.regs:
            vals[i.regs[0]] = ("array", i.arg, ())
        elif op.startswith("aput") and len(i.regs) >= 2:
            arr = vals.get(i.regs[1])
            if arr and arr[0] == "array":
                vals[i.regs[1]] = ("array", arr[1], arr[2] + (vals.get(i.regs[0]),))
        elif op.startswith("filled-new-array"):
            last_array = ("array", i.arg, tuple(vals.get(r) for r in i.regs))
        elif op.startswith("invoke"):
            last_array = None
            last_invoke = i.arg
            last_args = [vals.get(r) for r in i.regs]          # 1-compass-static: kept for 'result'
            if op.startswith("invoke-direct") and "-><init>(" in i.arg and i.regs:
                r0 = i.regs[0]
                v = vals.get(r0)
                if v and v[0] == "new":
                    args = [vals.get(r) for r in i.regs[1:]]
                    vals[r0] = ("new", v[1], args)
                    # constructor arguments also flow into aliases of the same object
                    for r, vv in list(vals.items()):
                        if vv is v:
                            vals[r] = vals[r0]
        elif op.startswith("move-result"):
            vals[i.regs[0]] = last_array or ("result", last_invoke, last_args)
            last_array = None
        elif op.startswith(("iget", "aget", "sget")) and i.regs:
            vals.pop(i.regs[0], None)
    def value_at(k: int, reg: str):
        return snap.get(k, {}).get(reg)
    return value_at


# ---------------------------------------------------------------- switch decoding
def class_id_dispatch(m: Method) -> tuple[str, dict[int, tuple[int, int]]] | None:
    """If the method dispatches on an int/byte field of its own class (R8 class merging),
    return (field, {class_id: (start_pc, end_pc)}). The default branch gets id -1."""
    fld = reg = None
    for i in m.ins[:40]:
        if i.op.startswith("iget") and i.arg.startswith(m.cls + "->") and i.arg.endswith((" I", " B", " S")):
            fld, reg = i.arg, i.regs[0]
        if fld and i.op in ("packed-switch", "sparse-switch") and i.regs and i.regs[0] == reg:
            payload = _payload(m, i)
            if not payload:
                return None
            keys, targets = payload
            starts = {k: i.pc + t for k, t in zip(keys, targets)}
            nxt = m.ins[i.k + 1].pc if i.k + 1 < len(m.ins) else i.pc
            starts[-1] = nxt                                   # default / fall-through
            ordered = sorted(set(starts.values()))
            end_pc = m.ins[-1].pc + 1
            # payload pseudo-instructions sit at the end; do not let a region run into them
            for x in m.ins:
                if x.op in ("packed-switch-payload", "sparse-switch-payload", "nop") and x.pc > max(ordered):
                    end_pc = min(end_pc, x.pc)
            regions = {}
            for k, s in starts.items():
                later = [p for p in ordered if p > s]
                regions[k] = (s, later[0] if later else end_pc)
            return fld.split(" ")[0], regions
    return None


def _payload(m: Method, sw: Ins):
    target_pc = sw.pc + sw.raw.get_ref_off()
    for x in m.ins:
        if x.pc == target_pc:
            p = x.raw
            if x.op == "packed-switch-payload" or hasattr(p, "first_key"):
                keys = [p.first_key + j for j in range(len(p.targets))]
                return keys, list(p.targets)
            if x.op == "sparse-switch-payload" or hasattr(p, "keys"):
                return list(p.keys), list(p.targets)
    return None


def in_region(i: Ins, region: tuple[int, int] | None) -> bool:
    return region is None or region[0] <= i.pc < region[1]


def case_dispatch(m: Method):
    """v7.2: the selector an R8-merged method switches on, for hooking a merged destination / sink:
    ({"id_field": field} | {"id_param": index}, {case id: (start_pc, end_pc)}) or None.
    Instance merges switch on an int field of the own class (class_id_dispatch); static merges (merged
    composables, e.g. `Lca4;->c(Luq0;Liz1;I)V`) switch on an int parameter."""
    d = class_id_dispatch(m)
    if d:
        return {"id_field": d[0]}, d[1]
    preg = param_regs(m)
    ps = params_of(m.desc)
    for i in m.ins[:60]:
        if i.op in ("packed-switch", "sparse-switch") and i.regs and preg.get(i.regs[0]) is not None \
                and ps[preg[i.regs[0]]] in ("I", "B", "S"):
            payload = _payload(m, i)
            if not payload:
                return None
            keys, targets = payload
            starts = {k: i.pc + t for k, t in zip(keys, targets)}
            starts[-1] = m.ins[i.k + 1].pc if i.k + 1 < len(m.ins) else i.pc
            ordered = sorted(set(starts.values()))
            end_pc = m.ins[-1].pc + 1
            for x in m.ins:
                if x.op in ("packed-switch-payload", "sparse-switch-payload", "nop") and x.pc > max(ordered):
                    end_pc = min(end_pc, x.pc)
            regions = {k: (s, ([p for p in ordered if p > s] or [end_pc])[0]) for k, s in starts.items()}
            return {"id_param": preg[i.regs[0]]}, regions
    return None


def case_of(m: Method | None, pc_or_region) -> dict | None:
    """{class_id, id_field | id_param} of the case that holds a pc (int) or a pc region (start, end)."""
    if m is None or pc_or_region is None:
        return None
    d = case_dispatch(m)
    if not d:
        return None
    sel, regions = d
    pc = pc_or_region[0] if isinstance(pc_or_region, (tuple, list)) else pc_or_region
    hit = [k for k, (a, b) in regions.items() if a <= pc < b and k != -1] or \
          [k for k, (a, b) in regions.items() if a <= pc < b]
    if not hit:
        return None
    out = {"class_id": hit[0] if hit[0] != -1 else None, **sel,
           "case_region": list(regions[hit[0]]), "cases": len([k for k in regions if k != -1])}
    if hit[0] == -1:                      # the switch's default branch: any class id that no case lists
        out["case"] = "default"
        out["excluded_class_ids"] = sorted(k for k in regions if k != -1)
    return out
