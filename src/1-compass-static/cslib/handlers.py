# Vendored from ../ui-handlers/ui_handlers.py (Analyzer, Mapping, annotate); CLI removed,
# Dex.from_analysis added so the APK is loaded once. 1-compass-static: D8 synthetic-lambda bridges.
"""ui-handlers: click and text-input lambdas of a screen, from ui-screen-tree output + its APK.

Standalone (androguard only; nothing outside this folder is imported).

For every widget / composable call in a `*.screen-tree.json` (node id `method#instruction`):
  1. read the call instruction in the DEX; for each argument whose declared parameter type is a
     functional interface (one abstract method, looked up in the DEX, so obfuscated
     kotlin.jvm.functions.FunctionN work), take its arity: 0 = action, 1 = value callback.
     Arity >= 2 (composable content lambdas) is ignored;
  2. role from the receiving widget: Button / IconButton / Card / ... `onClick` (first Function0);
     TextField / BasicTextField `onValueChange` (the Function1 right after the String / value
     parameter) = text input; Checkbox / Switch / ... = toggle; other Function0 = action;
  3. origin: the argument is traced back through `param:N` hops (the enclosing composable's
     caller, via the tree) and captured lambda fields (the constructor that filled the field),
     to the `new-instance` that created the lambda (class + R8 class id);
  4. body: the lambda class's implementation of the interface method, restricted to its class-id
     case (R8 merged lambdas), and the calls it makes.

Two outputs per screen:
  <stem>.handlers.json         obfuscated names only (mapping never read; `original` fields of the
                               screen tree are ignored)
  <stem>.handlers.mapped.json  same + original names from -mapping.txt (widgets, composables in the
                               chain, the lambda itself and the calls in its body; pc-based retrace
                               inside merged lambdas). Written only with --mapping.

usage: python ui_handlers.py <screen-tree.json> --apk <app.apk> [--mapping mapping.txt]
                             [--app-prefix PKG ...] [--out-dir output]
"""
from __future__ import annotations

import argparse
import collections
import copy
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from androguard.misc import AnalyzeAPK
from loguru import logger

logger.remove()

CLICK_WIDGETS = ("Button", "IconButton", "TextButton", "OutlinedButton", "ElevatedButton", "FilledTonalButton",
                 "FloatingActionButton", "ExtendedFloatingActionButton", "Card", "ElevatedCard", "OutlinedCard",
                 "Surface", "ListItem", "NavigationBarItem", "NavigationRailItem", "Tab", "LeadingIconTab",
                 "FilterChip", "AssistChip", "SuggestionChip", "InputChip", "DropdownMenuItem", "Clickable",
                 "clickable", "combinedClickable", "selectable", "toggleable")
TEXT_WIDGETS = ("TextField", "OutlinedTextField", "BasicTextField", "SecureTextField", "OutlinedSecureTextField")
TOGGLE_WIDGETS = ("Checkbox", "TriStateCheckbox", "Switch", "RadioButton", "Slider", "RangeSlider", "SegmentedButton")
UNIT_KINDS = ("screen", "composable", "lambda")


# ------------------------------------------------------------------ DEX
@dataclass
class Ins:
    k: int
    pc: int
    op: str
    regs: list[str]
    arg: str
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
    static: bool


def sig_of(em) -> str:
    return f"{em.get_class_name()}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"


def params_of(desc: str) -> list[str]:
    body = desc[desc.index("(") + 1:desc.index(")")]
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


class Dex:
    @classmethod
    def from_analysis(cls, apk, dx, by_class) -> "Dex":
        """Reuse an androguard analysis already loaded by dgr.dex.Dex (one APK load per run)."""
        self = cls.__new__(cls)
        self.apk, self.dx = apk, dx
        self.by_class = collections.defaultdict(list, {k: list(v) for k, v in by_class.items()})
        self._cache, self._fi = {}, {}
        return self

    def __init__(self, apk: str):
        self.apk, _, self.dx = AnalyzeAPK(apk)
        self.by_class: dict[str, list] = collections.defaultdict(list)
        for m in self.dx.get_methods():
            if not m.is_external():
                em = m.get_method()
                self.by_class[em.get_class_name()].append(em)
        self._cache: dict[str, Method | None] = {}
        self._fi: dict[str, tuple | None] = {}

    def get(self, sig: str) -> Method | None:
        if sig not in self._cache:
            cls = sig.split("->")[0]
            em = next((e for e in self.by_class.get(cls, []) if sig_of(e) == sig), None)
            self._cache[sig] = self._parse(em) if em is not None else None
        return self._cache[sig]

    def bridges(self) -> dict[str, list]:
        """1-compass-static (non-minified builds): D8 desugars a Kotlin lambda into a synthetic class
        `X$$ExternalSyntheticLambdaN` whose interface method only forwards its captured fields to a static
        method, often through a `$r8$lambda$...` trampoline, down to the real body `X.foo$lambda$N(...)`
        (the ui-tree node). -> {static sig: [(synthetic class, its invoke Method, k of the invoke-static,
        pmap)]}, pmap = {param index of that static -> argument index at the synthetic's invoke-static}.
        Entries exist for the trampoline and for every static it forwards to. R8 merges all of it."""
        if getattr(self, "_bridges", None) is None:
            out = collections.defaultdict(list)
            for cls, ems in self.by_class.items():
                if "$$ExternalSyntheticLambda" not in cls and "$$Lambda" not in cls:
                    continue
                for em in ems:
                    if em.get_name() in ("<init>", "<clinit>"):
                        continue
                    m = self.get(sig_of(em))
                    for i in (m.ins if m else []):
                        if not i.op.startswith("invoke-static"):
                            continue
                        n = len(params_of(i.arg[i.arg.index("("):]))
                        sig, pmap = i.arg, {q: q for q in range(n)}
                        for _ in range(4):
                            out[sig].append((cls, m, i.k, pmap))
                            nxt = self._trampoline(sig)
                            if nxt is None:
                                break
                            sig, inner = nxt
                            pmap = {q: pmap[p] for q, p in inner.items() if p in pmap}
            self._bridges = dict(out)
        return self._bridges

    def _trampoline(self, sig: str):
        """A static method that only calls one other static method with its own params (+ return):
        -> (callee sig, {callee param index -> own param index}); else None."""
        m = self.get(sig)
        if m is None or not m.static:
            return None
        inv = [i for i in m.ins if i.op.startswith("invoke")]
        if len(inv) != 1 or not inv[0].op.startswith("invoke-static") or len(m.ins) > 6:
            return None
        i = inv[0]
        first = m.nregs - m.nins
        own, acc = {}, 0
        for k, t in enumerate(params_of(m.desc)):
            own[f"v{first + acc}"] = k
            own[f"p{acc}"] = k
            acc += 2 if t in ("J", "D") else 1
        regs, out, j = list(i.regs), {}, 0
        for q, t in enumerate(params_of(i.arg[i.arg.index("("):])):
            if j < len(regs) and regs[j] in own:
                out[q] = own[regs[j]]
            j += 2 if t in ("J", "D") else 1
        return i.arg, out

    def methods(self, cls: str):
        for em in self.by_class.get(cls, []):
            m = self.get(sig_of(em))
            if m:
                yield m

    @staticmethod
    def _parse(em) -> Method | None:
        code = em.get_code()
        if not code:
            return None
        out, pc = [], 0
        for k, i in enumerate(code.get_bc().get_instructions()):
            op, o = i.get_name(), i.get_output()
            parts = [p.strip() for p in o.split(",")] if o else []
            regs = [p for p in parts if re.fullmatch(r"[vp]\d+", p)]
            m = re.match(r"\s*v(\d+)\s*\.\.\.\s*v(\d+)", o or "")
            if m:
                regs = [f"v{x}" for x in range(int(m.group(1)), int(m.group(2)) + 1)]
            arg = o
            if op.startswith("invoke"):
                mm = re.search(r"(L[^;]+;->[^(]+\([^)]*\)\S+)", o)
                arg = mm.group(1).replace(" ", "") if mm else o
            elif op.startswith(("new-instance", "check-cast", "const-class", "sget", "sput", "iget", "iput", "const")):
                arg = o.split(", ")[-1].strip()
            out.append(Ins(k, pc, op, regs, arg, i))
            pc += i.get_length() // 2
        return Method(sig_of(em), em.get_class_name(), em.get_name(), em.get_descriptor().replace(" ", ""), out,
                      code.get_registers_size(), code.get_ins_size(), "static" in em.get_access_flags_string())

    def functional(self, t: str) -> tuple[int, str] | None:
        """(arity, abstract method name+desc) if t is a functional interface."""
        if t in self._fi:
            return self._fi[t]
        res = None
        m = re.fullmatch(r"Lkotlin/jvm/functions/Function(\d+);", t)
        if m:
            n = int(m.group(1))
            res = (n, "invoke(" + "Ljava/lang/Object;" * n + ")Ljava/lang/Object;")
        elif t == "Ljava/lang/Runnable;":
            res = (0, "run()V")
        else:
            ca = self.dx.get_class_analysis(t)
            vm = ca.get_vm_class() if ca and not ca.is_external() else None
            if vm is not None and "interface" in vm.get_access_flags_string():
                ab = [em for em in vm.get_methods() if "abstract" in em.get_access_flags_string()]
                if len(ab) == 1:
                    d = ab[0].get_descriptor().replace(" ", "")
                    res = (len(params_of(d)), ab[0].get_name() + d)
        self._fi[t] = res
        return res


def class_id_dispatch(m: Method):
    """R8 class merging: (id field, {class_id: (start_pc, end_pc)}), default id -1."""
    fld = reg = None
    for i in m.ins[:40]:
        if i.op.startswith("iget") and i.arg.startswith(m.cls + "->") and i.arg.endswith((" I", " B", " S")):
            fld, reg = i.arg, i.regs[0]
        if fld and i.op in ("packed-switch", "sparse-switch") and i.regs and i.regs[0] == reg:
            tgt = i.pc + i.raw.get_ref_off()
            p = next((x.raw for x in m.ins if x.pc == tgt), None)
            if p is None:
                return None
            keys = list(p.keys) if hasattr(p, "keys") else [p.first_key + j for j in range(len(p.targets))]
            starts = {k: i.pc + t for k, t in zip(keys, p.targets)}
            starts[-1] = m.ins[i.k + 1].pc if i.k + 1 < len(m.ins) else i.pc
            ordered = sorted(set(starts.values()))
            end = min([x.pc for x in m.ins if x.op.endswith("-payload") and x.pc > max(ordered)] or [m.ins[-1].pc + 1])
            return fld.split(" ")[0], {k: (s, next((q for q in ordered if q > s), end)) for k, s in starts.items()}
    return None


# ------------------------------------------------------------------ value tracing
class Values:
    """Where does an argument register's value come from (linear backward search)."""

    def __init__(self, dex: Dex):
        self.dex = dex

    @staticmethod
    def _norm(m: Method, r: str) -> str:
        return f"v{m.nregs - m.nins + int(r[1:])}" if r.startswith("p") else r

    def param_index(self, m: Method, reg: str):
        """-1 = this; None = not a parameter register."""
        first = m.nregs - m.nins
        n = int(self._norm(m, reg)[1:]) - first
        if n < 0:
            return None
        if not m.static:
            if n == 0:
                return -1
            n -= 1
        pos, acc = 0, 0
        for t in params_of(m.desc):
            if acc == n:
                return pos
            acc += 2 if t in ("J", "D") else 1
            pos += 1
        return None

    # -- control flow (reaching definitions)
    def _preds(self, m: Method):
        if not hasattr(self, "_pc"):
            self._pc = {}
        if m.sig not in self._pc:
            by_pc = {i.pc: n for n, i in enumerate(m.ins)}
            preds = [[] for _ in m.ins]
            for n, i in enumerate(m.ins):
                op, succ = i.op, []
                if op.endswith("-payload") or op.startswith("return") or op == "throw":
                    succ = []
                elif op.startswith("goto"):
                    succ = [by_pc.get(i.pc + i.raw.get_ref_off())]
                elif op.startswith("if-"):
                    succ = [n + 1, by_pc.get(i.pc + i.raw.get_ref_off())]
                elif op in ("packed-switch", "sparse-switch"):
                    tgt = i.pc + i.raw.get_ref_off()
                    p = next((x.raw for x in m.ins if x.pc == tgt), None)
                    succ = [n + 1] + [by_pc.get(i.pc + t) for t in (getattr(p, "targets", []) or [])]
                else:
                    succ = [n + 1]
                for s_ in succ:
                    if s_ is not None and s_ < len(m.ins):
                        preds[s_].append(n)
            self._pc[m.sig] = preds
        return self._pc[m.sig]

    def _writes(self, m: Method, i: Ins, r: str) -> bool:
        if not i.regs or self._norm(m, i.regs[0]) != r:
            return False
        return not i.op.startswith(("invoke", "if-", "iput", "sput", "aput", "return", "throw", "check-cast",
                                    "monitor", "fill-array", "packed-switch", "sparse-switch", "goto"))

    def _defs(self, m: Method, k: int, r: str) -> list:
        """Definitions of r reaching instruction k on any path; None = method entry."""
        preds = self._preds(m)
        out, seen, todo = set(), set(), list(preds[k])
        if not todo:
            return [None]
        while todo:
            j = todo.pop()
            if j in seen:
                continue
            seen.add(j)
            if self._writes(m, m.ins[j], r):
                out.add(j)
                continue
            if not preds[j]:
                out.add(None)
            todo += preds[j]
        return sorted(out, key=lambda x: -1 if x is None else x)

    PRIORITY = ("new", "singleton", "captured", "param", "field", "this", "result", "const", "other")

    def origin(self, m: Method, k: int, reg: str, depth=0, _seen=None):
        """('new', cls, class_id, k) | ('singleton', field) | ('param', idx) | ('captured', field)
        | ('field', f) | ('result', callee) | ('const', v) | ('other', op).
        All reaching definitions are evaluated; a real value beats a `null` default."""
        if depth > 12:
            return ("other", "depth")
        _seen = _seen or set()
        r = self._norm(m, reg)
        found = []
        for j in self._defs(m, k, r):
            if (j, r) in _seen:
                continue
            _seen.add((j, r))
            found.append(self._origin_of_def(m, j, reg, depth, _seen))
        if not found:
            return ("other", "loop")
        real = [o for o in found if not (o[0] == "const" and o[1] in ("0", "0x0"))] or found
        return min(real, key=lambda o: self.PRIORITY.index(o[0]) if o[0] in self.PRIORITY else 99)

    def _origin_of_def(self, m: Method, j, reg: str, depth: int, _seen):
        if j is None:
            p = self.param_index(m, reg)
            return ("this",) if p == -1 else ("param", p) if p is not None else ("other", "undefined")
        i = m.ins[j]
        op = i.op
        if op == "new-instance":
            return ("new", i.arg, self._class_id(m, j, self._norm(m, reg)), j)
        if op.startswith("move-result"):
            return ("result", m.ins[j - 1].arg if j else "?")
        if op.startswith("move") and len(i.regs) == 2:
            return self.origin(m, j, i.regs[1], depth + 1, _seen)
        if op.startswith("sget-object"):
            return ("singleton", i.arg.split(" ")[0])
        if op.startswith("iget"):
            own = self.origin(m, j, i.regs[1], depth + 1, _seen) if len(i.regs) > 1 else None
            if own and own[0] == "this":                    # this.f, also through a copy of `this`
                return ("captured", i.arg.split(" ")[0])
            return ("field", i.arg.split(" ")[0])
        if op.startswith("const"):
            return ("const", i.arg)
        return ("other", op)

    def ctor_call(self, m: Method, new_k: int, r: str):
        for j in range(new_k + 1, min(len(m.ins), new_k + 60)):
            i = m.ins[j]
            if i.op.startswith("invoke-direct") and "-><init>(" in i.arg and i.regs and self._norm(m, i.regs[0]) == r:
                return i
        return None

    def dispatch_field(self, cls: str):
        """The R8 class-id field of a merged lambda class (the field its methods switch on)."""
        if not hasattr(self, "_disp"):
            self._disp = {}
        if cls not in self._disp:
            self._disp[cls] = next((d[0] for x in self.dex.methods(cls) if (d := class_id_dispatch(x))), None)
        return self._disp[cls]

    def _class_id(self, m: Method, new_k: int, r: str):
        """Class id = the constructor argument stored into the dispatch field (a function reference's
        first int is its arity, so 'the first int' is not enough)."""
        i = self.ctor_call(m, new_k, r)
        if i is None:
            return None
        cls = i.arg.split("->")[0]
        fld = self.dispatch_field(cls)
        regs = Analyzer._arg_regs(i)
        ps = params_of("(" + i.arg.split("(", 1)[1])
        cands = list(self.ctor_arg_for_field(cls, fld).items()) if fld else []
        pos = next((p for sig, p in cands if sig == i.arg), None)
        order = [pos] if pos is not None else [p for p, t in enumerate(ps) if t == "I"][-1:]
        for p in order:
            if p + 1 < len(regs):
                o = self.origin(m, i.k, regs[p + 1])
                if o[0] == "const":
                    try:
                        return int(o[1], 0)
                    except ValueError:
                        pass
        return None

    def ctor_strings(self, m: Method, new_k: int, r: str) -> list[str]:
        """String constants handed to the constructor: a function reference (`vm::onEmailChanged`)
        keeps its target's name and JVM signature here, even after R8."""
        i = self.ctor_call(m, new_k, r)
        if i is None:
            return []
        out = []
        for reg in i.regs[1:]:
            for j in range(i.k - 1, max(-1, i.k - 40), -1):
                x = m.ins[j]
                if x.regs and self._norm(m, x.regs[0]) == self._norm(m, reg) and not x.op.startswith(("invoke", "if-")):
                    if x.op.startswith("const-string"):
                        out.append(x.arg.strip('"'))
                    break
        return out

    def field_type(self, fld: str) -> str | None:
        """Declared type of `Lcls;->name` (from an iput/iget of it in its class)."""
        cls = fld.split("->")[0]
        for m in self.dex.methods(cls):
            for i in m.ins:
                if i.op.startswith(("iput", "iget")) and i.arg.split(" ")[0] == fld and " " in i.arg:
                    return i.arg.split(" ")[1]
        return None

    def singleton(self, fld: str):
        """Static field holding a (non-capturing, R8-merged) lambda: (class, class id) stored by
        its owner's <clinit>."""
        owner = fld.split("->")[0]
        for m in self.dex.methods(owner):
            if m.name != "<clinit>":
                continue
            for i in m.ins:
                if i.op.startswith("sput-object") and i.arg.split(" ")[0] == fld and i.regs:
                    o = self.origin(m, i.k, i.regs[0])
                    if o[0] == "new":
                        return o[1], o[2]
        return None

    def ctor_arg_for_field(self, cls: str, fld: str):
        """{ctor sig: param index} of constructors that store their parameter into fld."""
        out = {}
        for m in self.dex.methods(cls):
            if m.name != "<init>":
                continue
            for i in m.ins:
                if i.op.startswith("iput") and i.arg.split(" ")[0] == fld and i.regs:
                    p = self.param_index(m, i.regs[0])
                    if p is not None and p >= 0:
                        out[m.sig] = p
        return out


# ------------------------------------------------------------------ mapping (optional)
class Mapping:
    """R8 mapping.txt, parsed only for the classes asked for. Method ranges are pc+1 encoded."""

    def __init__(self, path: str, want: set[str], app_prefixes: list[str]):
        want_dots = {w[1:-1].replace("/", ".") for w in want}
        self.cls: dict[str, str] = {}
        self.meth: dict[str, dict[str, list]] = collections.defaultdict(lambda: collections.defaultdict(list))
        self.fields: dict[str, str] = {}
        self.prefixes = app_prefixes
        cur = None
        for line in open(path, encoding="utf-8", errors="replace"):
            if line.startswith("#"):
                continue
            if not line.startswith(" "):
                if "->" in line and line.rstrip().endswith(":"):
                    orig, obf = (x.strip() for x in line.rstrip()[:-1].split("->"))
                    cur = (orig, obf) if obf in want_dots else None
                    if cur:
                        self.cls[obf] = orig
                continue
            if cur is None or "->" not in line:
                continue
            left, obf = line.strip().rsplit("->", 1)
            obf = obf.strip()
            if "(" not in left:
                self.fields[f"{cur[1]}.{obf}"] = f"{cur[0].rsplit('.', 1)[-1]}.{left.split()[-1]}"
                continue
            m = re.match(r"(?:(\d+):(\d+):)?(\S+)\s+([^\s(]+)\(", left)
            if not m:
                continue
            a, b, _, name = m.groups()
            q = name if "." in name else f"{cur[0]}.{name}"
            args = left[left.index("(") + 1:left.index(")")]
            nargs = len([x for x in args.split(",") if x.strip()])
            rows = self.meth[cur[1]][obf]
            key = (obf, a, b)
            if rows and a is not None and getattr(self, "_last", None) == (cur[1], key):
                rows[-1] = rows[-1][:4] + (False,)            # same range continues: previous was inlined
            rows.append((int(a) if a else None, int(b) if b else None, q, nargs, True))
            self._last = (cur[1], key)

    @staticmethod
    def _dots(t: str) -> str:
        return t[1:-1].replace("/", ".")

    def is_app(self, q: str) -> bool:
        return any(q.startswith(p) for p in self.prefixes)

    def class_name(self, t: str) -> str | None:
        return self.cls.get(self._dots(t))

    def method(self, sig: str) -> str | None:
        cls, rest = sig.split("->")
        rows = self.meth.get(self._dots(cls), {}).get(rest.split("(")[0], [])
        n = len(params_of("(" + rest.split("(", 1)[1])) if "(" in rest else None
        same = [r for r in rows if n is None or r[3] in (n, n - 1)]   # instance methods: +this
        exact = [r for r in same if r[3] == n] or same
        # each inline stack ends with the OUTER frame (the method itself); inlined callees such as
        # getters or `fillMaxSize$default` come first in a stack and are skipped
        outer = [r for r in (exact or rows) if r[4]] or (exact or rows)
        freq = collections.Counter(r[2] for r in outer)
        if not freq:
            return None
        app = [q for q, _ in freq.most_common() if self.is_app(q)]
        return app[0] if app else freq.most_common(1)[0][0]

    def frames(self, sig: str, region) -> list[str]:
        """Original methods covering a pc region (inlined frames included), app frames first."""
        cls, rest = sig.split("->")
        rows = self.meth.get(self._dots(cls), {}).get(rest.split("(")[0], [])
        ranged = [r[2] for r in rows if r[0] is not None and region is not None and r[0] <= region[1] and r[1] >= region[0] + 1]
        out = ranged or [r[2] for r in rows if r[0] is None or region is None]
        out = list(dict.fromkeys(out))
        return [x for x in out if self.is_app(x)] + [x for x in out if not self.is_app(x)]

    def field(self, f: str) -> str | None:
        cls, name = f.split("->")
        return self.fields.get(f"{self._dots(cls)}.{name}")


# ------------------------------------------------------------------ tree
def collect(root: dict):
    """Parent links, enclosing unit per node."""
    parent, unit_of = {}, {}

    def visit(n, par, unit):
        parent[id(n)] = par
        unit_of[id(n)] = unit
        is_unit = n["kind"] in UNIT_KINDS and "#" not in n.get("id", "") and not n.get("unboundaried")
        for c in n.get("children", []):
            visit(c, n, n if is_unit else unit)

    visit(root, None, None)
    return parent, unit_of


def split_unit(uid: str):
    if "@" in uid and uid.rsplit("@", 1)[1].replace("-", "").isdigit():
        s, r = uid.rsplit("@", 1)
        a, b = r.split("-")
        return s, (int(a), int(b))
    return uid, None


def call_site(n: dict):
    for key in ("call_id", "id"):
        v = n.get(key) or ""
        if "#" in v and v.rsplit("#", 1)[1].isdigit():
            s, k = v.rsplit("#", 1)
            return s, int(k)
    return None


def short(sig: str) -> str:
    return sig.split("(")[0]


def label(n: dict) -> str:
    return n.get("label") or short(n.get("id", "?"))


def role_of(widget: str, params: list[str], pos: int, arity: int, first0: int | None, has_text=False,
            app_call=False) -> str:
    w = widget.split("-")[0]
    if arity == 0 and app_call and has_text:
        return "click" if pos == first0 else "action"   # R8-merged app button with a label
    if arity == 1 and (w in TEXT_WIDGETS or "TextField" in w):
        prev = params[pos - 1] if pos else ""
        if prev == "Ljava/lang/String;" or (pos == 1 and params[0] not in ("Z", "I")):
            return "text-input"
        return "other"
    if arity == 1 and any(w.startswith(t) for t in TOGGLE_WIDGETS):
        return "toggle"
    if arity == 0 and (w in CLICK_WIDGETS or w.endswith("Button") or "Chip" in w or "Card" in w):
        return "click" if pos == first0 else "action"
    if arity == 0 and (w in CLICK_WIDGETS or w[:1].isupper() and not w.startswith("L")):
        return "action"                                  # a named widget's other () -> Unit (onDismiss, back)
    return "callback"


# ------------------------------------------------------------------ analysis
def _pn(nodes: list[dict]) -> list[dict]:
    """(dex-graph-route) keep the path nodes' kind / label / text / call site in each row."""
    return [{k: x.get(k) for k in ("id", "kind", "label", "text", "text_res", "call_id", "unboundaried")
             if x.get(k) is not None} for x in nodes]


def _child_texts(n: dict, depth: int = 4) -> list[dict]:
    """v9: texts inside the widget's own content (Button { Text(stringResource(R.string.save)) }, Icon
    content descriptions): [{label, text, text_res}] in tree order, nearest first."""
    out, todo = [], [(c, 1) for c in n.get("children", [])]
    while todo and len(out) < 6:
        x, d = todo.pop(0)
        if x.get("text"):
            out.append({k: x.get(k) for k in ("label", "text", "text_res") if x.get(k) is not None})
        if d < depth:
            todo += [(c, d + 1) for c in x.get("children", [])]
    return out


class Analyzer:
    def __init__(self, dex: Dex, tree: dict):
        self.dex, self.tree, self.V = dex, tree, Values(dex)
        self.root = tree["tree"]
        self.parent, self.unit_of = collect(self.root)
        self.units = {}
        for n in self._walk(self.root):
            if n["kind"] in UNIT_KINDS and "#" not in n.get("id", "") and not n.get("unboundaried"):
                self.units.setdefault(n["id"], n)

    def _walk(self, n):
        yield n
        for c in n.get("children", []):
            yield from self._walk(c)

    def path(self, n: dict) -> list[dict]:
        out, x = [], n
        while x is not None:
            if x["kind"] in ("screen", "composable", "lambda", "widget") or x is n:
                out.append(x)
            x = self.parent.get(id(x))
        return out[::-1]

    def is_leaf_consumer(self, n: dict) -> bool:
        """Library widgets (named), and app calls whose body is not in the tree (unboundaried)."""
        if n["kind"] == "widget":
            return True
        callee = n.get("callee") or ""
        if n["kind"] == "composable" and n.get("in_lazy_item") and n.get("call_id"):
            return True                    # v12: an app composable inside a lazy list item (its onClick = the item's)
        return n["kind"] == "composable" and bool(n.get("unboundaried")) and "-><init>" not in callee

    def resolve(self, unit: dict | None, m: Method, k: int, reg: str, chain: list, depth=0):
        """Follow a value to the lambda that created it; chain collects pass-through hops."""
        o = self.V.origin(m, k, reg)
        if depth > 12:
            return o, chain, unit, m
        if o[0] == "param" and unit is not None and unit.get("kind") == "lambda" and m.static:
            fld = self.bridge_field(m.sig, o[1])
            if fld:
                o = ("captured", fld)
        if o[0] == "param" and unit is not None:
            chain.append({"composable": unit.get("id"), "label": label(unit), "param": o[1]})
            cs = call_site(unit)
            punit = self.unit_of.get(id(unit))
            if cs and punit is not None:
                pm = self.dex.get(cs[0])
                if pm and cs[1] < len(pm.ins):
                    ins = pm.ins[cs[1]]
                    if ins.op.startswith("invoke"):
                        off = 0 if ins.op.startswith("invoke-static") else 1
                        regs = self._arg_regs(ins)
                        idx = o[1] + off
                        if idx < len(regs):
                            return self.resolve(punit, pm, cs[1], regs[idx], chain, depth + 1)
            return o, chain, unit, m
        if o[0] == "captured" and unit is not None:
            fld = o[1]
            cls = fld.split("->")[0]
            chain.append({"lambda": unit.get("id"), "label": label(unit), "captured_field": fld})
            ctor_params = self.V.ctor_arg_for_field(cls, fld)
            cid = unit.get("class_id")
            for punit in self.creators(unit):
                psig, preg = split_unit(punit["id"])
                pm = self.dex.get(psig)
                for i in (pm.ins if pm and ctor_params else []):
                    if i.op.startswith("invoke-direct") and i.arg in ctor_params:
                        if preg and not (preg[0] <= i.pc < preg[1]):
                            continue
                        new = self.V.origin(pm, i.k, i.regs[0]) if i.regs else None
                        if cid is not None and new and new[0] == "new" and new[2] not in (None, cid):
                            continue
                        regs = self._arg_regs(i)
                        p = ctor_params[i.arg] + 1
                        if p < len(regs):
                            return self.resolve(punit, pm, i.k, regs[p], chain, depth + 1)
            return o, chain, unit, m
        return o, chain, unit, m

    def bridge_field(self, body_sig: str, idx: int) -> str | None:
        """Param `idx` of a static lambda body -> the captured field of the D8 synthetic lambda class
        that passes it (`iget f$k` in its invoke). None when it is a real lambda argument."""
        for _cls, bm, bk, pmap in self.dex.bridges().get(body_sig, []):
            a = pmap.get(idx)
            regs = self._arg_regs(bm.ins[bk])
            if a is not None and a < len(regs) and regs[a]:
                o = self.V.origin(bm, bk, regs[a])
                if o[0] == "captured":
                    return o[1]
        return None

    def _invoked_params(self, sm, depth: int = 0) -> set[int]:
        """Param indices of static method `sm` that it calls as a functional interface (`p.invoke()`),
        directly or through app static methods it passes them to (lambda bodies calling helpers)."""
        out = set()
        for j in sm.ins:
            if not j.op.startswith("invoke") or not j.regs:
                continue
            if j.op.startswith("invoke-interface"):
                fi = self.dex.functional(j.arg.split("->")[0])
                if fi and j.arg.split("->")[1] == fi[1]:
                    o = self.V.origin(sm, j.k, j.regs[0])
                    if o[0] == "param":
                        out.add(o[1])
            elif j.op.startswith("invoke-static") and depth < 2 and not j.arg.startswith(("Landroidx/", "Lkotlin")):
                cm = self.dex.get(j.arg)
                if cm is None or not cm.static:
                    continue
                regs = self._arg_regs(j)
                for q in self._invoked_params(cm, depth + 1):
                    if q < len(regs) and regs[q]:
                        o = self.V.origin(sm, j.k, regs[q])
                        if o[0] == "param":
                            out.add(o[1])
        return out

    def creators(self, lam: dict) -> list[dict]:
        """Units that may construct a lambda node. ui-screen-tree hangs a content lambda under the
        CALLEE of the call it is passed to, but it is built in the unit containing that call."""
        out, par = [], self.parent.get(id(lam))
        if par is not None and par.get("call_id") and self.unit_of.get(id(par)) is not None:
            out.append(self.unit_of[id(par)])
        if self.unit_of.get(id(lam)) is not None and self.unit_of[id(lam)] not in out:
            out.append(self.unit_of[id(lam)])
        return out

    def forwards(self, cls: str, cid, iface_method: str) -> list[str]:
        """Captured fields the lambda body just invokes (`onClick()` forwarding a parameter)."""
        body = self._body_method(cls, iface_method)
        if body is None:
            return []
        m, region = body[0], body[1](cid)
        out = []
        for i in m.ins:
            if region and not (region[0] <= i.pc < region[1]):
                continue
            if i.op.startswith("invoke-interface") and i.regs:
                fi = self.dex.functional(i.arg.split("->")[0])
                if fi and i.arg.split("->")[1] == fi[1]:
                    o = self.V.origin(m, i.k, i.regs[0])
                    if o[0] == "captured":
                        out.append(o[1])
        if not out and "$$ExternalSyntheticLambda" in cls:
            # D8 bridge: invoke() -> static [$r8$lambda trampoline ->] X.foo$lambda$N(f$0, ...): params
            # that body invokes, mapped back to the captured fields the bridge passes
            for i in m.ins:
                if not i.op.startswith("invoke-static"):
                    continue
                sig = i.arg
                for _ in range(4):
                    sm = self.dex.get(sig)
                    if sm is None:
                        break
                    for q in sorted(self._invoked_params(sm)):
                        fld = self.bridge_field(sm.sig, q)
                        if fld and fld.startswith(cls + "->") and fld not in out:
                            out.append(fld)
                    nxt = self.dex._trampoline(sig)
                    if out or nxt is None:
                        break
                    sig = nxt[0]
                break
        return out

    def follow_forward(self, unit, m: Method, new_k: int, cls: str, fld: str, chain: list):
        """Resolve a forwarded captured field at the lambda's construction site."""
        ctor_params = self.V.ctor_arg_for_field(cls, fld)
        r = m.ins[new_k].regs[0] if m.ins[new_k].regs else None
        for i in m.ins[new_k + 1:new_k + 60]:
            if i.op.startswith("invoke-direct") and i.arg in ctor_params and i.regs and i.regs[0] == r:
                regs = self._arg_regs(i)
                p = ctor_params[i.arg] + 1
                if p < len(regs):
                    chain.append({"forwarding_lambda": cls, "captured_field": fld})
                    return self.resolve(unit, m, i.k, regs[p], chain)
        return None

    @staticmethod
    def _arg_regs(ins: Ins) -> list[str]:
        """Registers per argument slot (wide types take two registers; keep the first)."""
        regs = list(ins.regs)
        ps = params_of("(" + ins.arg.split("(", 1)[1])
        out, j = [], 0
        if not ins.op.startswith("invoke-static"):
            out.append(regs[0] if regs else "")
            j = 1
        for t in ps:
            out.append(regs[j] if j < len(regs) else "")
            j += 2 if t in ("J", "D") else 1
        return out

    def _body_method(self, cls: str, iface_method: str):
        name = iface_method.split("(")[0]
        desc = iface_method[len(name):]
        m = next((x for x in self.dex.methods(cls) if x.name == name and x.desc == desc), None)
        if m is None:   # bridge with a different name: any method of the same arity
            m = next((x for x in self.dex.methods(cls) if x.name != "<init>"
                      and len(params_of(x.desc)) == len(params_of(desc))), None)
        if m is None:
            return None
        disp = class_id_dispatch(m)
        return m, (lambda cid: disp[1].get(cid if cid is not None else -1, disp[1].get(-1)) if disp else None)

    def lambda_body(self, cls: str, cid, iface_method: str):
        bm = self._body_method(cls, iface_method)
        if bm is None:
            return None
        m, region = bm[0], bm[1](cid)
        calls, fields = [], []
        for i in m.ins:
            if region and not (region[0] <= i.pc < region[1]):
                continue
            if i.op.startswith("invoke") and not i.arg.startswith(("Ljava/lang/", "Lkotlin/jvm/internal/")):
                calls.append(i.arg)
            elif i.op.startswith(("iget", "sget")) and not i.arg.startswith(m.cls + "->s "):
                fields.append(i.arg.split(" ")[0])
        return {"method": m.sig, "region": list(region) if region else None,
                "calls": list(dict.fromkeys(calls)), "fields_read": list(dict.fromkeys(fields))}

    def check_match(self) -> tuple[int, int]:
        """(call sites found in the APK, call sites in the tree): a low ratio means the screen tree
        was built from a different build of the app."""
        sites = [cs for n in self._walk(self.root) if (cs := call_site(n))]
        found = sum(1 for s, k in sites if (m := self.dex.get(s)) and k < len(m.ins))
        return found, len(sites)

    def run(self) -> list[dict]:
        rows, seen = [], set()
        for n in self._walk(self.root):
            if not self.is_leaf_consumer(n):
                continue
            cs = call_site(n)
            if not cs:
                continue
            m = self.dex.get(cs[0])
            if m is None or cs[1] >= len(m.ins) or not m.ins[cs[1]].op.startswith("invoke"):
                continue
            ins = m.ins[cs[1]]
            params = params_of("(" + ins.arg.split("(", 1)[1])
            regs = self._arg_regs(ins)
            off = 0 if ins.op.startswith("invoke-static") else 1
            fis = [(p, self.dex.functional(t)) for p, t in enumerate(params)]
            fis = [(p, f) for p, f in fis if f and f[0] <= 1]
            if not fis:
                continue
            first0 = next((p for p, f in fis if f[0] == 0), None)
            unit = self.unit_of.get(id(n))
            # an app composable called twice (e.g. two calls of an app checkbox) expands to two subtrees with the same
            # node ids; the call site (call_id) tells the instances apart
            inst = tuple((x.get("id"), x.get("call_id")) for x in self.path(n))
            for p, (arity, im) in fis:
                key = (inst, p)
                if key in seen:
                    continue
                seen.add(key)
                role = role_of(label(n), params, p, arity, first0, bool(n.get("text")),
                               n["kind"] == "composable")
                origin, chain, ou, om = self.resolve(unit, m, cs[1], regs[p + off], [])
                if origin[0] in ("const", "result", "other"):
                    continue                                   # null default / not a lambda: no handler
                lam = None
                if origin[0] == "singleton":
                    sl = self.V.singleton(origin[1])
                    if sl:
                        origin = ("new", sl[0], sl[1], f"<clinit> {origin[1]}")
                forwarded, null_forward = [], None
                for _ in range(4):                             # a wrapper lambda that only calls onX()
                    if origin[0] != "new" or not isinstance(origin[3], int):
                        break
                    fw = self.forwards(origin[1], origin[2], im)
                    if not fw or (len(fw) > 1 and "$$ExternalSyntheticLambda" not in origin[1]):
                        break
                    # 1-compass-static: a D8 wrapper body may invoke several captured handlers
                    # (`onTrack("x"); onClick()`): the one of the wrapper's own interface type first,
                    # keep the first that resolves to a created lambda
                    want = len(params_of(im[im.index("("):]))
                    fw = sorted(fw, key=lambda f: self.dex.functional(self.V.field_type(f) or "") is None
                                or self.dex.functional(self.V.field_type(f))[0] != want) if len(fw) > 1 else fw
                    nxt = None
                    for f in fw:
                        trial = list(chain)
                        cand = self.follow_forward(ou, om, origin[3], origin[1], f, trial)
                        if cand and cand[0][0] in ("new", "singleton"):
                            nxt, fw, chain = cand, [f], trial
                            break
                        if nxt is None:
                            nxt = cand
                    if nxt and nxt[0][0] == "const":
                        null_forward = fw[0]                   # wrapper calls a handler that is null here
                        break
                    if not nxt or nxt[0][0] not in ("new", "singleton"):
                        break
                    wb = self.lambda_body(origin[1], origin[2], im) or {}
                    forwarded.append({"class": origin[1], "class_id": origin[2], "captured_field": fw[0],
                                      "body": {"method": wb.get("method"), "region": wb.get("region")}})
                    origin, chain, ou, om = nxt
                    if origin[0] == "singleton":
                        sl = self.V.singleton(origin[1])
                        if sl:
                            origin = ("new", sl[0], sl[1], f"<clinit> {origin[1]}")
                if origin[0] == "new":
                    site = f"{om.sig}#{origin[3]}" if isinstance(origin[3], int) else origin[3]
                    lam = {"class": origin[1], "class_id": origin[2], "created_at": site,
                           "created_in": ou.get("id") if ou else None, "forwarded_by": forwarded}
                    if null_forward:
                        lam["forwards_to"] = f"null (no handler passed for {null_forward})"
                    if isinstance(origin[3], int):
                        strs = self.V.ctor_strings(om, origin[3], om.ins[origin[3]].regs[0])
                        if strs:
                            lam["reference_strings"] = strs          # function reference: name + signature
                    body = self.lambda_body(origin[1], origin[2], im)
                    if body:
                        lam["body"] = body
                elif origin[0] == "singleton":
                    lam = {"singleton_field": origin[1]}
                rows.append({
                    "kind": role, "widget": {"label": label(n), "node_id": n.get("id"), "text": n.get("text"),
                                             "text_res": n.get("text_res"), "child_texts": _child_texts(n),
                                             "path": [label(x) for x in self.path(n)]},
                    "handler_param": {"position": p, "type": params[p], "arity": arity, "interface_method": im},
                    "call": ins.arg, "passed_through": chain, "origin": list(map(str, origin)), "lambda": lam,
                    "_nodes": [x.get("id") for x in self.path(n)], "_path_nodes": _pn(self.path(n))})
        rows += self.inner_handlers(rows)
        return rows

    def inner_handlers(self, rows: list[dict]) -> list[dict]:
        """Function-typed parameters of app composables that are neither passed to a child call in
        the tree nor part of a reported chain: they end inside the composable, typically in
        `Modifier.clickable { onClick() }` (modifiers are not tree nodes)."""
        consumed = {(h.get("composable"), h.get("param")) for r in rows for h in r["passed_through"]}
        # v12: item lambdas of a lazy list (in_lazy_item) are not counted: a parameter they capture is still reported
        # here (their creator is the list's non-composable content lambda, so rows inside cannot resolve it back)
        tree_lambda_classes = {n["id"].split("->")[0] for n in self._walk(self.root)
                               if n["kind"] == "lambda" and not n.get("in_lazy_item")}
        br = self.dex.bridges()
        tree_lambda_classes |= {c for n in self._walk(self.root) if n["kind"] == "lambda" and not n.get("in_lazy_item")
                                for c, _, _, _ in br.get(split_unit(n["id"])[0], [])}
        out = []
        units = [u for u in self._walk(self.root)
                 if u["kind"] == "composable" and not u.get("unboundaried") and u.get("call_id")]
        for u in reversed(units):                              # deepest first: report where it ends
            um = self.dex.get(u["id"])
            if um is None:
                continue
            ps = params_of(um.desc)
            child_sites = {call_site(c)[1] for c in self._walk(u) if c is not u and call_site(c)
                           and call_site(c)[0] == u["id"]}
            for idx, t in enumerate(ps):
                fi = self.dex.functional(t)
                if not fi or fi[0] > 1 or (u["id"], idx) in consumed:
                    continue
                passed_to_child = used = False
                composer = getattr(self.dex, "composer", None)
                for i in um.ins:
                    if not i.op.startswith("invoke") or not i.regs:
                        continue
                    if composer and i.arg.startswith(composer + "->"):
                        continue                # 1-compass-static: Composer.changedInstance(p) is not a use
                    if any(self.V.origin(um, i.k, r_) == ("param", idx) for r_ in i.regs):
                        used = True
                        if i.k in child_sites:
                            passed_to_child = True
                        elif "-><init>(" in i.arg and i.arg.split("->")[0] in tree_lambda_classes:
                            passed_to_child = True             # captured by a content lambda in the tree
                if passed_to_child or not used:
                    continue
                cs = call_site(u)
                pm, punit = self.dex.get(cs[0]), self.unit_of.get(id(u))
                if pm is None or cs[1] >= len(pm.ins):
                    continue
                ins = pm.ins[cs[1]]
                regs = self._arg_regs(ins)
                off = 0 if ins.op.startswith("invoke-static") else 1
                if idx + off >= len(regs):
                    continue
                origin, chain, ou, om = self.resolve(punit, pm, cs[1], regs[idx + off], [])
                if origin[0] in ("const", "result", "other"):
                    continue
                if origin[0] == "singleton":
                    sl = self.V.singleton(origin[1])
                    if sl:
                        origin = ("new", sl[0], sl[1], f"<clinit> {origin[1]}")
                lam = None
                if origin[0] == "new":
                    site = f"{om.sig}#{origin[3]}" if isinstance(origin[3], int) else origin[3]
                    lam = {"class": origin[1], "class_id": origin[2], "created_at": site,
                           "created_in": ou.get("id") if ou else None, "forwarded_by": []}
                    if isinstance(origin[3], int):
                        strs = self.V.ctor_strings(om, origin[3], om.ins[origin[3]].regs[0])
                        if strs:
                            lam["reference_strings"] = strs
                    body = self.lambda_body(origin[1], origin[2], fi[1])
                    if body:
                        lam["body"] = body
                kind = "click" if fi[0] == 0 else "callback"
                consumed |= {(h.get("composable"), h.get("param")) for h in chain}
                out.append({
                    "kind": kind, "consumed_inside": True,
                    "widget": {"label": label(u), "node_id": u.get("id"), "text": u.get("text"),
                               "text_res": u.get("text_res"), "child_texts": _child_texts(u),
                               "path": [label(x) for x in self.path(u)],
                               "note": "handler used inside this composable (e.g. Modifier.clickable), not by a tree widget"},
                    "handler_param": {"position": idx, "type": t, "arity": fi[0], "interface_method": fi[1]},
                    "call": ins.arg, "passed_through": chain, "origin": list(map(str, origin)), "lambda": lam,
                    "_nodes": [x.get("id") for x in self.path(u)], "_path_nodes": _pn(self.path(u))})
        return out


def strip_originals(tree: dict) -> None:
    """The no-mapping output must not use names the screen tree got from a mapping."""
    def walk(n):
        for k in ("original", "screen_composable_original"):
            n.pop(k, None)
        for c in n.get("children", []):
            walk(c)
    walk(tree["tree"])


def annotate(rows: list[dict], mp: Mapping, dex: Dex) -> list[dict]:
    out = copy.deepcopy(rows)
    for r in out:
        w = r["widget"]
        w["original"] = mp.method(r["call"])
        w["path_original"] = [(mp.method(s.split("#")[0]) if "->" in (s or "") else None) or lbl
                              for s, lbl in zip(r["_nodes"], w["path"])]
        for h in r["passed_through"]:
            if h.get("composable"):
                h["original"] = mp.method(split_unit(h["composable"])[0])
            if h.get("lambda"):
                s, reg = split_unit(h["lambda"])
                fr = mp.frames(s, reg)
                h["original"] = fr[0] if fr else None
            if h.get("captured_field"):
                h["field_original"] = mp.field(h["captured_field"])
            if h.get("forwarding_lambda"):
                h["forwarding_lambda_original"] = mp.class_name(h["forwarding_lambda"])
        lam = r.get("lambda") or {}
        if lam.get("class"):
            lam["class_original"] = mp.class_name(lam["class"])
        if lam.get("created_in"):
            s_, reg_ = split_unit(lam["created_in"])
            fr = mp.frames(s_, reg_)
            lam["created_in_original"] = fr[0] if fr else mp.method(s_)
        for f in lam.get("forwarded_by", []):
            b_ = f.get("body") or {}
            fr = mp.frames(b_["method"], tuple(b_["region"]) if b_.get("region") else None) if b_.get("method") else []
            f["original"] = fr[0] if fr else mp.class_name(f["class"])
            f["field_original"] = mp.field(f["captured_field"])
        b = lam.get("body")
        if b:
            fr = mp.frames(b["method"], tuple(b["region"]) if b["region"] else None)
            b["original_frames"] = fr[:6]
            b["calls_original"] = [{"call": c, "original": mp.method(c)} for c in b["calls"]]
            b["fields_original"] = [{"field": f, "original": mp.field(f)} for f in b["fields_read"]]
        if lam.get("singleton_field"):
            lam["singleton_original"] = mp.field(lam["singleton_field"])
    return out


def classes_in(rows: list[dict]) -> set[str]:
    want = set()
    for r in rows:
        txt = json.dumps(r)
        want |= set(re.findall(r"L[A-Za-z0-9_$/]+;", txt))
    return want


MAIN_KINDS = ("click", "text-input", "toggle", "action")


def finish(rows: list[dict], tree: dict, mapping: str | None) -> dict:
    """Event handlers first (click / text-input / toggle / action); other functional arguments
    (VisualTransformation, scope lambdas, ...) are kept apart in `other_lambdas`."""
    kinds = collections.Counter(r["kind"] for r in rows)
    clean = [{k: v for k, v in r.items() if k != "_nodes"} for r in rows]
    main = [r for r in clean if r["kind"] in MAIN_KINDS]
    other = [r for r in clean if r["kind"] not in MAIN_KINDS]
    return {"apk": tree["apk"], "route": tree["route"], "mapping": mapping,
            "summary": {"click": kinds.get("click", 0), "text_input": kinds.get("text-input", 0),
                        "toggle": kinds.get("toggle", 0), "action": kinds.get("action", 0),
                        "other_lambdas": len(other)},
            "handlers": [{"id": f"H{n}", **r} for n, r in enumerate(main, 1)],
            "other_lambdas": [{"id": f"O{n}", **r} for n, r in enumerate(other, 1)]}
