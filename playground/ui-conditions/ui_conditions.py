"""ui-conditions: detect the guards that gate a target function, on the calling graph of that
function, and name the variable and the widget responsible for each guard.

This is the GAPS-C method (see `docs/conditions/GAPS-C …`). Given a Compose APK, its ui-tree and a
**target smali method** (a ViewModel method, a repository call, an R8-merged lambda, …), it:

  1. uses dex-graph-route to find how the app reaches the target:
       app start -> screen -> [tap widget] -> handler lambda -> ... -> target
     This yields, per route, the trigger **widget**, the **handler** lambda, the **registration
     composable**, the backward call **sequence**, and the forward **widget_path** (the chain of
     composables from the screen down to the sink that receives the handler).
  2. runs a guard engine over that calling graph:
       - forward, along widget_path: the branches that control each emit (VISIBILITY / CONTAINER
         guards, stage 5/6) and the enable/null data gate at the sink (stage 4);
       - backward, along the sequence: the branches inside the handler and the target method
         (IN_HANDLER / IN_TARGET guards, stage 7).
  3. for every guard: drops Compose/R8 bookkeeping, classifies the rest, and traces the branch
     operands back to the responsible **variable** (parameter / captured value / state property /
     field / call result), then attaches the **widget** the guard sits on.

Each guard record says what must hold to bypass the guard, the state it reads, and a verdict.

usage:
  python ui_conditions.py <app.apk> <ui-tree.json> --target 'Lcls;->m(desc)ret'
         [--mapping mapping.txt] [--app-prefix PKG ...] [--name SUBSTR] [--case ID ...]
         [--route-json FILE]      # reuse an existing dex-graph-route *.route-instr.json
         [--out-dir out]
writes <out-dir>/<stem>.<target>.conditions.json and .md
"""
from __future__ import annotations

import argparse
import collections
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DGR = HERE.parent / "dex-graph-route"
sys.path.insert(0, str(DGR))
from dgr.dex import Dex, Method, class_id_dispatch, params_of  # noqa: E402

BRANCH_OPS = ("if-",)
SWITCH_OPS = ("packed-switch", "sparse-switch")
NO_WRITE = ("if-", "invoke", "iput", "sput", "aput", "return", "throw", "goto", "packed-switch",
            "sparse-switch", "monitor", "fill-array", "nop", "check-cast")


def short(sig: str) -> str:
    return sig.split("(")[0]


# ====================================================================== control flow
class Flow:
    """CFG + post-dominators + dominators of one method (optionally one pc region of it)."""

    def __init__(self, m: Method, region=None, is_thrower=lambda c: False):
        self.m = m
        ins = [i for i in m.ins if region is None or region[0] <= i.pc < region[1]]
        ins = [i for i in ins if not i.op.endswith("-payload")]
        self.ins = ins
        self.pos = {i.k: n for n, i in enumerate(ins)}
        by_pc = {i.pc: n for n, i in enumerate(ins)}
        N = len(ins)
        self.exit = N
        succ: list[list[int]] = []
        for n, i in enumerate(ins):
            op, s = i.op, []
            nxt = n + 1 if n + 1 < N else self.exit
            if op.startswith("return") or op == "throw":
                s = [self.exit]
            elif op.startswith("goto"):
                s = [by_pc.get(i.pc + i.raw.get_ref_off(), self.exit)]
            elif op.startswith(BRANCH_OPS):
                s = [nxt, by_pc.get(i.pc + i.raw.get_ref_off(), self.exit)]
            elif op.startswith(SWITCH_OPS):
                s = [nxt] + [by_pc.get(i.pc + t, self.exit) for t in self._switch_targets(i)]
            else:
                s = [nxt]
            succ.append(sorted(set(s)))
        self.succ = succ
        full = (1 << (N + 1)) - 1
        pdom = [full] * N + [1 << self.exit]
        changed = True
        while changed:
            changed = False
            for n in range(N - 1, -1, -1):
                acc = full
                for s in succ[n]:
                    acc &= pdom[s]
                new = acc | (1 << n)
                if new != pdom[n]:
                    pdom[n], changed = new, True
        self.pdom = pdom
        self.pred: list[list[int]] = [[] for _ in range(N + 1)]
        for n, ss in enumerate(succ):
            for s in ss:
                self.pred[s].append(n)
        throws = 0
        for n, i in enumerate(ins):
            if i.op == "throw" or (i.op.startswith("invoke-static") and is_thrower(i.arg)):
                throws |= 1 << n
        self.throws = throws
        dom = [1] + [full] * (N - 1)
        changed = True
        while changed:
            changed = False
            for n in range(1, N):
                acc = full
                for p in self.pred[n]:
                    acc &= dom[p]
                new = (acc if self.pred[n] else 0) | (1 << n)
                if new != dom[n]:
                    dom[n], changed = new, True
        self.dom = dom

    def loops(self) -> list[tuple[int, int]]:
        out = []
        for n, ss in enumerate(self.succ):
            for h in ss:
                if h == self.exit or h > n or self.ins[h].op.startswith("move-exception"):
                    continue
                if not self.dom[n] >> h & 1:
                    continue
                body, todo = (1 << h) | (1 << n), [n]
                while todo:
                    x = todo.pop()
                    if x == h:
                        continue
                    for p in self.pred[x]:
                        if not body >> p & 1:
                            body |= 1 << p
                            todo.append(p)
                out.append((h, body))
        return out

    def always_throws(self, n: int) -> bool:
        return bool(self.pdom[n] & self.throws) if n != self.exit else False

    def _switch_targets(self, sw):
        target_pc = sw.pc + sw.raw.get_ref_off()
        for x in self.m.ins:
            if x.pc == target_pc:
                return list(getattr(x.raw, "targets", []) or [])
        return []

    def branches(self):
        return [n for n, i in enumerate(self.ins) if i.op.startswith(BRANCH_OPS + SWITCH_OPS)]

    def sides(self, b: int) -> list[int]:
        """Per successor of branch b: the instructions control-dependent on that side."""
        strict = self.pdom[b] & ~(1 << b)
        return [self.pdom[s] & ~strict & ~(1 << b) & ~(1 << self.exit) for s in self.succ[b]]

    def controllers(self, anchor_pos: int) -> list[tuple[int, int]]:
        """Branches that decide whether the instruction at anchor_pos runs: (branch_pos, side_no).
        side_no is the index into succ[branch] whose outcome leads to the anchor."""
        out = []
        for b in self.branches():
            if b == anchor_pos:
                continue
            for side_no, side in enumerate(self.sides(b)):
                if side >> anchor_pos & 1:
                    out.append((b, side_no))
                    break
        return out

    def in_loop(self, anchor_pos: int) -> int | None:
        for h, body in self.loops():
            if body >> anchor_pos & 1 and h != anchor_pos:
                return self.ins[h].pc
        return None


# ====================================================================== operand tracing
class Tracer:
    def __init__(self, m: Method, flow: Flow, composer: str | None):
        self.m, self.flow, self.composer = m, flow, composer
        p = params_of(m.desc)
        widths = [2 if t in ("J", "D") else 1 for t in p]
        self.static = m.nins == sum(widths)
        first = m.nregs - m.nins
        self.param_of_reg: dict[str, tuple[int, str]] = {}
        r = first + (0 if self.static else 1)
        if not self.static:
            self.param_of_reg[f"v{first}"] = (-1, "this")
        for idx, (t, w) in enumerate(zip(p, widths)):
            self.param_of_reg[f"v{r}"] = (idx, t)
            r += w
        self.params = p
        self.composer_idx = next((n for n, t in enumerate(p) if t == composer), None)
        self.boxed_lambda = composer not in p and bool(p) and all(t.startswith("L") for t in p)

    def _norm(self, reg: str) -> str:
        if reg.startswith("p"):
            return f"v{self.m.nregs - self.m.nins + int(reg[1:])}"
        return reg

    def _writes(self, j: int, reg: str) -> bool:
        i = self.flow.ins[j]
        return bool(i.regs) and self._norm(i.regs[0]) == reg and (
            not i.op.startswith(NO_WRITE) or i.op.startswith("move-result"))

    def _defs(self, n: int, reg: str) -> list[int | None]:
        reg = self._norm(reg)
        out, seen, todo = set(), set(), list(self.flow.pred[n])
        if not todo:
            return [None]
        while todo:
            j = todo.pop()
            if j in seen:
                continue
            seen.add(j)
            if self._writes(j, reg):
                out.add(j)
                continue
            preds = self.flow.pred[j]
            if not preds:
                out.add(None)
            todo += preds
        return sorted(out, key=lambda x: -1 if x is None else x)

    def sources(self, n: int, reg: str, depth=0, visiting=frozenset()) -> list[tuple]:
        if depth > 12:
            return [("unknown",)]
        out = []
        for d in self._defs(n, reg):
            if d is not None and d in visiting:
                out.append(("loop-index",))
                continue
            out += self._source_of(d, reg, depth, visiting | {d})
        return out or [("unknown",)]

    def _source_of(self, d, reg: str, depth: int, visiting=frozenset()) -> list[tuple]:
        if d is None:
            p = self.param_of_reg.get(self._norm(reg))
            if p is None:
                return [("unknown",)]
            idx, t = p
            if idx == -1:
                return [("this",)]
            if self.composer_idx is not None and idx > self.composer_idx:
                return [("changed-mask", idx)]
            if self.composer_idx is not None and idx == self.composer_idx:
                return [("composer",)]
            return [("param", idx, t)]
        i = self.flow.ins[d]
        op = i.op
        if op.startswith("move-result"):
            inv = self.flow.ins[d - 1] if d > 0 else None
            if inv is None or not inv.op.startswith("invoke"):
                return [("unknown",)]
            callee = inv.arg
            cls = callee.split("->")[0]
            if self.composer and cls == self.composer:
                return [("composer", callee)]
            name = callee.split("->")[1].split("(")[0]
            if name in ("intValue", "booleanValue", "longValue", "floatValue") and inv.regs:
                inner = self.sources(d - 1, inv.regs[0], depth + 1, visiting)
                if self.boxed_lambda and any(s[0] == "param" for s in inner):
                    return [("changed-mask", "boxed")]
                return [("unbox", name)] + inner
            if callee.endswith("()Z") and inv.op.startswith("invoke-static"):
                return [("trace-check", callee)]
            recv = self.sources(d - 1, inv.regs[0], depth + 1, visiting) if inv.regs and not inv.op.startswith(
                "invoke-static") else []
            return [("call", callee)] + recv
        if op.startswith("move") and len(i.regs) == 2:
            return self.sources(d, i.regs[1], depth + 1, visiting)
        if op.startswith("const"):
            return [("const", i.arg)]
        if op.startswith("iget"):
            obj = i.regs[1] if len(i.regs) > 1 else None
            if self.composer and i.arg.startswith(self.composer + "->"):
                return [("composer", i.arg)]
            owner = self.sources(d, obj, depth + 1, visiting) if obj else []
            if any(o[0] == "this" for o in owner):
                disp = class_id_dispatch(self.m)
                if disp and disp[0] == i.arg.split(" ")[0]:
                    return [("class-id",)]
                return [("captured", i.arg)]
            par = next((o for o in owner if o[0] in ("param", "captured", "param-field")), None)
            if par:
                ref = par[1] if par[0] == "param" else "captured"
                return [("param-field", ref, i.arg)]
            return [("field", i.arg)]
        if op.startswith("sget"):
            return [("static", i.arg)]
        if op.startswith("instance-of") or op.startswith("array-length"):
            return self.sources(d, i.regs[1], depth + 1, visiting)
        if op.startswith(("add-int", "sub-int")) and len(i.regs) >= 2 and self._norm(i.regs[0]) == self._norm(i.regs[1]):
            return [("loop-index",)]
        if any(op.startswith(x) for x in ("and-", "or-", "xor-", "add-", "sub-", "mul-", "div-", "rem-",
                                          "shl-", "shr-", "ushr-", "neg-", "not-", "int-to", "cmp")):
            out = []
            for r in i.regs[1:] or i.regs[:1]:
                out += self.sources(d, r, depth + 1, visiting)
            return out or [("unknown",)]
        if op.startswith("aget"):
            return self.sources(d, i.regs[1], depth + 1, visiting)
        return [("op", op)]


GENERATED = {"composer", "changed-mask", "trace-check", "class-id"}


def _classify_gate(srcs: list[tuple], tr: "Tracer") -> tuple[str, str] | None:
    """(variable, detail) for a boolean gate value (enabled / readOnly / a null handler slot). Unlike
    `classify` this reads a *value*, so a boolean getter (`state.isLoading()`) is a flag, not a null
    check, and the receiver names the state."""
    kinds = {s[0] for s in srcs}
    if not (kinds - {"const", "unbox", "unknown", "this", "op"} - GENERATED):
        return None
    pfields = [s for s in srcs if s[0] == "param-field"]
    calls = [s for s in srcs if s[0] == "call"]
    getter = next((c for c in calls if c[1].endswith(")Z")), None)
    if getter:
        prop = short(getter[1])
        recv = next((s for s in srcs if s[0] in ("param", "param-field", "captured", "field")), None)
        return prop, f"{prop}() of {_desc(recv)}" if recv else prop
    if pfields:
        f = pfields[0]
        owner = f"parameter #{f[1]}" if f[1] != "captured" else "a captured object"
        return f"{f[2].split(' ')[0]}", f"{f[2].split(' ')[0]} of {owner}"
    captured = [s for s in srcs if s[0] == "captured"]
    if captured:
        return captured[0][1].split(" ")[0], f"captured flag ({captured[0][1].split(' ')[0]})"
    params = [s for s in srcs if s[0] == "param"]
    if params:
        return f"param#{params[0][1]}", f"boolean parameter #{params[0][1]}"
    if calls:
        return short(calls[0][1]), f"result of {short(calls[0][1])}()"
    fields = [s for s in srcs if s[0] == "field"]
    if fields:
        return fields[0][1].split(" ")[0], fields[0][1].split(" ")[0]
    return None


def classify(op: str, srcs: list[tuple], tr: Tracer) -> tuple[str, str, str] | None:
    """(category, detail, variable) of an app condition, or None for a generated guard.
    `variable` is a compact id of the state/variable responsible, for the dynamic phase."""
    kinds = {s[0] for s in srcs}
    meaningful = kinds - {"const", "unbox", "unknown", "this", "op"}
    if "loop-index" in kinds and op.startswith("if-") and not (kinds & {"composer", "changed-mask"}):
        return "loop-index", "position in a loop (e.g. `if (index > 0)`)", "loop-index"
    if not meaningful or meaningful <= GENERATED:
        return None
    if kinds & GENERATED and not (meaningful - GENERATED - {"call"}):
        calls = [s for s in srcs if s[0] == "call"]
        if not calls or all(tr.composer and c[1].startswith(tr.composer) for c in calls):
            return None
    params = [s for s in srcs if s[0] == "param"]
    pfields = [s for s in srcs if s[0] == "param-field"]
    if pfields and not params:
        f = pfields[0]
        owner = f"parameter #{f[1]}" if f[1] != "captured" else "a captured object"
        var = f"{f[2].split(' ')[0]}"
        return "state-property", f"{var} of {owner}" + _nullness(op, f[2]), var
    if "loop-index" in kinds:
        return "loop-index", "position in a loop", "loop-index"
    if op in ("if-eqz", "if-nez") and params and params[0][2].startswith(("L", "[")):
        return "null-check", f"parameter #{params[0][1]} ({params[0][2]}) != null", f"param#{params[0][1]}"
    if params and params[0][2] == "Z":
        return "flag", f"boolean parameter #{params[0][1]}", f"param#{params[0][1]}"
    if op.startswith(SWITCH_OPS):
        what = next((f"{s[0]} {s[1] if len(s) > 1 else ''}".strip() for s in srcs if s[0] not in ("const",)), "")
        return "when", f"switch on {what}", what or "switch"
    statics = [s for s in srcs if s[0] == "static"]
    if op in ("if-eq", "if-ne") and statics:
        tgt = next((s for s in srcs if s[0] in ("param", "call", "captured", "field")), None)
        return "enum-compare", f"{_desc(tgt)} == {statics[0][1].split(' ')[0]}", statics[0][1].split(" ")[0]
    calls = [s for s in srcs if s[0] == "call"]
    empt = next((c for c in calls if c[1].split("->")[1].split("(")[0] in ("length", "size", "isEmpty", "isBlank")), None)
    if empt:
        what = next((s for s in srcs if s[0] in ("captured", "param", "param-field", "field")), None)
        var = _desc(what) if what and what[0] != "captured" else (what[1].split(" ")[0] if what else "value")
        return "emptiness", f"{short(empt[1])}() of {var}", var
    captured = [s for s in srcs if s[0] == "captured"]
    if captured:
        v = captured[0][1].split(" ")[0]
        return "captured", f"value captured by the lambda ({v})" + _nullness(op, captured[0][1]), v
    if calls and any(c[1].endswith("()Ljava/lang/Object;") for c in calls):
        return "state", f"State/value read {short(calls[0][1])}()" + (" (unboxed)" if "unbox" in kinds else ""), short(calls[0][1])
    if params:
        return "parameter", f"parameter #{params[0][1]} ({params[0][2]})", f"param#{params[0][1]}"
    if calls:
        return "call-result", short(calls[0][1]), short(calls[0][1])
    fields = [s for s in srcs if s[0] == "field"]
    if fields:
        return "field", fields[0][1].split(" ")[0], fields[0][1].split(" ")[0]
    return "other", ", ".join(sorted(meaningful)), ",".join(sorted(meaningful))


def _nullness(op: str, field: str) -> str:
    t = field.split(" ")[-1] if " " in field else ""
    if op in ("if-eqz", "if-nez"):
        return " != null" if t.startswith(("L", "[")) else " (flag)"
    return ""


def _desc(s):
    if not s:
        return "value"
    if s[0] == "param":
        return f"parameter #{s[1]}"
    return f"{s[0]} {short(s[1]) if len(s) > 1 and isinstance(s[1], str) else ''}".strip()


# ====================================================================== per-method guard pass
class GuardScan:
    """Guards that control a set of anchor instructions inside one method / region."""

    def __init__(self, dex: Dex, sig: str, composer: str | None, region=None):
        self.ok = False
        self.m = dex.get(sig)
        if self.m is None:
            return
        self._throwers: dict[str, bool] = {}
        self._dex = dex
        self.flow = Flow(self.m, region, self._is_thrower)
        self.tr = Tracer(self.m, self.flow, composer)
        self.ok = True

    def _is_thrower(self, callee: str) -> bool:
        if callee not in self._throwers:
            cm = self._dex.get(callee)
            ops = [i.op for i in cm.ins] if cm else []
            self._throwers[callee] = "throw" in ops and not any(o.startswith("return") for o in ops)
        return self._throwers[callee]

    def guards_of(self, anchor_idx: int) -> list[dict]:
        """App conditions that gate the instruction with index anchor_idx."""
        pos = self.flow.pos.get(anchor_idx)
        if pos is None:
            return []
        out = []
        loop_pc = self.flow.in_loop(pos)
        if loop_pc is not None:
            out.append({"category": "loop", "detail": f"repeated per item (loop at pc {loop_pc})",
                        "variable": "loop", "op": "loop", "shape": "repeated", "pc": loop_pc, "side": None})
        for b, side_no in self.flow.controllers(pos):
            if any(self.flow.always_throws(s) for s in self.flow.succ[b]):
                continue
            bi = self.flow.ins[b]
            srcs = []
            for r in bi.regs[:2]:
                srcs += self.tr.sources(b, r)
            cat = classify(bi.op, srcs, self.tr)
            if cat is None:
                continue
            # which outcome (taken / fall-through) leads to the anchor
            nxt = b + 1 if b + 1 <= self.flow.exit else self.flow.exit
            side_pos = self.flow.succ[b][side_no]
            required = "fall-through" if side_pos == nxt else "branch-taken"
            out.append({"category": cat[0], "detail": cat[1], "variable": cat[2], "op": bi.op,
                        "shape": "control", "pc": bi.pc, "required": required,
                        "sources": [list(map(str, s)) for s in srcs]})
        return out

    def gate_at(self, invoke_idx: int, callee_desc: str) -> list[dict]:
        """Stage 4 data gate: trace the boolean argument(s) of the sink invoke (enabled / readOnly /
        null-handler). A boolean arg that is a non-trivial variable is a gate; constant true = none,
        constant false = ALWAYS_DISABLED."""
        pos = self.flow.pos.get(invoke_idx)
        if pos is None:
            return []
        inv = self.flow.ins[pos]
        if not inv.op.startswith("invoke") or not inv.regs:
            return []
        p = params_of(callee_desc)
        static = inv.op.startswith("invoke-static")
        off = 0 if static else 1
        widths = [2 if t in ("J", "D") else 1 for t in p]
        argregs = inv.regs[off:]
        ri, out = 0, []
        for pi, (t, w) in enumerate(zip(p, widths)):
            if ri >= len(argregs):
                break
            reg = argregs[ri]
            ri += w
            if t != "Z":
                continue
            srcs = self.tr.sources(pos, reg)
            kinds = {s[0] for s in srcs}
            consts = [s for s in srcs if s[0] == "const"]
            if kinds <= {"const", "changed-mask", "unknown", "op"} | GENERATED:
                vals = {s[1] for s in consts}
                # A boolean built from a branch (`enabled = expr`) loads 0 and 1 and merges them;
                # classify that branch (doc Rule 3). A plain constant 0 is almost always a parameter
                # default ($default mask), not a real `enabled = false`, so it is not reported.
                if {"0", "false"} & vals and {"1", "true"} & vals:
                    out += self._branch_boolean(pos, reg, inv.pc)
                continue
            cat = _classify_gate(srcs, self.tr)
            if cat is None:
                continue
            out.append({"category": "enabled-gate", "detail": f"enabled/gate = {cat[1]}", "variable": cat[0],
                        "op": "gate", "shape": "data-gate", "pc": inv.pc, "required": "true",
                        "sources": [list(map(str, s)) for s in srcs]})
        return out

    def _branch_boolean(self, use_pos: int, reg: str, inv_pc: int) -> list[dict]:
        """A boolean gate value built from a branch (`enabled = text.isNotEmpty()`): find the branch
        that lets the `true` constant reach the use, and classify it (doc Stage 4, Rule 3)."""
        out, seen = [], set()
        # the two constants are usually moved into the gate register from a branch; classify the
        # branch that controls each reaching definition (true or false side) of the gate value.
        for d in self.tr._defs(use_pos, reg):
            if d is None:
                continue
            for b, side_no in self.flow.controllers(d):
                if b in seen:
                    continue
                seen.add(b)
                bi = self.flow.ins[b]
                srcs = []
                for r in bi.regs[:2]:
                    srcs += self.tr.sources(b, r)
                cat = classify(bi.op, srcs, self.tr)
                if cat is None:
                    continue
                out.append({"category": "enabled-gate", "detail": f"enabled/gate = {cat[1]}", "variable": cat[2],
                            "op": bi.op, "shape": "data-gate", "pc": inv_pc, "required": "true",
                            "sources": [list(map(str, s)) for s in srcs]})
        return out


# ====================================================================== ui-tree helpers
def build_node_index(tree: dict) -> dict[str, list[str]]:
    """short sig 'Lcls;->name' -> [full sigs]."""
    idx = collections.defaultdict(list)
    for sig in tree["nodes"]:
        idx[short(sig)].append(sig)
    return idx


def resolve_full(short_sig: str, next_short: str | None, node_idx, nodes) -> str | None:
    """Full sig of a widget_path hop. Disambiguate overloads by the one that emits next_short."""
    cands = node_idx.get(short_sig, [])
    if len(cands) == 1:
        return cands[0]
    if next_short:
        for c in cands:
            if any(short(e.get("callee", "")) == next_short for e in nodes[c].get("emits", [])):
                return c
    return cands[0] if cands else None


def load_field_names(mapping: str) -> dict[str, str]:
    """R8 mapping.txt -> {'Lobf;->f': 'Class.field'} (labels only, never used to detect)."""
    out, cls_orig, cls_obf = {}, None, None
    for line in open(mapping, encoding="utf-8", errors="replace"):
        if line.startswith("#"):
            continue
        if not line.startswith(" ") and "->" in line and line.rstrip().endswith(":"):
            cls_orig, cls_obf = (x.strip() for x in line.rstrip()[:-1].split("->"))
            continue
        if cls_obf and line.startswith("    ") and "(" not in line and "->" in line:
            left, obf = line.strip().rsplit("->", 1)
            name = left.split()[-1]
            if ":" in name:
                continue
            out[f"L{cls_obf.replace('.', '/')};->{obf.strip()}"] = \
                f"{cls_orig.rsplit('.', 1)[-1]}.{name.rsplit('.', 1)[-1]}"
    return out


def relabel(records: list[dict], names: dict[str, str]) -> None:
    for r in records:
        for g in r["guards"]:
            for obf, orig in names.items():
                if obf in g.get("detail", ""):
                    g["detail"] = g["detail"].replace(obf, f"{obf} (= {orig})")
                if g.get("variable") == obf:
                    g["variable_original"] = orig


def emit_to(node: dict, callee_short: str) -> dict | None:
    for e in node.get("emits", []):
        if short(e.get("callee", "")) == callee_short:
            return e
    return None


WIDGET_ROLES = {"button", "text_field", "clickable", "toggle", "checkbox", "switch", "radio",
                "slider", "icon_button", "card", "chip"}


def is_widget_wrapper(node: dict | None) -> bool:
    """A composable that directly emits an interactive widget (keycat role) -> the data gate
    (enabled / readOnly) is read where this wrapper is called."""
    return bool(node) and any(e.get("role") in WIDGET_ROLES for e in node.get("emits", []))


def build_edges_graph(tree: dict) -> dict[str, list[str]]:
    g = collections.defaultdict(list)
    for e in tree.get("edges", []):
        g[e["from"]].append(e["to"])
    return g


def bfs_to_widget(start: str, tree: dict, g: dict[str, list[str]], max_depth=14) -> list[str]:
    """When dgr's widget_path stops at an app composable that consumes the handler inside a content
    lambda, follow the ui-tree call graph down to the nearest interactive-widget wrapper / sink."""
    nodes = tree["nodes"]
    q = collections.deque([(start, [start])])
    seen = {start}
    while q:
        n, path = q.popleft()
        if len(path) > 1 and is_widget_wrapper(nodes.get(n)):
            return path
        if len(path) >= max_depth:
            continue
        for m in g.get(n, []):
            if m not in seen and m in nodes:
                seen.add(m)
                q.append((m, path + [m]))
    return [start]


def placement_path(trig: dict, tree: dict, node_idx, g) -> tuple[list[str], str | None]:
    """Full-sig chain of composables from the screen down to the interactive-widget wrapper. Uses
    dgr's widget_path, extended through the ui-tree call graph when it stops short."""
    nodes = tree["nodes"]
    sink = trig.get("call")
    wp = [w for w in trig.get("widget_path", []) if "->" in w]
    full = []
    for i, sh in enumerate(wp):
        nxt = short(wp[i + 1]) if i + 1 < len(wp) else (short(sink) if sink else None)
        f = resolve_full(sh, nxt, node_idx, nodes)
        if f and f not in full:
            full.append(f)
    if not full:
        return full, sink
    last = full[-1]
    reaches = is_widget_wrapper(nodes.get(last)) or (sink and emit_to(nodes.get(last, {}), short(sink)))
    if not reaches:
        full += bfs_to_widget(last, tree, g)[1:]
    return full, sink


# ====================================================================== route -> guard records
def analyse_path(p: dict, dex: Dex, tree: dict, node_idx, edges_graph) -> dict:
    composer = tree.get("composer")
    nodes = tree["nodes"]
    trig = p.get("trigger", {})
    widget = {"family": trig.get("event") or trig.get("kind"),
              "sink": trig.get("widget"), "sink_original": trig.get("widget_original"),
              "app_widget": trig.get("app_widget"), "app_widget_original": trig.get("app_widget_original"),
              "text": trig.get("text"), "screen": trig.get("screen")}
    guards: list[dict] = []

    # ---- forward: the placement chain (visibility / container guards + sink data gates) ---------
    path, sink_call = placement_path(trig, tree, node_idx, edges_graph)
    orig = trig.get("widget_path_original") or []
    for i in range(len(path) - 1):
        full, nxt_full = path[i], path[i + 1]
        nxt_sh = short(nxt_full)
        node = nodes.get(full)
        if node is None:
            continue
        gs = GuardScan(dex, full, composer)
        if not gs.ok:
            continue
        nxt_node = nodes.get(nxt_full)
        wrapper = is_widget_wrapper(nxt_node) or (sink_call and nxt_sh == short(sink_call))
        wn = orig[i].rsplit(".", 1)[-1] if i < len(orig) else None
        if wn in (None, "", "invoke", "invokeSuspend", "<init>"):
            wn = short(full)
        meta = {"stage": "placement", "where": short(full), "where_name": wn, "controls": nxt_sh}
        emit = emit_to(node, nxt_sh)
        if emit is not None:
            for g in gs.guards_of(emit["idx"]):
                guards.append({**g, **meta})
            if wrapper:                                          # stage 4: data gate where the widget is called
                gate_desc = "(" + emit["callee"].split("(", 1)[1] if "(" in emit["callee"] else None
                if gate_desc:
                    for g in gs.gate_at(emit["idx"], gate_desc):
                        guards.append({**g, **meta, "stage": "data-gate", "controls": nxt_sh})
        else:
            # next hop is a content lambda the container runs conditionally (stage 6 lift). Anchor on
            # every content-lambda slot; a branch controlling >1 slot on opposite sides is an
            # either/or layout switch (the widget shows on every branch -> not blocking).
            slots = [e for e in node.get("emits", []) if e.get("kind") == "slot"]
            by_var: dict[tuple, list[dict]] = collections.defaultdict(list)
            for e in slots:
                for g in gs.guards_of(e["idx"]):
                    by_var[(g.get("pc"), g["variable"], g["category"])].append(g)
            for key, gl in by_var.items():
                sides = {g.get("required") for g in gl}
                g = dict(gl[0])
                if len(gl) > 1 and len(sides) > 1:
                    g["shape"], g["required"], g["blocking"] = "either/or", "either (shown on all branches)", False
                guards.append({**g, **meta})

    # terminal node that emits the library sink directly (no app wrapper): read its gate there too
    if path and sink_call:
        last = path[-1]
        node = nodes.get(last)
        e = emit_to(node, short(sink_call)) if node else None
        if e is not None:
            gs = GuardScan(dex, last, composer)
            if gs.ok:
                meta = {"stage": "placement", "where": short(last),
                        "where_name": short(last), "controls": short(sink_call)}
                for g in gs.guards_of(e["idx"]):
                    guards.append({**g, **meta})
                cm = dex.get(sink_call)
                if cm is not None:
                    for g in gs.gate_at(e["idx"], cm.desc):
                        guards.append({**g, **meta, "stage": "data-gate", "controls": short(sink_call)})

    # ---- backward: on-path guards inside the handler and the target method (stage 7) ----------
    seq = p.get("sequence", [])
    for e in seq:
        role = e.get("role")
        # on-path = the handler, the target, and any non-composable method between them (ViewModel,
        # repository, …). Composables / screen-content are covered by the placement scan above.
        if role in ("screen-content", "composable"):
            continue
        region = tuple(e["region"]) if e.get("region") else None
        sig = e["method"]
        gs = GuardScan(dex, sig, composer, region)
        if not gs.ok:
            continue
        anchors = _onpath_anchors(gs, e, seq)
        seen_b = set()
        for a in anchors:
            for g in gs.guards_of(a):
                key = (sig, g.get("pc"), g["category"])
                if key in seen_b:
                    continue
                seen_b.add(key)
                stage = "on-path (target)" if role == "target" else (
                    "on-path (handler)" if role == "handler" else "on-path")
                guards.append({**g, "stage": stage, "where": short(sig),
                               "where_name": e.get("name") or short(sig), "controls": e.get("name") or "target"})

    guards = _dedupe(guards)
    verdict = _verdict(guards)
    return {"widget": {k: v for k, v in widget.items() if v is not None},
            "handler": trig.get("handler"), "target_name": (p.get("target") or {}).get("name"),
            "guards": guards, "verdict": verdict, "origin": p.get("origin")}


# ====================================================================== route-free fallback
def _handler_class_of_arg(src) -> str | None:
    if isinstance(src, str) and src.startswith("new-instance "):
        return src.split("new-instance ", 1)[1].strip()
    return None


def _calls_target(dex: Dex, cls: str, target: str) -> str | None:
    from dgr.dex import sig_of
    for em in dex.by_class.get(cls, []):
        s = sig_of(em)
        m = dex.get(s, em)
        if m and any(i.op.startswith("invoke") and i.arg == target for i in m.ins):
            return s
    return None


def find_handler_widgets(target: str, dex: Dex, tree: dict) -> list[dict]:
    """ui-tree emits of an interactive widget whose handler is (or forwards to) the target. Used when
    dgr found no navigation route (e.g. apps that do not use Compose Destinations)."""
    nodes = tree["nodes"]
    tcls = target.split("->")[0]
    out = []
    for sig, node in nodes.items():
        for e in node.get("emits", []):
            if e.get("role") not in WIDGET_ROLES and e.get("kind") != "slot":
                continue
            hcs = {_handler_class_of_arg(a.get("src")) for a in e.get("args", [])}
            hcs.discard(None)
            for hc in hcs:
                hm = target if hc == tcls else _calls_target(dex, hc, target)
                if hc == tcls or hm:
                    out.append({"composable": sig, "emit": e, "handler_class": hc, "handler_method": hm})
                    break
    return out


def build_rev_graph(tree: dict) -> dict[str, list[str]]:
    rev = collections.defaultdict(list)
    for e in tree.get("edges", []):
        rev[e["to"]].append(e["from"])
    return rev


def bfs_up(sig: str, rev, nodes, max_depth=16) -> list[str]:
    path, cur, seen = [sig], sig, {sig}
    while len(path) < max_depth:
        parents = [p for p in rev.get(cur, []) if p not in seen and p in nodes]
        if not parents:
            break
        cur = parents[0]
        seen.add(cur)
        path.append(cur)
    return list(reversed(path))


def analyse_target_direct(target: str, dex: Dex, tree: dict, node_idx, edges_graph) -> list[dict]:
    rev = build_rev_graph(tree)
    nodes = tree["nodes"]
    records, seen = [], set()
    for w in find_handler_widgets(target, dex, tree):
        comp, e, hc, hm = w["composable"], w["emit"], w["handler_class"], w["handler_method"]
        key = (comp, e.get("idx"))
        if key in seen:
            continue
        seen.add(key)
        chain = bfs_up(comp, rev, nodes)
        seq = []
        if hm and hm != target:
            seq.append({"method": hm, "role": "handler", "name": hc})
        if "->" in target and ")" in target:
            seq.append({"method": target, "role": "target", "name": target.split("->")[-1]})
        trig = {"screen": "(route-free: no navigation)", "event": "click", "kind": "ui-event",
                "widget": e.get("name") or short(e.get("callee", "")), "app_widget": short(comp),
                "text": e.get("text"), "widget_path": [short(x) for x in chain], "call": e.get("callee"),
                "handler": {"class": hc, "method": hm}}
        rec = analyse_path({"trigger": trig, "sequence": seq, "target": {"name": target}}, dex, tree, node_idx, edges_graph)
        rec["origin"] = "route-free"
        records.append(rec)
    return records


def _hop_name(trig: dict, i: int) -> str | None:
    orig = trig.get("widget_path_original") or []
    if 0 <= i < len(orig):
        nm = (orig[i] or "").rsplit(".", 1)[-1]
        if nm in ("invoke", "invokeSuspend", "<init>", ""):          # lambda glue: name by its class
            nm = (orig[i] or "").rsplit(".", 2)[0].rsplit(".", 1)[-1] if "." in (orig[i] or "") else nm
        return nm or None
    return None


def _onpath_anchors(gs: GuardScan, e: dict, seq: list) -> list[int]:
    """Instruction indices whose guards are on-path. For a method that calls the next unit, that is
    the call site. For the terminal handler/target, every app invoke in the region (the 'work')."""
    m, flow = gs.m, gs.flow
    call_pc = e.get("call_pc")
    if call_pc is not None:
        hit = next((i for i in m.ins if i.pc == call_pc), None)
        if hit is not None and hit.k in flow.pos:
            return [hit.k]
    # terminal: anchor on invokes that are not Compose/kotlin/coroutine glue
    out = []
    for i in flow.ins:
        if not i.op.startswith("invoke"):
            continue
        cls = i.arg.split("->")[0] if "->" in i.arg else ""
        if cls.startswith(("Lkotlin/", "Ljava/", "Landroidx/compose/", "Lkotlinx/coroutines/")):
            continue
        out.append(i.k)
    return out[:40]


def _dedupe(guards: list[dict]) -> list[dict]:
    seen, out = set(), []
    for g in guards:
        key = (g["stage"], g["where"], g.get("pc"), g["category"], g["variable"])
        if key in seen:
            continue
        seen.add(key)
        out.append(g)
    return out


def _verdict(guards: list[dict]) -> str:
    if any(g["category"] == "always-disabled" for g in guards):
        return "ALWAYS_DISABLED"
    blocking = [g for g in guards if g.get("blocking", True) and g["category"] != "loop"]
    if not blocking:
        return "UNGUARDED"                      # no condition blocks the trigger (or all either/or)
    if all(g["variable"] in ("", None) or g["category"] == "other" for g in blocking):
        return "OPAQUE_GUARD"
    return "GUARDED"


# ====================================================================== dex-graph-route driver
def run_dgr(apk: str, ui_tree: str, target: str, a, out_dir: Path) -> Path:
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    apk, ui_tree = str(Path(apk).resolve()), str(Path(ui_tree).resolve())
    if a.mapping:
        a.mapping = str(Path(a.mapping).resolve())
    cmd = [sys.executable, str(DGR / "dex_graph_route.py"), apk, ui_tree, "--target", target,
           "--out-dir", str(out_dir)]
    if a.mapping:
        cmd += ["--mapping", a.mapping]
    for pref in a.app_prefix:
        cmd += ["--app-prefix", pref]
    for c in a.case:
        cmd += ["--case", c]
    if a.name:
        cmd += ["--name", a.name]
    cmd += ["--max-paths", str(a.max_paths), "--variants", str(a.variants)]
    print("[ui-conditions] running dex-graph-route ...", file=sys.stderr)
    subprocess.run(cmd, check=True, cwd=str(DGR))
    hits = sorted(out_dir.glob("*.route-instr.json"), key=lambda q: q.stat().st_mtime)
    if not hits:
        sys.exit("dex-graph-route produced no route-instr.json")
    return hits[-1]


# ====================================================================== output
def markdown(stem: str, target: str, records: list[dict]) -> str:
    L = [f"# Guards on the calling graph of `{target}`", "", f"APK `{stem}`. {len(records)} route(s).", ""]
    for n, r in enumerate(records):
        w = r["widget"]
        wname = (w.get("app_widget_original") or w.get("app_widget") or w.get("sink_original") or w.get("sink") or "?")
        wname = wname.rsplit(".", 1)[-1] if "." in str(wname) else wname
        txt = f" '{w['text'][0]}'" if w.get("text") else ""
        L += [f"## Route {n}: {wname}{txt}  →  {r.get('target_name') or target}",
              "", f"- screen: `{w.get('screen')}`  ·  trigger: {w.get('family')}  ·  verdict: **{r['verdict']}**", ""]
        if not r["guards"]:
            L += ["_No guards: the widget triggers the target unconditionally._", ""]
            continue
        L += ["| # | stage | category | must hold (variable) | in | op | required |",
              "|---|---|---|---|---|---|---|"]
        for gi, g in enumerate(r["guards"], 1):
            L.append(f"| G{gi} | {g['stage']} | {g['category']} | {g['detail']} | "
                     f"`{g.get('where_name') or g['where']}` | `{g['op']}` | {g.get('required', g.get('shape',''))} |")
        L.append("")
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apk")
    ap.add_argument("ui_tree")
    ap.add_argument("--target", help="smali signature, e.g. 'Lcls;->m()Ljava/lang/Object;'")
    ap.add_argument("--route-json", help="reuse an existing dex-graph-route *.route-instr.json (skips dgr)")
    ap.add_argument("--mapping")
    ap.add_argument("--app-prefix", action="append", default=[])
    ap.add_argument("--name")
    ap.add_argument("--case", action="append", default=[])
    ap.add_argument("--max-paths", type=int, default=40)
    ap.add_argument("--variants", type=int, default=1)
    ap.add_argument("--out-dir", default="out")
    a = ap.parse_args()

    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if a.route_json:
        route_path = Path(a.route_json)
    else:
        if not a.target:
            sys.exit("--target is required (or pass --route-json)")
        route_path = run_dgr(a.apk, a.ui_tree, a.target, a, out / "routes")

    instr = json.loads(route_path.read_text())
    tree = json.loads(Path(a.ui_tree).read_text())
    node_idx = build_node_index(tree)
    edges_graph = build_edges_graph(tree)
    dex = Dex(a.apk)

    field_names = load_field_names(a.mapping) if a.mapping else {}
    all_out = {}
    for target, paths in instr.items():
        records = [analyse_path(p, dex, tree, node_idx, edges_graph) for p in paths.values()]
        if not records:
            print(f"[ui-conditions] no navigation route; trying route-free widget analysis for {target}",
                  file=sys.stderr)
            records = analyse_target_direct(target, dex, tree, node_idx, edges_graph)
        if field_names:
            relabel(records, field_names)
        all_out[target] = records
        stem = Path(a.ui_tree).name.replace(".ui-tree.json", "")
        # the output tag disambiguates merged-lambda targets (same sig, different case/name): prefer
        # the route-json stem (it carries dgr's --name), else the first record's resolved target name.
        if a.route_json:
            tag = Path(a.route_json).name.replace(".route-instr.json", "").split(".", 1)[-1]
        else:
            base = target.split("->")[0] + "_" + (target.split("->")[1].split("(")[0] if "->" in target else "t")
            nm = next((r.get("target_name") for r in records if r.get("target_name")), None)
            tag = base + (("_" + nm.rsplit(".", 1)[-1]) if nm and a.name else "")
        tag = "".join(ch if ch.isalnum() else "_" for ch in tag)[:70]
        (out / f"{stem}.{tag}.conditions.json").write_text(
            json.dumps({"apk": tree.get("apk"), "target": target, "routes": records}, indent=1, default=str))
        md = markdown(stem, target, records)
        (out / f"{stem}.{tag}.conditions.md").write_text(md)
        print(md)
        print(f"-> {out}/{stem}.{tag}.conditions.{{json,md}}")


if __name__ == "__main__":
    main()
