"""R8-proof body tokens of a composable, extracted the same way from library DEX (d8 of an AAR) and from an
R8 APK, for composables that have no group key of their own (non-restartable: Surface, Spacer, LaunchedEffect,
rememberSaveable, stringResource, ...).

Tokens (all survive R8: constants and platform names are never renamed):
  k:<int>     32-bit int constants (|v| >= 2^16) passed to a call: group keys of code inlined into the body and
              keys of the composable lambdas it creates (rememberComposableLambda(key, ...))
  s:<str>     string constants passed to a call / stored / returned
  p:<ref>     references to android.*, java.*, javax.* methods and fields
  t:<type>    parameter / return types that R8 cannot rename (non-int primitives, platform, kotlin FunctionN)
  c:<int>     group keys of the composables it calls (library side: resolved from callee names at index time;
              APK side: the callee boundary's first_key)
Calls R8 strips in release builds (Compose runtime -assumenosideeffects: sourceInformation*, traceEvent*,
isTraceInProgress) are ignored on both sides, together with their arguments.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # 1-compass-static: vendored uitree/

from uitree.dalvik import method_ref, parse_params, registers  # noqa: E402

STRIPPED = {"sourceInformation", "sourceInformationMarkerStart", "sourceInformationMarkerEnd",
            "traceEventStart", "traceEventEnd", "isTraceInProgress"}
PLATFORM = ("Landroid/", "Ljava/", "Ljavax/")
STABLE_TYPE = ("Landroid/", "Ljava/", "Ljavax/", "Lkotlin/jvm/functions/")
MIN_KEY = 1 << 16


def _lit(x):
    for op in x.get_operands():
        if getattr(op[0], "name", None) == "LITERAL":
            return op[1]
    return None


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= 1 << 31 else v


def _str(x):
    """const-string operand: (kind, string index, 'text') in androguard 4.1."""
    for op in x.get_operands():
        if len(op) == 3 and isinstance(op[2], str):
            return op[2]
    return None


def body_tokens(em, own_keys: set[int] = frozenset(), is_composer_call=None) -> tuple[set[str], list[str]]:
    """(tokens without c:, called method refs) for one method.

    own_keys: the method's own first/marker keys (library side), not counted as inner keys.
    is_composer_call(ref): optional, True for Composer-type calls (their int args are group keys too)."""
    toks: set[str] = set()
    callees: list[str] = []
    ps = parse_params(em.get_descriptor())
    ret = em.get_descriptor().replace(" ", "").rsplit(")", 1)[1]
    for t in ps + ["->" + ret]:
        base = t[2:] if t.startswith("->") else t
        if base in ("I",):
            continue
        if len(base) == 1 or base.startswith(STABLE_TYPE) or base.lstrip("[").startswith(STABLE_TYPE):
            toks.add(f"t:{t}")
    if em.get_code() is None:
        return toks, callees
    consts: dict[int, int] = {}
    strs: dict[int, str] = {}
    for x in em.get_instructions():
        op = x.get_name()
        regs = registers(x)
        if op.startswith("invoke"):
            ref = method_ref(x)
            if ref is None:
                continue
            if ref.name in STRIPPED:
                continue
            callees.append(ref.full)
            if ref.cls.startswith(PLATFORM):
                toks.add(f"p:{ref.cls}->{ref.name}")
            for a in regs:
                v = consts.get(a)
                if v is not None and abs(v) >= MIN_KEY and v not in own_keys:
                    toks.add(f"k:{v}")
                s = strs.get(a)
                if s:
                    toks.add(f"s:{s}")
            continue
        if op.startswith(("sget", "sput", "iget", "iput")):
            out = x.get_output()
            for part in out.split(", "):
                if part.startswith(PLATFORM) and "->" in part:
                    toks.add(f"p:{part.split(' ')[0]}")
            if op.startswith(("sput", "iput")) and regs and regs[0] in strs:
                toks.add(f"s:{strs[regs[0]]}")
        if op.startswith("return") and regs and regs[0] in strs:
            toks.add(f"s:{strs[regs[0]]}")
        if not regs or op.startswith(("if-", "iput", "sput", "aput", "return", "throw", "fill-", "monitor")):
            continue
        dst = regs[0]
        consts.pop(dst, None)
        strs.pop(dst, None)
        if op.startswith("const-string"):
            s = _str(x)
            if s:
                strs[dst] = s
        elif op.startswith("const") and not op.startswith(("const-class", "const-wide")):
            v = _lit(x)
            if v is not None:
                consts[dst] = _s32(v)
        elif op.startswith("move") and len(regs) > 1:
            if regs[1] in consts:
                consts[dst] = consts[regs[1]]
            if regs[1] in strs:
                strs[dst] = strs[regs[1]]
    return toks, callees
