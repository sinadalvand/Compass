#!/usr/bin/env python3
"""dex_seed — GAPS-C seed extraction (stratified random target methods per app).

Implements "GAPS-C Seed Extraction Procedure" (2026-11-08):

  step 1  enumerate every method with bytecode in release-noR8 (all classes*.dex)
  step 2  keep the app package, apply the exclusion list, annotate bucket + caller count
  step 3  stratified sample: n per app (default 50), proportional quotas (>=1 per non-empty
          bucket), candidates sorted by signature, one seeded RNG per app
  step 4  freeze: an existing seed_list.tsv is reused, never regenerated (unless --resample)
  step 5  map every seed into each R8 variant through its mapping.txt (reverse index,
          inline stacks, holder-qualified lines, residualsignature)
  step 6  verify against the variant APK and classify: present / merged / inlined / removed
  final   OUT/<app>/seed_manifest.tsv joins everything for release-R8full (one row per seed x target)
  extra   dispatch oracle: for present/merged seeds, the $r8$classId value(s) that select the
          seed inside a horizontally merged method (<variant>.dispatch.tsv, .classid-cases.tsv)

Stand-alone: Python 3.9+ standard library only (own DEX reader, no androguard).
Parallel: one process per app for steps 1-4, one process per (app, variant) for steps 5-6.

Usage
  python3 -I dex_seed.py --apks ../../temp/apks -o output            # all apps, all R8 variants
  python3 -I dex_seed.py --apks ../../temp/apks --apps dev.sina.toyapp --variants release-R8full
  python3 -I dex_seed.py ... -j 8 --n 50 --rng-seed 20261108 [--exclude-init] [--resample]

Inputs are only read. Outputs (per app under OUT/<app>/, plus OUT/summary.csv etc.) are
described in README.md.
"""
import argparse
import csv
import json
import os
import platform
import random
import re
import struct
import sys
import time
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed

VERSION = "1.2"
REFERENCE = "release-noR8"
R8_VARIANTS = ("release-R8", "release-R8full", "release-R8full-noobf")
BUCKETS = ("compose_lambda", "composable", "viewmodel", "data_repository", "component", "other")
STATUSES = ("present", "merged", "inlined", "removed")
HERE = os.path.dirname(os.path.abspath(__file__))

# --------------------------------------------------------------------------- exclusion list

LIB_PREFIXES = (
    "Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Ldalvik/", "Lsun/", "Lkotlin/", "Lkotlinx/",
    "Lorg/intellij/", "Lorg/jetbrains/", "Lorg/json/", "Lorg/xmlpull/", "Lorg/w3c/", "Lcom/google/",
    "Lcom/squareup/", "Lokhttp3/", "Lokio/", "Lretrofit2/", "Ldagger/", "Lhilt_aggregated_deps/",
    "Lio/reactivex/", "Lcoil/", "Lcom/bumptech/", "Lorg/koin/", "Ltimber/",
)

# (rule name, predicate on (top-level simple name, full simple name, package path))
CLASS_RULES = [
    ("R", lambda top, full, pkg: top == "R"),
    ("BuildConfig", lambda top, full, pkg: top == "BuildConfig"),
    ("Manifest", lambda top, full, pkg: top == "Manifest"),
    ("Hilt_*/Dagger*", lambda top, full, pkg: top.startswith("Hilt_") or top.startswith("Dagger")),
    ("*_Factory*/*_Provide*Factory/*_MembersInjector*",
     lambda top, full, pkg: "_Factory" in full or "_MembersInjector" in full or
     re.search(r"_Provide\w*Factory", full) is not None),
    ("*_HiltModules*/*_GeneratedInjector*/*_ComponentTreeDeps*",
     lambda top, full, pkg: any(s in full for s in ("_HiltModules", "_GeneratedInjector", "_ComponentTreeDeps"))),
    ("*_Impl", lambda top, full, pkg: top.endswith("_Impl")),
    ("*$$serializer", lambda top, full, pkg: full.endswith("$$serializer")),
    ("DataBinding", lambda top, full, pkg: top in ("DataBinderMapperImpl", "DataBindingTriggerBackdoor") or
     ("/databinding/" in "/" + pkg + "/" and (top.endswith("Binding") or top.endswith("BindingImpl")))),
    ("*Directions/*Args", lambda top, full, pkg: top.endswith("Directions") or top.endswith("Args")),
    ("*$Creator", lambda top, full, pkg: full.endswith("$Creator")),
    ("ComposableSingletons$*", lambda top, full, pkg: top.startswith("ComposableSingletons$")
     or full.startswith("ComposableSingletons$")),
    ("LiveLiterals$*", lambda top, full, pkg: full.startswith("LiveLiterals$")),
    ("*$$ExternalSynthetic*", lambda top, full, pkg: "$$ExternalSynthetic" in full),
    ("*$$Lambda$*", lambda top, full, pkg: "$$Lambda$" in full or "-$$Lambda$" in full),
    ("*$WhenMappings", lambda top, full, pkg: full.endswith("$WhenMappings")),
    ("*$DefaultImpls", lambda top, full, pkg: full.endswith("$DefaultImpls")),
]

METHOD_EXACT = {
    "<clinit>", "copy", "equals", "hashCode", "toString", "values", "valueOf", "getEntries", "$values",
    "writeToParcel", "describeContents", "newArray", "createFromParcel", "getStable", "$stable",
}


def method_rule(name, exclude_init):
    # Kotlin inline-class name mangling: 'component22-0d7_KjU', 'copy-jXw82LU', 'equals-impl0'
    base = name.split("-", 1)[0] if "-" in name and not name.startswith("$") else name
    if base in METHOD_EXACT:
        return base
    if name.startswith("access$"):
        return "access$*"
    if name.endswith("$default"):
        return "*$default"
    if re.fullmatch(r"component\d+", base):
        return "componentN"
    # extra (not in the procedure's list): D8 lambda forwarders (invoke + return only) and
    # Kotlin's empty `$annotations` holder methods; both are synthetic like access$*
    if name.startswith("$r8$lambda$"):
        return "extra:$r8$lambda$*"
    if name.endswith("$annotations"):
        return "extra:*$annotations"
    if exclude_init and name == "<init>":
        return "<init>"
    return None


def class_rule(desc):
    """desc 'Lcom/a/B$c;' -> rule name or None."""
    path = desc[1:-1]
    pkg, _, full = path.rpartition("/")
    top = full.split("$", 1)[0] or full
    for name, pred in CLASS_RULES:
        if pred(top, full, pkg):
            return name
    return None


# --------------------------------------------------------------------------- descriptors

PRIM_J2D = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
            "int": "I", "long": "J", "float": "F", "double": "D"}
PRIM_D2J = {v: k for k, v in PRIM_J2D.items()}


def java_to_desc(t, rename=None):
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2]
    if t in PRIM_J2D:
        base = PRIM_J2D[t]
    else:
        if rename:
            t = rename(t)
        base = "L" + t.replace(".", "/") + ";"
    return "[" * dims + base


def desc_types(desc):
    """'(ILa/B;)V' -> (['int', 'a.B'], 'void')"""
    m = re.match(r"^\((.*)\)(.+)$", desc)

    def one(s, i):
        dims = 0
        while s[i] == "[":
            dims += 1
            i += 1
        if s[i] == "L":
            j = s.index(";", i)
            t, i = s[i + 1:j].replace("/", "."), j + 1
        else:
            t, i = PRIM_D2J[s[i]], i + 1
        return t + "[]" * dims, i

    args, s, i = [], m.group(1), 0
    while i < len(s):
        t, i = one(s, i)
        args.append(t)
    return args, one(m.group(2), 0)[0]


def split_sig(sig):
    """'La/B;->m(I)V' -> ('a.B', 'm', '(I)V')"""
    cls, rest = sig.split(";->", 1)
    name, desc = rest.split("(", 1)
    return cls[1:].replace("/", "."), name, "(" + desc


def simple(t):
    return re.split(r"[.$]", t.rstrip("[]"))[-1]


# --------------------------------------------------------------------------- DEX reader

def _uleb(b, o):
    r = s = 0
    while True:
        x = b[o]
        o += 1
        r |= (x & 0x7F) << s
        if x < 0x80:
            return r, o
        s += 7


def _op_units():
    t = [1] * 256
    for a, b, n in [(0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2), (0x06, 0x06, 3), (0x08, 0x08, 2),
                    (0x09, 0x09, 3), (0x13, 0x13, 2), (0x14, 0x14, 3), (0x15, 0x16, 2), (0x17, 0x17, 3),
                    (0x18, 0x18, 5), (0x19, 0x1A, 2), (0x1B, 0x1B, 3), (0x1C, 0x1C, 2), (0x1F, 0x20, 2),
                    (0x22, 0x23, 2), (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2A, 0x2C, 3), (0x2D, 0x3D, 2),
                    (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2), (0xD0, 0xE2, 2),
                    (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2)]:
        for i in range(a, b + 1):
            t[i] = n
    return t


OP_UNITS = _op_units()


def _sleb(b, o):
    r = s = 0
    while True:
        x = b[o]
        o += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            if x & 0x40:
                r -= 1 << s
            return r, o
IGET_NARROW = frozenset((0x52, 0x55, 0x56, 0x57, 0x58))   # iget, -boolean, -byte, -char, -short
INVOKE_OPS = frozenset(list(range(0x6E, 0x73)) + list(range(0x74, 0x79)) + [0xFA, 0xFB])


class Dex:
    """All classes*.dex of an APK. methods: smali sig -> has_code; supers: class -> superclass.
    With want_callers, `callers` maps a callee smali sig (only those accepted by callee_filter)
    to the set of distinct caller sigs that invoke it."""

    def __init__(self, apk, want_callers=False, callee_filter=None, keep_code=False):
        self.methods, self.supers, self.classes = {}, {}, set()
        self.keep_code, self.code, self._bufs = keep_code, {}, []   # sig -> (buf idx, code_off)
        self._fields = []                                           # per buf: [(class, name, type)]
        self.by_head = defaultdict(list)   # 'Lc;->name' -> [sig]
        self.callers = defaultdict(set)
        self.dex_files = []
        with zipfile.ZipFile(apk) as z:
            names = sorted((n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)),
                           key=lambda n: int(re.sub(r"\D", "", n) or 1))
            for n in names:
                self.dex_files.append(n)
                b = z.read(n)
                if keep_code:
                    self._bufs.append(b)
                self._load(b, want_callers, callee_filter)

    def _load(self, b, want_callers, callee_filter):
        u32 = lambda o: struct.unpack_from("<I", b, o)[0]
        u16 = lambda o: struct.unpack_from("<H", b, o)[0]
        ns, so, nt, to = u32(0x38), u32(0x3C), u32(0x40), u32(0x44)
        np_, po, nm, mo, nc, co = u32(0x48), u32(0x4C), u32(0x58), u32(0x5C), u32(0x60), u32(0x64)
        strings = []
        for i in range(ns):
            off = u32(so + 4 * i)
            _, off = _uleb(b, off)
            raw = b[off:b.index(0, off)].replace(b"\xc0\x80", b"\x00")
            try:
                strings.append(raw.decode("utf-8", errors="surrogatepass"))
            except UnicodeDecodeError:
                strings.append(raw.decode("utf-8", errors="replace"))
        types = [strings[u32(to + 4 * i)] for i in range(nt)]
        protos = []
        for i in range(np_):
            base = po + 12 * i
            poff = u32(base + 8)
            params = "".join(types[u16(poff + 4 + 2 * k)] for k in range(u32(poff))) if poff else ""
            protos.append(f"({params}){types[u32(base + 4)]}")
        mids = [f"{types[u16(mo + 8 * i)]}->{strings[u32(mo + 8 * i + 4)]}{protos[u16(mo + 8 * i + 2)]}"
                for i in range(nm)]
        if self.keep_code:   # field_ids, for the classId dispatch oracle: (class, name, type)
            nf, fo = u32(0x50), u32(0x54)
            self._fields.append([(types[u16(fo + 8 * i)], strings[u32(fo + 8 * i + 4)], types[u16(fo + 8 * i + 2)])
                                 for i in range(nf)])
        wanted = None
        if want_callers:
            wanted = [callee_filter(s) for s in mids] if callee_filter else [True] * nm
            units = memoryview(b if len(b) % 2 == 0 else b + b"\0").cast("H")
        for i in range(nc):
            base = co + 32 * i
            cls = types[u32(base)]
            sup = u32(base + 8)
            self.classes.add(cls)
            if sup != 0xFFFFFFFF:
                self.supers.setdefault(cls, types[sup])
            cdo = u32(base + 24)
            if not cdo:
                continue
            off = cdo
            sf, off = _uleb(b, off)
            inf, off = _uleb(b, off)
            dm, off = _uleb(b, off)
            vm, off = _uleb(b, off)
            for _ in range(sf + inf):
                _, off = _uleb(b, off)
                _, off = _uleb(b, off)
            for cnt in (dm, vm):
                idx = 0
                for _ in range(cnt):
                    d, off = _uleb(b, off)
                    idx += d
                    _, off = _uleb(b, off)
                    code_off, off = _uleb(b, off)
                    sm = mids[idx]
                    if sm in self.methods:
                        continue
                    self.methods[sm] = bool(code_off)
                    self.by_head[sm.split("(", 1)[0]].append(sm)
                    if code_off and self.keep_code:
                        self.code[sm] = (len(self._bufs) - 1, code_off)
                    if code_off and want_callers:
                        self._scan(units, code_off, u32(code_off + 12), sm, mids, wanted)

    def _scan(self, units, code_off, insns, caller, mids, wanted):
        pc, base, end = 0, (code_off + 16) // 2, insns
        callers = self.callers
        while pc < end:
            unit = units[base + pc]
            op = unit & 0xFF
            if op == 0:
                if unit == 0x0100:
                    pc += units[base + pc + 1] * 2 + 4
                    continue
                if unit == 0x0200:
                    pc += units[base + pc + 1] * 4 + 2
                    continue
                if unit == 0x0300:
                    width = units[base + pc + 1]
                    size = units[base + pc + 2] | (units[base + pc + 3] << 16)
                    pc += (size * width + 1) // 2 + 4
                    continue
            elif op in INVOKE_OPS:
                midx = units[base + pc + 1]
                if wanted[midx]:
                    callers[mids[midx]].add(caller)
            pc += OP_UNITS[op]

    # ---- inline oracle: line table + instruction boundaries (variant APK only) ---------------
    def positions(self, sig):
        """-> (insns_size, [(pc, line)]) from debug_info_item, or None. In R8 output the dex line
        is the residual position that mapping.txt ranges (a:b:) refer to."""
        ent = self.code.get(sig)
        if not ent:
            return None
        b, co = self._bufs[ent[0]], ent[1]
        dbg, insns = struct.unpack_from("<I", b, co + 8)[0], struct.unpack_from("<I", b, co + 12)[0]
        table = []
        if dbg:
            line, off = _uleb(b, dbg)
            nparams, off = _uleb(b, off)
            for _ in range(nparams):
                _, off = _uleb(b, off)
            addr = 0
            while True:
                op = b[off]
                off += 1
                if op == 0x00:
                    break
                if op == 0x01:
                    d, off = _uleb(b, off)
                    addr += d
                elif op == 0x02:
                    d, off = _sleb(b, off)
                    line += d
                elif op == 0x03:
                    for _ in range(3):
                        _, off = _uleb(b, off)
                elif op == 0x04:
                    for _ in range(4):
                        _, off = _uleb(b, off)
                elif op in (0x05, 0x06, 0x09):
                    _, off = _uleb(b, off)
                elif op in (0x07, 0x08):
                    pass
                else:
                    adj = op - 0x0A
                    line += -4 + adj % 15
                    addr += adj // 15
                    table.append((addr, line))
        return insns, table

    def instructions(self, sig):
        """-> [(pc, units, is_payload)]"""
        b, co = self._bufs[self.code[sig][0]], self.code[sig][1]
        insns = struct.unpack_from("<I", b, co + 12)[0]
        base, out, pc = co + 16, [], 0
        h = lambda k: struct.unpack_from("<H", b, base + 2 * k)[0]
        while pc < insns:
            unit = h(pc)
            if unit == 0x0100:
                n, pay = h(pc + 1) * 2 + 4, True
            elif unit == 0x0200:
                n, pay = h(pc + 1) * 4 + 2, True
            elif unit == 0x0300:
                n, pay = (struct.unpack_from("<I", b, base + 2 * pc + 4)[0] * h(pc + 1) + 1) // 2 + 4, True
            else:
                n, pay = OP_UNITS[unit & 0xFF], False
            out.append((pc, n, pay))
            pc += n
        return out

    def pc_ranges(self, sig, spans_pos):
        """Executable [start, end) code-unit ranges of `sig` whose position lies in any of
        spans_pos [(s, e)]. Clipped to instructions; switch/array payloads excluded.
        -> (ranges, source) with source 'line_table', or 'native_pc' when the method has no line
        table: R8 (min_api >= 26) then drops debug info and mapping positions ARE dex pcs
        (ART reports the pc as line). -> (None, reason) when the method has no code."""
        p = self.positions(sig)
        if not p:
            return None, "no code"
        insns, table = p
        if not table:
            out = []
            for ipc, n, pay in self.instructions(sig):
                if pay or not any(s <= ipc <= e for s, e in spans_pos):
                    continue
                if out and out[-1][1] == ipc:
                    out[-1][1] = ipc + n
                else:
                    out.append([ipc, ipc + n])
            return out, "native_pc"
        spans = []
        for i, (pc, line) in enumerate(table):
            if any(s <= line <= e for s, e in spans_pos):
                end = table[i + 1][0] if i + 1 < len(table) else insns
                if end > pc:
                    spans.append((pc, end))
        out = []
        if spans:
            for ipc, n, pay in self.instructions(sig):
                if pay or not any(a <= ipc < z for a, z in spans):
                    continue
                if out and out[-1][1] == ipc:
                    out[-1][1] = ipc + n
                else:
                    out.append([ipc, ipc + n])
        return out, "line_table"

    def classid_switch(self, sig, field_name):
        """Horizontal class merging dispatch. R8 gives the merged class a synthesized
        `int $r8$classId` field (residual name `field_name`) and the merged method switches on
        it: `iget[-byte|-short|-char|-boolean] vA, vThis, LOwner;.field` ... then
        `packed-switch|sparse-switch vA` or `if-eqz|if-nez vA`.
        -> (field smali, [(key, target pc)]) for the first such dispatch, or None. key is a
        classId, or "not a,b,..." for the default branch (fall-through, which R8 gives the last
        merged class) and for the non-zero side of if-eqz / if-nez."""
        ent = self.code.get(sig)
        if not ent:
            return None
        b, co = self._bufs[ent[0]], ent[1]
        fields = self._fields[ent[0]]
        owner = sig.split("->", 1)[0]
        base = co + 16
        h = lambda k: struct.unpack_from("<H", b, base + 2 * k)[0]
        i32 = lambda k: struct.unpack_from("<i", b, base + 2 * k)[0]
        loaded = {}                       # register -> pc of the iget of the classId field
        for pc, n, pay in self.instructions(sig):
            if pay:
                continue
            unit = h(pc)
            op = unit & 0xFF
            if op in IGET_NARROW:         # iget* vA, vB, field@CCCC (22c)
                fcls, fname, ftype = fields[h(pc + 1)]
                reg = (unit >> 8) & 0xF
                if fcls == owner and fname == field_name and ftype in "IBSCZ":
                    loaded[reg] = f"{owner}->{field_name}:{ftype}"
                else:
                    loaded.pop(reg, None)
            elif op in (0x38, 0x39) and (unit >> 8) in loaded:   # if-eqz / if-nez vAA, +BBBB (21t)
                tgt, fall = pc + struct.unpack_from("<h", b, base + 2 * (pc + 1))[0], pc + 2
                zero, other = (tgt, fall) if op == 0x38 else (fall, tgt)
                return loaded[unit >> 8], [(0, zero), ("not 0", other)]
            elif op in (0x2B, 0x2C) and (unit >> 8) in loaded:   # packed/sparse-switch vAA, +BBBBBBBB
                p = pc + i32(pc + 1)
                size = h(p + 1)
                if op == 0x2B and h(p) == 0x0100:
                    first = i32(p + 2)
                    cases = [(first + k, pc + i32(p + 4 + 2 * k)) for k in range(size)]
                elif op == 0x2C and h(p) == 0x0200:
                    cases = [(i32(p + 2 + 2 * k), pc + i32(p + 2 + 2 * (size + k))) for k in range(size)]
                else:
                    return None
                return loaded[unit >> 8], cases + [("not " + ",".join(str(c[0]) for c in cases), pc + 3)]
        return None

    def line_at(self, sig, pc):
        """Residual position of `pc`: the dex line from the line table, or the pc itself when
        the method has no line table (R8 then writes dex pcs as mapping positions)."""
        p = self.positions(sig)
        if not p or not p[1]:
            return pc
        line = None
        for a, ln in p[1]:
            if a > pc:
                break
            line = ln
        return line

    def chain(self, cls, limit=40):
        out = []
        while cls in self.supers and len(out) < limit:
            cls = self.supers[cls]
            out.append(cls)
        return out


# --------------------------------------------------------------------------- input discovery

def find_variant_files(app_dir, variant):
    d = os.path.join(app_dir, variant)
    if not os.path.isdir(d):
        return None
    files = {"dir": d}
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        if not os.path.isfile(p):
            continue
        if f.endswith(".apk"):
            files["apk"] = p
        elif f.endswith("-mapping.txt"):
            files["mapping"] = p
        elif f.endswith("-usage.txt"):
            files["usage"] = p
    return files


def load_packages(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path) as fh:
        return {k: v for k, v in json.load(fh).items() if not k.startswith("_")}


# --------------------------------------------------------------------------- steps 1-2: candidates

COMPOSER = "Landroidx/compose/runtime/Composer;"
LAMBDA_SUPERS = {"Lkotlin/jvm/internal/Lambda;", "Lkotlin/coroutines/jvm/internal/SuspendLambda;",
                 "Lkotlin/coroutines/jvm/internal/RestrictedSuspendLambda;",
                 "Lkotlin/jvm/internal/FunctionReferenceImpl;", "Lkotlin/jvm/internal/FunctionReference;"}
COMPONENT_SUPERS = {"Landroid/app/Activity;", "Landroid/app/Service;", "Landroid/content/BroadcastReceiver;"}
DATA_SEGMENTS = {"data", "repository", "repositories", "repo", "database", "db", "datasource", "network",
                 "remote", "local", "api", "dao", "entity", "entities", "dto", "persistence", "storage"}
DATA_SUFFIXES = ("Repository", "RepositoryImpl", "Repo", "RepoImpl", "Dao", "DataSource", "Database",
                 "Api", "ApiService", "Dto", "Entity", "Store", "DataStore")


def top_class(cls_desc):
    return cls_desc.split("$", 1)[0] + (";" if "$" in cls_desc else "")


def is_lambda(sig, cls, name, dex):
    if "$lambda$" in name or name.startswith("lambda$"):
        return True
    if name in ("invoke", "invokeSuspend"):
        if any(s in LAMBDA_SUPERS for s in dex.chain(cls)):
            return True
        if re.search(r"\$\d+(\$|;)", cls):  # anonymous / lambda class  Foo$bar$1
            return True
    return False


def bucket_of(sig, cls, name, desc, dex, composable_hosts):
    lam = is_lambda(sig, cls, name, dex)
    has_composer = COMPOSER in desc
    top = top_class(cls)
    if has_composer and not lam:
        return "composable"
    if lam and (has_composer or top in composable_hosts):
        return "compose_lambda"
    chain_top = [top] + dex.chain(top)
    if top.endswith("ViewModel;") or "Landroidx/lifecycle/ViewModel;" in chain_top:
        return "viewmodel"
    if any(c in COMPONENT_SUPERS for c in chain_top):
        return "component"
    path = top[1:-1]
    segs = set(path.split("/")[:-1])
    if segs & DATA_SEGMENTS or path.rsplit("/", 1)[-1].endswith(DATA_SUFFIXES):
        return "data_repository"
    return "other"


def build_candidates(apk, prefixes, exclude_init):
    pref = tuple("L" + p.replace(".", "/") + "/" for p in prefixes)
    lib = tuple(l for l in LIB_PREFIXES if not any(p.startswith(l) for p in pref))
    in_app = lambda s: s.startswith(pref)
    dex = Dex(apk, want_callers=True, callee_filter=in_app)
    excluded = []        # (sig, rule)
    kept = []
    no_code = 0
    composable_hosts = set()
    for sig in dex.methods:
        if in_app(sig) and COMPOSER in sig.split("(", 1)[1]:
            composable_hosts.add(top_class(sig.split("->", 1)[0]))
    for sig, has_code in dex.methods.items():
        if not in_app(sig):
            continue
        if not has_code:
            no_code += 1
            continue
        cls, rest = sig.split("->", 1)
        name, desc = rest.split("(", 1)
        rule = None
        if cls.startswith(lib):
            rule = "package:" + next(l for l in lib if cls.startswith(l))
        rule = rule or class_rule(cls) or method_rule(name, exclude_init)
        if rule:
            excluded.append((sig, rule))
            continue
        kept.append((sig, bucket_of(sig, cls, name, "(" + desc, dex, composable_hosts),
                     len(dex.callers.get(sig, ()))))
    kept.sort()
    excluded.sort()
    stats = {"dex_files": dex.dex_files, "methods_total": len(dex.methods),
             "in_app_methods": sum(1 for s in dex.methods if in_app(s)),
             "in_app_without_code": no_code, "excluded": len(excluded), "candidates": len(kept),
             "excluded_by_rule": dict(Counter(r for _, r in excluded).most_common()),
             "lib_prefixes_skipped_for_app_package": [l for l in LIB_PREFIXES if l not in lib]}
    return kept, excluded, stats


# --------------------------------------------------------------------------- step 3: sampling

def quotas(sizes, n):
    """sizes: {bucket: count}. Proportional quotas, >=1 per non-empty bucket, sum == n."""
    total = sum(sizes.values())
    nonempty = [b for b in BUCKETS if sizes.get(b)]
    if total <= n:
        return {b: sizes[b] for b in nonempty}
    ideal = {b: n * sizes[b] / total for b in nonempty}
    q = {b: max(1, int(ideal[b])) for b in nonempty}
    while sum(q.values()) > n:  # only possible through the >=1 floor
        b = max((b for b in nonempty if q[b] > 1), key=lambda b: (q[b] - ideal[b], -BUCKETS.index(b)))
        q[b] -= 1
    while sum(q.values()) < n:
        b = max((b for b in nonempty if q[b] < sizes[b]), key=lambda b: (ideal[b] - q[b], -BUCKETS.index(b)))
        q[b] += 1
    return q


def sample(cands, n, rng_seed, app):
    by_b = defaultdict(list)
    for c in sorted(cands):
        by_b[c[1]].append(c)
    q = quotas({b: len(v) for b, v in by_b.items()}, n)
    rng = random.Random(f"{rng_seed}:{app}")  # one seeded RNG per app; str seeds are stable across runs
    chosen = []
    for b in BUCKETS:
        if q.get(b):
            chosen += rng.sample(by_b[b], q[b])
    chosen.sort()
    return [(f"{app}-{i:03d}", *c) for i, c in enumerate(chosen)], q


# --------------------------------------------------------------------------- tsv helpers

def write_tsv(path, header, rows):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def read_tsv(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def write_seed(path, sigs):
    with open(path, "w") as fh:
        fh.write("".join(s + "\n" for s in sigs))


# --------------------------------------------------------------------------- task A: reference

def task_reference(app, apks_dir, out_dir, prefixes, n, rng_seed, exclude_init, resample):
    t0 = time.time()
    app_out = os.path.join(out_dir, app)
    os.makedirs(app_out, exist_ok=True)
    ref = find_variant_files(os.path.join(apks_dir, app), REFERENCE)
    if not ref or "apk" not in ref:
        return {"app": app, "error": f"no {REFERENCE} APK"}
    cands, excluded, stats = build_candidates(ref["apk"], prefixes, exclude_init)
    write_tsv(os.path.join(app_out, "candidates.tsv"), ["signature", "bucket", "callers"], cands)
    write_tsv(os.path.join(app_out, "excluded.tsv"), ["signature", "rule"], excluded)
    seed_path = os.path.join(app_out, "seed_list.tsv")
    cand_idx = {c[0]: c for c in cands}
    notes = []
    if os.path.exists(seed_path) and not resample:
        seeds = [(r["id"], r["signature"], r["bucket"], int(r["callers"])) for r in read_tsv(seed_path)]
        frozen = True
        missing = [s[1] for s in seeds if s[1] not in cand_idx]
        if missing:
            notes.append(f"{len(missing)} frozen seeds are no longer candidates (APK changed?)")
        try:
            with open(os.path.join(app_out, "app_meta.json")) as fh:
                old = json.load(fh)              # n / RNG seed the frozen list was drawn with
            n, rng_seed = old.get("n", n), old.get("rng_seed", rng_seed)
        except (OSError, ValueError):
            pass
        cnt = Counter(s[2] for s in seeds)
        q = {b: cnt[b] for b in BUCKETS if cnt.get(b)}
    else:
        seeds, q = sample(cands, n, rng_seed, app)
        frozen = False
        write_tsv(seed_path, ["id", "signature", "bucket", "callers"], seeds)
    write_seed(os.path.join(app_out, f"{REFERENCE}.seed"), [s[1] for s in seeds])
    meta = {"app": app, "package_prefixes": prefixes, "reference_apk": os.path.relpath(ref["apk"], apks_dir),
            **stats, "candidates_by_bucket": dict(Counter(c[1] for c in cands)),
            "candidates_zero_callers": sum(1 for c in cands if c[2] == 0),
            "n": n, "rng_seed": rng_seed, "sampled": len(seeds), "quota": q, "seed_list_reused": frozen, "notes": notes,
            "seconds": round(time.time() - t0, 2)}
    with open(os.path.join(app_out, "app_meta.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
    return meta


# --------------------------------------------------------------------------- steps 5-6: mapping

CLASS_RE = re.compile(r"^(\S+) -> (\S+):$")
METHOD_RE = re.compile(r"^\s+(?:(\d+):(\d+):)?(\S+) (\S+)\((.*?)\)(?::(\d+)(?::(\d+))?)? -> (\S+)$")
RSIG_ID = "com.android.tools.r8.residualsignature"
CLASSID_FIELD = "$r8$classId"
# R8 appends a pseudo class 'ComposeStackTrace -> $$compose:' that maps composable functions to
# Compose group keys (m$<key>) for stack-trace retracing. It is not a dex class: skip it.
COMPOSE_PSEUDO = "$$compose"


class Mapping:
    """Reverse index of mapping.txt for the given method names only (speed)."""

    def __init__(self, path, wanted_names):
        self.header, self.o2r = {}, {}
        self.groups = []                       # (block_orig, block_res, [line dicts])
        self.by_key = defaultdict(list)        # (holder, name) -> [(gi, pos)]
        self.rsig = {}                         # (block_orig, holder, name, args, ret, res) -> desc
        self.rsig_block = defaultdict(set)     # (block_orig, res) -> {desc}
        self.compose_keys = False
        self.classid = {}                      # residual class -> residual name of $r8$classId
        self.outer = defaultdict(list)         # (residual class, residual method) -> [(s, e, holder, name, args)]
        cur, group, key, last = None, [], None, None

        def flush():
            nonlocal group
            if group and group[-1]["s"] is not None:   # outermost frame of every line range (all names)
                o, top = group[-1], group[-1]
                if len(group) > 1:
                    i = group[-2]   # synthesized merge dispatcher: a same-named sibling's body one frame in
                    if top["ol"] == "0" and top["ol2"] is None and i["name"] == top["name"] and \
                            i["holder"] != top["holder"] and len(i["args"]) == len(top["args"]):
                        o = i
                # (s, e, holder, name, args, outermost line dict for the residual descriptor, block)
                self.outer[(cur[1], o["res"])].append((o["s"], o["e"], o["holder"], o["name"], o["args"],
                                                       top, cur[0]))
            if group and any(l["name"] in wanted_names for l in group):
                gi = len(self.groups)
                self.groups.append((cur[0], cur[1], group))
                for p, l in enumerate(group):
                    self.by_key[(l["holder"], l["name"])].append((gi, p))
            group = []

        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                if raw.startswith("#"):
                    body = raw[1:].strip()
                    if ":" in body and not body.startswith("{") and cur is None:
                        k, v = body.split(":", 1)
                        self.header[k.strip()] = v.strip()
                    continue
                if raw[0] not in " \t":
                    m = CLASS_RE.match(raw.rstrip("\n"))
                    if m:
                        flush()
                        key, last = None, None
                        if m.group(2) == COMPOSE_PSEUDO:   # Compose stack-trace group keys, not dex code
                            cur = None
                            self.compose_keys = True
                            continue
                        cur = (m.group(1), m.group(2))
                        self.o2r[cur[0]] = cur[1]
                    continue
                if cur is None:
                    continue
                st = raw.strip()
                if st.startswith("#"):
                    if last is not None and RSIG_ID in st:
                        try:
                            sig = json.loads(st[1:].strip()).get("signature")
                        except json.JSONDecodeError:
                            sig = None
                        if sig:
                            last["rsig"] = sig
                            self.rsig[(cur[0], last["holder"], last["name"], last["args"], last["ret"],
                                       last["res"])] = sig
                            self.rsig_block[(cur[0], last["res"])].add(sig)
                    continue
                if "(" not in st:      # field
                    if CLASSID_FIELD in st and " -> " in st:   # horizontal class merging dispatch field
                        self.classid[cur[1]] = st.rsplit(" -> ", 1)[1].strip()
                    flush()
                    key, last = None, None
                    continue
                m = METHOD_RE.match(raw.rstrip("\n"))
                if not m:
                    continue
                s, e, ret, qname, args, ol, ol2, res = m.groups()
                if "." in qname:
                    holder, name = qname.rsplit(".", 1)
                    if "." not in holder and "." in cur[0]:   # synthetics sometimes use simple names
                        holder = cur[0].rsplit(".", 1)[0] + "." + holder
                else:
                    holder, name = cur[0], qname
                ln = {"holder": holder, "name": name, "args": tuple(a for a in args.split(",") if a),
                      "ret": ret, "res": res, "rsig": None, "ol": ol, "ol2": ol2,
                      "s": int(s) if s is not None else None, "e": int(e) if e is not None else None}
                k = (s, e, res) if s is not None else None
                if k is not None and k == key:
                    group.append(ln)
                else:
                    flush()
                    group = [ln]
                key = k
                if k is None:
                    flush()
                last = ln
        flush()

    def rename(self, cls):
        return self.o2r.get(cls, cls)


def load_usage(path):
    """-> (removed classes, {(class, name)})"""
    classes, members, cur = set(), set(), None
    if not path:
        return classes, members
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            if line[0] not in " \t":
                if line.endswith(":"):
                    cur = line[:-1].strip()
                else:
                    classes.add(line.strip())
                    cur = None
            elif cur:
                m = re.search(r"([\w$<>]+)\(", line)
                if m:
                    members.add((cur, m.group(1)))
    return classes, members


def same_args(a, b):
    return tuple(a) == tuple(b) or (len(a) == len(b) and all(simple(x) == simple(y) for x, y in zip(a, b)))


def resolve_residual(borig, bres, ln, mp, dex):
    """Residual (dex) method of a group's last mapping line, confirmed in the APK.
    -> (smali, descriptor_source) or None"""
    head = f"L{bres.replace('.', '/')};->{ln['res']}"
    cands = []
    rs = ln["rsig"] or mp.rsig.get((borig, ln["holder"], ln["name"], ln["args"], ln["ret"], ln["res"]))
    if rs:
        cands.append((head + rs, "residualsignature"))
    cands.append((head + "(" + "".join(java_to_desc(a, mp.rename) for a in ln["args"]) + ")" +
                  java_to_desc(ln["ret"], mp.rename), "renamed_descriptor"))
    cands += [(head + s, "block_residualsignature") for s in sorted(mp.rsig_block.get((borig, ln["res"]), ()))]
    hit = next(((s, src) for s, src in cands if s in dex.methods), None)
    if hit is None and not rs:
        same = dex.by_head.get(head, [])
        if len(same) == 1:   # descriptor changed without residualsignature: unique class+name
            hit = (same[0], "unique_class_and_name")
    return hit


def map_seed(sig, mp, dex, usage):
    """-> (variant_sig, status, detail, inline_hits)
    inline_hits: [(borig, bres, host_last_line, (s, e))] when the seed only survives inlined."""
    cls, name, desc = split_sig(sig)
    args, ret = desc_types(desc)
    args = tuple(args)
    residual, inlined_into = [], []
    for gi, pos in mp.by_key.get((cls, name), ()):
        borig, bres, group = mp.groups[gi]
        ln = group[pos]
        if not (same_args(ln["args"], args) and (ln["ret"] == ret or simple(ln["ret"]) == simple(ret))):
            continue
        last = group[-1]
        span = (ln["s"], ln["e"])
        if pos == len(group) - 1 or (last["holder"] == cls and last["name"] == name and
                                     len(last["args"]) == len(args)):
            residual.append((borig, bres, last, span))
        else:
            inlined_into.append((borig, bres, last, span))
    for borig, bres, ln, _ in residual:
        hit = resolve_residual(borig, bres, ln, mp, dex)
        if hit:
            owner_moved = borig != cls
            return hit[0], "merged" if owner_moved else "present", \
                hit[1] + (f"; owner {borig}" if owner_moved else ""), []
    if residual:
        r = residual[0]
        return "", "removed", f"mapped to L{r[1].replace('.', '/')};->{r[2]['res']} but not in APK", []
    if inlined_into:
        callers = sorted({f"L{b.replace('.', '/')};->{l['res']}" for _, b, l, _ in inlined_into})
        return "", "inlined", "into " + ", ".join(callers[:5]) + \
            (f" (+{len(callers) - 5})" if len(callers) > 5 else ""), inlined_into
    # no member line at all: confirm directly in the APK before calling it removed
    direct = "L" + mp.rename(cls).replace(".", "/") + ";->" + name + \
             "(" + "".join(java_to_desc(a, mp.rename) for a in args) + ")" + java_to_desc(ret, mp.rename)
    if direct in dex.methods:
        return direct, "present", "no mapping member line; found unchanged in APK", []
    # same class + name + arity but another return type survives (typically the Kotlin bridge
    # 'invoke()Ljava/lang/Object;' that absorbed 'invoke()V'): report it as a hint only
    sib = sorted({f"L{b.replace('.', '/')};->{g[-1]['res']}" for gi, pos in mp.by_key.get((cls, name), ())
                  for b, g in [mp.groups[gi][1:]] if pos == len(g) - 1 and len(g[pos]["args"]) == len(args)})
    hint = f"; same-name method with other return type kept as {', '.join(sib[:3])}" if sib else ""
    ucls, umem = usage
    if cls in ucls:
        return "", "removed", "class listed in usage.txt" + hint, []
    if (cls, name) in umem:
        return "", "removed", "listed in usage.txt" + hint, []
    if cls not in mp.o2r:
        return "", "removed", "class has no mapping entry" + hint, []
    return "", "removed", "no mapping entry" + hint, []


DISPATCH_KINDS = ("classid", "classid_class", "classid_unresolved", "exclusive", "shared", "unknown")


def _outer_of(vsig, mp, dex):
    """Outermost original frames [(s, e, holder, name, args, line, block)] of the variant method."""
    vcls = vsig.split("->", 1)[0][1:-1].replace("/", ".")
    vname = vsig.split("->", 1)[1].split("(", 1)[0]
    vdesc = vsig[vsig.index("("):]
    head = vsig.split("(", 1)[0]

    def desc_ok(o):   # R8 reuses residual names across descriptors: keep vsig's own overload only
        t = o[5]
        rs = t["rsig"] or mp.rsig.get((o[6], t["holder"], t["name"], t["args"], t["ret"], t["res"]))
        ren = "(" + "".join(java_to_desc(a, mp.rename) for a in t["args"]) + ")" + java_to_desc(t["ret"], mp.rename)
        if rs:
            return rs == vdesc
        if vdesc == ren:
            return True
        if head + ren in dex.methods:   # that line is plainly another overload present in the APK
            return False
        return vdesc in mp.rsig_block.get((o[6], t["res"]), ())

    allo = mp.outer.get((vcls, vname), [])
    return [o for o in allo if desc_ok(o)] or \
        (allo if len(dex.by_head.get(vsig.split("(", 1)[0], [])) == 1 else [])


def _case_map(vsig, field_name, outer, dex):
    """-> (field, [(key, target pc, line, outermost frame or None)]) or None"""
    sw = dex.classid_switch(vsig, field_name)
    if not sw:
        return None
    field, cases = sw
    out = []
    for cid, tpc in cases:
        line = dex.line_at(vsig, tpc)
        hit = [o for o in outer if line is not None and o[0] <= line <= o[1]]
        out.append((cid, tpc, line, hit[-1] if hit else None))
    return field, out


def _class_ids(owner, field_name, mp, dex, cache):
    """classId -> original class of a merged class, from every method in it that dispatches on
    the classId field. -> (field, {original holder: [keys]})"""
    if owner in cache:
        return cache[owner]
    field, by_holder = "", defaultdict(list)
    for m in sorted(x for x in dex.code if x.startswith(owner + "->")):
        cm = _case_map(m, field_name, _outer_of(m, mp, dex), dex)
        if not cm:
            continue
        field = cm[0]
        for key, _, _, o in cm[1]:
            if o and key not in by_holder[o[2]]:
                by_holder[o[2]].append(key)
    cache[owner] = (field, by_holder)
    return cache[owner]


def dispatch_of(sig, vsig, mp, dex, cache):
    """Which original methods share the variant method `vsig`, and how to tell the seed apart.
    -> dict(kind, field, values, cases, originals, seed_ranges, case_map)
      classid            the method dispatches on R8's $r8$classId field; `values` select the seed
                         ("not 0,1,2" = the default branch: any classId outside the cases)
      classid_class      the method itself has no dispatch (e.g. the merged class's <init>, which
                         takes the classId as an argument), but the class's other methods map the
                         seed's original class to `values`: read the field on `this` (after <init>)
      classid_unresolved classId dispatch found, but no branch lands in the seed's line ranges
      exclusive          only the seed is an outermost frame of vsig: a hit is the seed
      shared             other originals are outermost frames too and there is no classId dispatch
      unknown            vsig has no line-range mapping lines"""
    cls, name, desc = split_sig(sig)
    nargs = len(desc_types(desc)[0])
    owner = vsig.split("->", 1)[0]
    vcls = owner[1:-1].replace("/", ".")
    # -dontobfuscate builds list no unrenamed fields in mapping.txt: the dex keeps the real name
    fname = mp.classid.get(vcls, CLASSID_FIELD)
    outer = _outer_of(vsig, mp, dex)
    is_seed = lambda o: o is not None and o[2] == cls and o[3] == name and len(o[4]) == nargs
    seed_ranges = sorted({(o[0], o[1]) for o in outer if is_seed(o)})
    originals = sorted({f"{o[2]}.{o[3]}" for o in outer})
    res = {"kind": "unknown", "field": "", "values": [], "cases": 0, "originals": originals,
           "seed_ranges": seed_ranges, "case_map": []}
    cm = _case_map(vsig, fname, outer, dex)
    if cm:
        field, cases = cm
        case_map = [(k, pc, ln, f"{o[2]}.{o[3]}" if o else "", is_seed(o)) for k, pc, ln, o in cases]
        values = [c[0] for c in case_map if c[4]]
        res.update(kind="classid" if values else "classid_unresolved", field=field, values=values,
                   cases=len(cases), case_map=case_map,
                   originals=sorted({c[3] for c in case_map if c[3]}) or originals)
        return res
    if outer and all(is_seed(o) for o in outer) and len({o[2] for o in outer}) == 1:
        res["kind"] = "exclusive"
        return res
    field, by_holder = _class_ids(owner, fname, mp, dex, cache)
    if by_holder.get(cls):
        keys = by_holder[cls]
        ints = [k for k in keys if isinstance(k, int)]
        res.update(kind="classid_class", field=field, values=ints or keys[:1],
                   cases=sum(len(v) for v in by_holder.values()))
        return res
    if outer:
        res["kind"] = "shared"
    return res


MANIFEST_COLS = ["app", "variant", "id", "original_signature", "bucket", "status", "target_kind",
                 "hook_signature", "dispatch", "classid_field", "classid_values", "originals_in_method",
                 "dex_pc", "evidence", "detail"]
EXACT_DISPATCH = ("exclusive", "classid", "classid_class")


MANIFEST_VARIANT = "release-R8full"


def build_manifest(app, app_out, variant=MANIFEST_VARIANT):
    """OUT/<app>/seed_manifest.tsv: the single per-app seed file for the rest of the work.
    Only the release-R8full variant. One row per (seed, hook target). Joins seed_list.tsv with
    the variant's status / dispatch / inlined TSVs. evidence: exact (a hit, plus the classId
    check where classid_values is set, proves the seed ran), upper_bound (a hit proves only
    that the hook target ran; for inline hosts, dex_pc is where the seed's code is), or
    not_hookable (no target in the APK). -> rows written"""
    rows = []
    for v in [variant]:
        st_path = os.path.join(app_out, f"{v}.status.tsv")
        if not os.path.exists(st_path):
            return 0
        disp = {r["id"]: r for r in read_tsv(os.path.join(app_out, f"{v}.dispatch.tsv"))}
        inl = defaultdict(list)
        for r in read_tsv(os.path.join(app_out, f"{v}.inlined.tsv")):
            inl[r["id"]].append(r)
        for r in read_tsv(st_path):
            base = [app, v, r["id"], r["original_signature"], r["bucket"], r["status"]]
            if r["status"] in ("present", "merged"):
                d = disp[r["id"]]
                rows.append(base + ["method", r["variant_signature"], d["dispatch"], d["classid_field"],
                                    d["classid_values"], d["originals_in_method"], "",
                                    "exact" if d["dispatch"] in EXACT_DISPATCH else "upper_bound", r["detail"]])
            elif r["status"] == "inlined" and inl.get(r["id"]):
                for h in inl[r["id"]]:
                    ok = h["host_in_apk"] == "yes"
                    rows.append(base + ["inline_host", h["host_signature"], "", "", "", "", h["dex_pc"],
                                        "upper_bound" if ok else "not_hookable",
                                        f"inlined into {h['host_original']} ({h['pc_source']})"])
            else:
                rows.append(base + ["none", "", "", "", "", "", "", "not_hookable", r["detail"]])
    write_tsv(os.path.join(app_out, "seed_manifest.tsv"), MANIFEST_COLS, rows)
    return len(rows)


def _merge_ranges(spec):
    """'97-98;99-100;105-107' -> '97-100,105-107' (contiguous residual line ranges joined)"""
    out = []
    for part in filter(None, spec.split(";")):
        a, z = (int(x) for x in part.split("-"))
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], z)
        else:
            out.append([a, z])
    return ",".join(f"{a}-{z}" for a, z in out)


def annotate_seed(app_out, variant=MANIFEST_VARIANT):
    """Rewrite OUT/<app>/<variant>.seed so that every signature that occurs more than once
    (several seeds merged into one variant method) carries, after a tab, a '#' annotation
    with what tells the seeds apart at runtime:
        <smali sig>\t# id=<seed id> lines=<residual line ranges> classid=<field>=<values>
    lines = the method's own dex line numbers (as in ART stack traces) holding that seed's
    code; classid = the $r8$classId check from the dispatch oracle. GAPS reads only the first
    token of each line. -> number of annotated lines"""
    st_path = os.path.join(app_out, f"{variant}.status.tsv")
    if not os.path.exists(st_path):
        return 0
    rows = [r for r in read_tsv(st_path) if r["status"] in ("present", "merged")]
    disp = {r["id"]: r for r in read_tsv(os.path.join(app_out, f"{variant}.dispatch.tsv"))}
    n = Counter(r["variant_signature"] for r in rows)
    lines, done = [], 0
    for r in rows:
        sig = r["variant_signature"]
        if n[sig] < 2:
            lines.append(sig)
            continue
        d = disp.get(r["id"], {})
        ann = [f"id={r['id']}", f"lines={_merge_ranges(d.get('seed_ranges', '')) or '?'}"]
        if d.get("classid_values"):
            ann.append(f"classid={d['classid_field']}={d['classid_values'].replace(' ', '_')}")
        ann.append(f"dispatch={d.get('dispatch', '?')}")
        lines.append(sig + "\t# " + " ".join(ann))
        done += 1
    with open(os.path.join(app_out, f"{variant}.seed"), "w") as fh:
        fh.write("".join(l + "\n" for l in lines))
    return done


def task_variant(app, variant, apks_dir, out_dir):
    t0 = time.time()
    app_out = os.path.join(out_dir, app)
    files = find_variant_files(os.path.join(apks_dir, app), variant)
    if not files or "apk" not in files:
        return {"app": app, "variant": variant, "skipped": "no APK"}
    if "mapping" not in files:
        return {"app": app, "variant": variant, "skipped": "no mapping.txt"}
    seeds = read_tsv(os.path.join(app_out, "seed_list.tsv"))
    names = {split_sig(s["signature"])[1] for s in seeds}
    mp = Mapping(files["mapping"], names)
    dex = Dex(files["apk"], keep_code=True)
    usage = load_usage(files.get("usage"))
    rows, inl_rows, disp_rows, case_rows, cid_cache = [], [], [], [], {}
    inl_seeds_with_host = inl_seeds_with_pc = 0
    for s in seeds:
        vsig, status, detail, hits = map_seed(s["signature"], mp, dex, usage)
        rows.append([s["id"], s["signature"], vsig, status, s["bucket"], detail])
        if status in ("present", "merged"):
            d = dispatch_of(s["signature"], vsig, mp, dex, cid_cache)
            disp_rows.append([s["id"], s["signature"], s["bucket"], status, vsig, d["kind"], d["field"],
                              ";".join(map(str, d["values"])), d["cases"], len(d["originals"]),
                              ";".join(f"{a}-{z}" for a, z in d["seed_ranges"])])
            for cid, tpc, line, orig, mine in d["case_map"]:
                case_rows.append([s["id"], vsig, d["field"], cid, f"0x{tpc:04x}",
                                  "" if line is None else line, orig, "yes" if mine else ""])
        if status != "inlined":
            continue
        # inline oracle: host method in the variant APK + the dex pc of the seed's code inside it
        hosts = {}
        for borig, bres, last, span in hits:
            hit = resolve_residual(borig, bres, last, mp, dex)
            key = hit[0] if hit else f"L{bres.replace('.', '/')};->{last['res']} (not in APK)"
            h = hosts.setdefault(key, {"found": bool(hit), "orig": f"{last['holder']}.{last['name']}",
                                       "spans": set()})
            if span[0] is not None:
                h["spans"].add(span)
        any_host = any_pc = False
        for host, h in sorted(hosts.items()):
            spans = sorted(h["spans"])
            pcs, pc_src = dex.pc_ranges(host, spans) if h["found"] and spans else \
                (None, "host not in APK" if not h["found"] else "no positions")
            units = sum(z - a for a, z in pcs) if pcs else 0
            any_host |= h["found"]
            any_pc |= units > 0
            insns = (dex.positions(host) or (None,))[0] if h["found"] else None
            inl_rows.append([s["id"], s["signature"], s["bucket"], host if h["found"] else "", h["orig"],
                             "yes" if h["found"] else "no",
                             ";".join(f"{a}-{z}" for a, z in spans),
                             "" if pcs is None else ";".join(f"{a}-{z}" for a, z in pcs),
                             units, "" if insns is None else insns, pc_src])
        inl_seeds_with_host += any_host
        inl_seeds_with_pc += any_pc
    write_tsv(os.path.join(app_out, f"{variant}.status.tsv"),
              ["id", "original_signature", "variant_signature", "status", "bucket", "detail"], rows)
    write_seed(os.path.join(app_out, f"{variant}.seed"), [r[2] for r in rows if r[3] in ("present", "merged")])
    write_tsv(os.path.join(app_out, f"{variant}.inlined.tsv"),
              ["id", "original_signature", "bucket", "host_signature", "host_original", "host_in_apk",
               "positions", "dex_pc", "dex_pc_units", "host_insns_size", "pc_source"], inl_rows)
    write_seed(os.path.join(app_out, f"{variant}.inlined-hosts.seed"),
               sorted({r[3] for r in inl_rows if r[3]}))
    write_tsv(os.path.join(app_out, f"{variant}.dispatch.tsv"),
              ["id", "original_signature", "bucket", "status", "variant_signature", "dispatch", "classid_field",
               "classid_values", "branches", "originals_in_method", "seed_ranges"], disp_rows)
    write_tsv(os.path.join(app_out, f"{variant}.classid-cases.tsv"),
              ["id", "variant_signature", "classid_field", "classid", "case_pc", "line", "case_original",
               "is_seed"], case_rows)
    counts = Counter(r[3] for r in rows)
    dcounts = Counter(r[5] for r in disp_rows)
    return {"app": app, "variant": variant, "seeds": len(rows), **{k: counts.get(k, 0) for k in STATUSES},
            "inlined_with_host": inl_seeds_with_host, "inlined_with_dex_pc": inl_seeds_with_pc,
            "inlined_hosts": len({r[3] for r in inl_rows if r[3]}),
            "dispatch": {k: dcounts.get(k, 0) for k in DISPATCH_KINDS},
            "by_bucket": {b: dict(Counter(r[3] for r in rows if r[4] == b)) for b in BUCKETS},
            "r8": mp.header.get("compiler_version", ""), "apk": os.path.relpath(files["apk"], apks_dir),
            "seconds": round(time.time() - t0, 2)}


# --------------------------------------------------------------------------- driver

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apks", default=os.path.join(HERE, "..", "..", "temp", "apks"),
                    help="folder with one sub-folder per app (default: ../../temp/apks)")
    ap.add_argument("-o", "--out", default=os.path.join(HERE, "output"))
    ap.add_argument("--apps", nargs="*", help="app folders to process (default: all)")
    ap.add_argument("--variants", nargs="*", default=list(R8_VARIANTS), help="R8 variants to map into")
    ap.add_argument("--packages", default=os.path.join(HERE, "packages.json"),
                    help="JSON {app: [package prefixes]} for apps whose code namespace != applicationId")
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--rng-seed", type=int, default=20261108)
    ap.add_argument("--exclude-init", action="store_true", help="also exclude constructors")
    ap.add_argument("--resample", action="store_true", help="ignore frozen seed lists and sample again")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    a = ap.parse_args()

    apks = os.path.abspath(a.apks)
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    pk = load_packages(a.packages)
    apps = a.apps or sorted(d for d in os.listdir(apks) if os.path.isdir(os.path.join(apks, d)))
    t0 = time.time()
    metas, vres, errors = {}, [], []
    with ProcessPoolExecutor(max_workers=a.jobs) as ex:
        fut = {ex.submit(task_reference, app, apks, out, pk.get(app, [app]), a.n, a.rng_seed,
                         a.exclude_init, a.resample): app for app in apps}
        vfut = {}
        for f in as_completed(fut):       # variant tasks start as soon as an app's seeds are frozen
            app = fut[f]
            try:
                m = f.result()
            except Exception as e:  # noqa: BLE001
                errors.append(f"{app}: {type(e).__name__}: {e}")
                continue
            if "error" in m:
                errors.append(f"{app}: {m['error']}")
                continue
            metas[app] = m
            print(f"[ref] {app}: {m['candidates']} candidates -> {m['sampled']} seeds ({m['seconds']}s)",
                  file=sys.stderr)
            for v in a.variants:
                vfut[ex.submit(task_variant, app, v, apks, out)] = (app, v)
        for f in as_completed(vfut):
            app, v = vfut[f]
            try:
                r = f.result()
            except Exception as e:  # noqa: BLE001
                errors.append(f"{app}/{v}: {type(e).__name__}: {e}")
                continue
            if "skipped" in r:
                continue
            vres.append(r)
            print(f"[map] {app} {v}: " + " ".join(f"{k}={r[k]}" for k in STATUSES) + f" ({r['seconds']}s)",
                  file=sys.stderr)

    # per-app seed manifest (all variants), then GAPS-ready seed folders: OUT/seeds/<variant>/<app>.seed
    for app in sorted(metas):
        try:
            if MANIFEST_VARIANT in a.variants:
                build_manifest(app, os.path.join(out, app))
                annotate_seed(os.path.join(out, app))
        except Exception as e:  # noqa: BLE001
            errors.append(f"{app}/manifest: {type(e).__name__}: {e}")
    for app in metas:
        for v in [REFERENCE] + a.variants:
            src = os.path.join(out, app, f"{v}.seed")
            if os.path.exists(src):
                d = os.path.join(out, "seeds", v)
                os.makedirs(d, exist_ok=True)
                with open(src) as i, open(os.path.join(d, f"{app}.seed"), "w") as o:
                    o.write(i.read())

    # summaries
    vmap = {(r["app"], r["variant"]): r for r in vres}
    hdr = ["app", "package_prefixes", "in_app_methods", "excluded", "candidates"] + \
          [f"cand_{b}" for b in BUCKETS] + ["sampled"] + [f"seed_{b}" for b in BUCKETS]
    for v in a.variants:
        hdr += [f"{v}:{s}" for s in STATUSES] + [f"{v}:inlined_with_dex_pc"] + \
               [f"{v}:dispatch_{k}" for k in DISPATCH_KINDS]
    rows = []
    for app in sorted(metas):
        m = metas[app]
        row = [app, " ".join(m["package_prefixes"]), m["in_app_methods"], m["excluded"], m["candidates"]]
        row += [m["candidates_by_bucket"].get(b, 0) for b in BUCKETS] + [m["sampled"]]
        row += [m["quota"].get(b, 0) for b in BUCKETS]
        for v in a.variants:
            r = vmap.get((app, v))
            row += [r[s] if r else "" for s in STATUSES] + [r["inlined_with_dex_pc"] if r else ""] + \
                   [r["dispatch"][k] if r else "" for k in DISPATCH_KINDS]
        rows.append(row)
    write_tsv(os.path.join(out, "summary.tsv"), hdr, rows)
    surv = [[r["variant"], r["app"], b, s, r["by_bucket"][b].get(s, 0)]
            for r in sorted(vres, key=lambda r: (r["variant"], r["app"])) for b in BUCKETS for s in STATUSES
            if r["by_bucket"][b].get(s)]
    write_tsv(os.path.join(out, "survival_by_bucket.tsv"), ["variant", "app", "bucket", "status", "seeds"], surv)
    totals = {v: {s: sum(r[s] for r in vres if r["variant"] == v)
                  for s in STATUSES + ("inlined_with_host", "inlined_with_dex_pc", "inlined_hosts")}
              for v in a.variants}
    for v in a.variants:
        totals[v]["dispatch"] = {k: sum(r["dispatch"][k] for r in vres if r["variant"] == v) for k in DISPATCH_KINDS}
    run = {"tool": "dex_seed.py", "version": VERSION, "python": platform.python_version(),
           "procedure": "GAPS-C Seed Extraction Procedure (2026-11-08)", "reference": REFERENCE,
           "n": sorted({m["n"] for m in metas.values()}), "rng_seed": sorted({m["rng_seed"] for m in metas.values()}), "rng": "random.Random(f'{rng_seed}:{app}'), Mersenne Twister",
           "exclude_init": a.exclude_init, "variants": a.variants, "apps": len(metas),
           "candidates_total": sum(m["candidates"] for m in metas.values()),
           "seeds_total": sum(m["sampled"] for m in metas.values()),
           "survival_totals": totals,
           "r8_versions": sorted({r["r8"] for r in vres if r["r8"]}),
           "errors": errors, "seconds": round(time.time() - t0, 1), "jobs": a.jobs,
           "finished": time.strftime("%Y-%m-%d %H:%M:%S %Z")}
    with open(os.path.join(out, "run_meta.json"), "w") as fh:
        json.dump(run, fh, indent=2)
    print(json.dumps({k: run[k] for k in ("apps", "candidates_total", "seeds_total", "survival_totals",
                                         "errors", "seconds")}, indent=1), file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
