#!/usr/bin/env python3
"""dex_sig_map — map original classes / methods / fields to their residual smali
signatures in an R8 (full-mode) release build, using mapping.txt + usage.txt.

Stand-alone: Python 3.9+ standard library only (no androguard, no baksmali).

What it decides for every target (see docs/R8 Mappping/ for the rules used):

  fate            meaning                                                   removed?
  --------------  --------------------------------------------------------  --------
  kept            residual method in its own class, name unchanged           no
  renamed         residual method in its own class, renamed                  no
  moved           residual method under ANOTHER class (merge / staticize)    no
  inlined         only appears as inner inline frames -> body lives inside   yes
                  the callers listed in `inlined_into`
  tree_shaken     absent from mapping.txt, listed in usage.txt               yes
  optimized_away  absent from mapping.txt and from usage.txt                 yes
                  (value propagation, merging, frames dropped, ...)

Residual descriptors come from the `com.android.tools.r8.residualsignature`
metadata when present, otherwise from the original descriptor with every class
renamed through the class lines. With --apk, every reported smali signature is
checked against the methods actually defined in the APK's classes*.dex.

Inputs
  --dir DIR             auto-detect *mapping.txt, *usage.txt, *seeds.txt, *.apk in DIR
  --mapping/--usage/--seeds/--apk   explicit paths (override --dir)
  --targets CSV         batch mode. Columns used: class_fqn, member_name, kind,
                        smali_signature (original JVM sig, preferred) or
                        params_source + return_source (Kotlin source, fallback); id
  --class C [--member M] [--desc '(I)V' | --params '(a: Int)' --returns Unit] [--kind method|field|class]
                        single query
  -o OUT.jsonl          output (default: stdout)

Examples
  python3 dex_sig_map.py --dir temp/apks/<app>/release-R8full \
      --targets temp/apks/<app>/targets.csv -o output/<app>.jsonl
  python3 dex_sig_map.py --dir temp/apks/<app>/release-R8full \
      --class a.b.navigation.Navigator --member toHome --desc '()V'
"""
from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
import struct
import sys
import zipfile
from collections import defaultdict

# --------------------------------------------------------------------------- types

PRIM_J2D = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
            "int": "I", "long": "J", "float": "F", "double": "D"}
PRIM_D2J = {v: k for k, v in PRIM_J2D.items()}


def java_to_desc(t: str, cls_rename=None) -> str:
    """'java.lang.String[]' -> '[Ljava/lang/String;' (optionally renaming classes)."""
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2]
    if t in PRIM_J2D:
        base = PRIM_J2D[t]
    else:
        if cls_rename:
            t = cls_rename(t)
        base = "L" + t.replace(".", "/") + ";"
    return "[" * dims + base


def parse_desc(desc: str):
    """'(ILjava/lang/String;)V' -> (['int','java.lang.String'], 'void')."""
    m = re.match(r"^\((.*)\)(.+)$", desc.strip())
    if not m:
        raise ValueError(f"bad descriptor: {desc!r}")

    def one(s, i):
        dims = 0
        while s[i] == "[":
            dims += 1
            i += 1
        if s[i] == "L":
            j = s.index(";", i)
            t = s[i + 1:j].replace("/", ".")
            i = j + 1
        else:
            t = PRIM_D2J[s[i]]
            i += 1
        return t + "[]" * dims, i

    args, s, i = [], m.group(1), 0
    while i < len(s):
        t, i = one(s, i)
        args.append(t)
    ret, _ = one(m.group(2), 0)
    return args, ret


def split_smali(sig: str):
    """'Lcom/a/B;->m(I)V' -> ('com.a.B', 'm', '(I)V'); 'Lcom/a/B;' -> ('com.a.B', None, None)."""
    m = re.match(r"^L([^;]+);(?:->([^(:]+)(\(.*))?$", sig.strip())
    if not m:
        raise ValueError(f"bad smali signature: {sig!r}")
    return m.group(1).replace("/", "."), m.group(2), m.group(3)


def simple_name(t: str) -> str:
    t = t.rstrip("[]")
    return re.split(r"[.$]", t)[-1]


# --------------------------------------------------------------------------- mapping.txt

CLASS_RE = re.compile(r"^(\S+) -> (\S+):$")
METHOD_RE = re.compile(r"^\s+(?:(\d+):(\d+):)?(\S+) (\S+)\((.*?)\)(?::(\d+)(?::(\d+))?)? -> (\S+)$")
FIELD_RE = re.compile(r"^\s+(\S+) (\S+) -> (\S+)$")
REMOVED_PREFIX = "R8$$REMOVED$$CLASS$$"


class Line:
    __slots__ = ("holder", "name", "args", "ret", "s", "e", "os", "oe", "res", "meta", "lineno", "qualified")

    def __init__(self, holder, name, args, ret, s, e, os_, oe, res, lineno, qualified):
        self.holder, self.name, self.args, self.ret = holder, name, args, ret
        self.s, self.e, self.os, self.oe, self.res = s, e, os_, oe, res
        self.meta, self.lineno, self.qualified = [], lineno, qualified

    def meta_ids(self):
        return [m.get("id") for m in self.meta]

    def residual_sig(self):
        for m in self.meta:
            if m.get("id") == "com.android.tools.r8.residualsignature":
                return m.get("signature")
        return None

    def original(self):
        return f"{self.ret} {self.holder}.{self.name}({','.join(self.args)})"


class Mapping:
    """Parses mapping.txt. Keeps the full class table, and the inline groups
    that mention one of `wanted_names` (method names) or `wanted_fields`."""

    def __init__(self, path, wanted_names=None, wanted_fields=None):
        self.path = path
        self.header = {}
        self.cls_o2r = {}                 # original -> residual
        self.cls_r2o = defaultdict(list)  # residual -> [original]
        self.cls_meta = defaultdict(list)
        self.cls_line = {}
        self.groups = []                  # (block_orig, block_res, [Line...]) ; last line = residual method
        self.fields = []                  # (block_orig, block_res, holder, type, name, res, meta)
        self.by_key = defaultdict(list)   # (holder, name) -> [(group_idx, pos)]
        self.qualified_holders = set()    # holders seen qualified in another block (merge/inline evidence)
        self.class_members_seen = defaultdict(int)
        # residualsignature is written once per residual method (on its first range group only),
        # so collect it globally: (block_orig, holder, name, args, ret, res) -> descriptor
        self.rsig = {}
        # horizontally merged lambdas share ONE dex method; R8 writes the residualsignature only
        # under the first original. (block_orig, residual name) -> {descriptors}
        self.rsig_block = defaultdict(set)
        self.dex = None  # optional DexIndex, used to pick among candidate descriptors
        self._parse(wanted_names, wanted_fields)

    def _parse(self, wanted_names, wanted_fields):
        cur = None          # (orig, res)
        group, key = [], None
        last_target = None  # object metadata attaches to
        self.n_lines = 0

        def flush():
            nonlocal group
            if group:
                if wanted_names is None or any(l.name in wanted_names for l in group):
                    gi = len(self.groups)
                    self.groups.append((cur[0], cur[1], group))
                    for p, l in enumerate(group):
                        self.by_key[(l.holder, l.name)].append((gi, p))
            group = []

        with open(self.path, encoding="utf-8", errors="replace") as fh:
            for lineno, raw in enumerate(fh, 1):
                self.n_lines = lineno
                line = raw.rstrip("\n")
                if not line:
                    continue
                st = line.lstrip()
                if st.startswith("#"):
                    body = st[1:].strip()
                    if body.startswith("{"):
                        try:
                            meta = json.loads(body)
                        except json.JSONDecodeError:
                            meta = {"raw": body}
                        if last_target is not None:
                            if isinstance(last_target, Line):
                                last_target.meta.append(meta)
                                if meta.get("id") == "com.android.tools.r8.residualsignature":
                                    lt = last_target
                                    self.rsig[(cur[0], lt.holder, lt.name, tuple(lt.args), lt.ret, lt.res)] = \
                                        meta.get("signature")
                                    self.rsig_block[(cur[0], lt.res)].add(meta.get("signature"))
                            elif isinstance(last_target, list):
                                last_target.append(meta)
                        elif meta.get("id") == "com.android.tools.r8.mapping":
                            self.header["map_version"] = meta.get("version")
                    elif ":" in body and cur is None:
                        k, v = body.split(":", 1)
                        self.header[k.strip()] = v.strip()
                    continue
                if not line[0].isspace():
                    m = CLASS_RE.match(line)
                    if m:
                        flush()
                        key = None
                        if m.group(2) == "$$compose":
                            # 'ComposeStackTrace -> $$compose:' maps composables to Compose group
                            # keys for stack-trace retracing; it is not a dex class
                            cur, last_target = None, None
                            continue
                        cur = (m.group(1), m.group(2))
                        self.cls_o2r[cur[0]] = cur[1]
                        self.cls_r2o[cur[1]].append(cur[0])
                        self.cls_line[cur[0]] = lineno
                        last_target = self.cls_meta[cur[0]]
                    continue
                if cur is None:
                    continue
                m = METHOD_RE.match(line)
                if m:
                    s, e, ret, qname, args, os_, oe, res = m.groups()
                    if "." in qname:
                        holder, name = qname.rsplit(".", 1)
                        qualified = True
                        if "." not in holder:  # R8 sometimes writes simple names for synthetics
                            pkg = cur[0].rsplit(".", 1)[0] if "." in cur[0] else ""
                            holder = f"{pkg}.{holder}" if pkg else holder
                    else:
                        holder, name, qualified = cur[0], qname, False
                    ln = Line(holder, name, [a for a in args.split(",") if a], ret,
                              s, e, os_, oe, res, lineno, qualified)
                    k = (s, e, res) if s is not None else None
                    if k is not None and k == key:
                        group.append(ln)
                    else:
                        flush()
                        group = [ln]
                    key = k
                    if k is None:
                        flush()
                    last_target = ln
                    if qualified and holder != cur[0]:
                        self.qualified_holders.add(holder)
                    self.class_members_seen[cur[0]] += 1
                    continue
                m = FIELD_RE.match(line)
                if m:
                    flush()
                    key = None
                    ftype, qname, res = m.groups()
                    holder, name = (qname.rsplit(".", 1) if "." in qname else (cur[0], qname))
                    meta = []
                    if wanted_fields is None or name in wanted_fields:
                        self.fields.append((cur[0], cur[1], holder, ftype, name, res, meta))
                    last_target = meta
                    if holder != cur[0]:
                        self.qualified_holders.add(holder)
                    continue
        flush()

    # residual naming -------------------------------------------------------
    def rename_class(self, orig: str) -> str:
        return self.cls_o2r.get(orig, orig)

    def residual_desc_of(self, block_orig: str, ln: Line):
        return ln.residual_sig() or self.rsig.get((block_orig, ln.holder, ln.name, tuple(ln.args), ln.ret, ln.res))

    def residual_smali(self, block_orig: str, block_res: str, ln: Line) -> str:
        return self.residual_smali_src(block_orig, block_res, ln)[0]

    def residual_smali_src(self, block_orig: str, block_res: str, ln: Line):
        """-> (smali, descriptor_source)"""
        head = f"L{block_res.replace('.', '/')};->{ln.res}"
        rs = self.residual_desc_of(block_orig, ln)
        if rs:
            return head + rs, "residualsignature"
        smali = head + "(" + "".join(java_to_desc(a, self.rename_class) for a in ln.args) + ")" + \
            java_to_desc(ln.ret, self.rename_class)
        block_sigs = self.rsig_block.get((block_orig, ln.res), set())
        synthesized_block = any(m.get("id") == "com.android.tools.r8.synthesized" for m in self.cls_meta[block_orig])
        if self.dex is not None:
            if smali in self.dex.methods:
                return smali, "renamed_original"
            hits = [head + s for s in block_sigs if head + s in self.dex.methods]
            if len(hits) == 1:
                return hits[0], "block_residualsignature+dex"
            same = self.dex.by_name.get(head, [])
            if len(same) == 1:
                return same[0], "dex_unique_name"
            return smali, "renamed_original(unverified)"
        if synthesized_block and len(block_sigs) == 1:
            return head + next(iter(block_sigs)), "block_residualsignature"
        return smali, "renamed_original"

    def class_status(self, cls: str):
        res = self.cls_o2r.get(cls)
        if res is None:
            if cls in self.qualified_holders:
                return None, "merged_or_inlined"
            return None, "absent"
        if res.startswith(REMOVED_PREFIX):
            return res, "removed_tombstone"
        if res == cls:
            return res, "kept"
        return res, "renamed"


# --------------------------------------------------------------------------- usage.txt / seeds.txt

USAGE_MEMBER_RE = re.compile(
    r"^\s+(?:(?:public|private|protected|static|final|synchronized|native|abstract|synthetic|bridge|"
    r"varargs|strictfp|transient|volatile|enum)\s+)*(\S+)\s+([^\s(]+)(?:\((.*)\))?\s*$")


class Usage:
    def __init__(self, path):
        self.removed_classes = set()
        self.members = defaultdict(list)  # class -> [(ret/type, name, args|None, raw)]
        if not path:
            return
        cur = None
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.rstrip("\n")
                if not line.strip():
                    continue
                if not line[0].isspace():
                    if line.endswith(":"):
                        cur = line[:-1].strip()
                    else:
                        cur = None
                        self.removed_classes.add(line.strip())
                    continue
                if cur is None:
                    continue
                m = USAGE_MEMBER_RE.match(line)
                if m:
                    t, name, args = m.groups()
                    al = None if args is None else [a.strip() for a in args.split(",") if a.strip()]
                    self.members[cur].append((t, name, al, line.strip()))

    def lookup(self, cls, name, args=None):
        out = []
        for t, n, al, raw in self.members.get(cls, ()):
            if n == name and (args is None or al is None or al == args):
                out.append(raw)
        return out


class Seeds:
    def __init__(self, path):
        self.classes, self.members = set(), defaultdict(set)
        if not path:
            return
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                if ": " in line:
                    cls, mem = line.split(": ", 1)
                    m = re.match(r"^(?:\S+ )?([^\s(]+)(\(.*\))?$", mem.strip())
                    if m:
                        self.members[cls].add((m.group(1), m.group(2)))
                else:
                    self.classes.add(line)

    def has(self, cls, name=None, args=None):
        if name is None:
            return cls in self.classes
        argstr = None if args is None else "(" + ",".join(args) + ")"
        return any(n == name and (argstr is None or a is None or a == argstr) for n, a in self.members.get(cls, ()))


# --------------------------------------------------------------------------- minimal dex reader

def _uleb(buf, off):
    result = shift = 0
    while True:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, off
        shift += 7


def _op_units():
    """Dalvik instruction length (16-bit code units) per opcode; unused opcodes count as 1."""
    t = [1] * 256
    spans = [(0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2), (0x06, 0x06, 3), (0x08, 0x08, 2),
             (0x09, 0x09, 3), (0x13, 0x13, 2), (0x14, 0x14, 3), (0x15, 0x16, 2), (0x17, 0x17, 3),
             (0x18, 0x18, 5), (0x19, 0x1A, 2), (0x1B, 0x1B, 3), (0x1C, 0x1C, 2), (0x1F, 0x20, 2),
             (0x22, 0x23, 2), (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2A, 0x2C, 3), (0x2D, 0x3D, 2),
             (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2), (0xD0, 0xE2, 2),
             (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2)]
    for a, b, n in spans:
        for i in range(a, b + 1):
            t[i] = n
    return t


OP_UNITS = _op_units()


def _sleb(buf, off):
    result = shift = 0
    while True:
        b = buf[off]
        off += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            if b & 0x40:
                result -= 1 << shift
            return result, off


class DexIndex:
    """Collects defined classes and methods (as smali strings) from every classes*.dex in an APK."""

    def __init__(self, apk):
        self.classes, self.methods, self.dex_files = set(), set(), []
        self.by_name = defaultdict(list)  # 'Lcls;->name' -> [full smali]
        self.code = {}                    # smali -> (dex buffer index, code_item offset)
        self._bufs, self._pos_cache = [], {}
        with zipfile.ZipFile(apk) as z:
            for n in sorted(z.namelist()):
                if re.fullmatch(r"classes\d*\.dex", n):
                    self.dex_files.append(n)
                    self._bufs.append(z.read(n))
                    self._load(self._bufs[-1])

    def _load(self, b):
        u32 = lambda o: struct.unpack_from("<I", b, o)[0]
        u16 = lambda o: struct.unpack_from("<H", b, o)[0]
        ns, so = u32(0x38), u32(0x3C)
        nt, to = u32(0x40), u32(0x44)
        np_, po = u32(0x48), u32(0x4C)
        nm, mo = u32(0x58), u32(0x5C)
        nc, co = u32(0x60), u32(0x64)
        strings = []
        for i in range(ns):
            off = u32(so + 4 * i)
            _, off = _uleb(b, off)
            end = b.index(0, off)
            raw = b[off:end].replace(b"\xc0\x80", b"\x00")  # MUTF-8 NUL
            try:
                strings.append(raw.decode("utf-8", errors="surrogatepass"))
            except UnicodeDecodeError:
                strings.append(raw.decode("utf-8", errors="replace"))
        types = [strings[u32(to + 4 * i)] for i in range(nt)]
        protos = []
        for i in range(np_):
            base = po + 12 * i
            ret = types[u32(base + 4)]
            poff = u32(base + 8)
            params = ""
            if poff:
                cnt = u32(poff)
                params = "".join(types[u16(poff + 4 + 2 * k)] for k in range(cnt))
            protos.append(f"({params}){ret}")
        mids = []
        for i in range(nm):
            base = mo + 8 * i
            mids.append(f"{types[u16(base)]}->{strings[u32(base + 4)]}{protos[u16(base + 2)]}")
        for i in range(nc):
            base = co + 32 * i
            self.classes.add(types[u32(base)])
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
                    if sm not in self.methods:
                        self.methods.add(sm)
                        self.by_name[sm.split("(", 1)[0]].append(sm)
                        if code_off:
                            self.code[sm] = (len(self._bufs) - 1, code_off)

    # ---- line table (debug_info_item) ----------------------------------------
    def positions(self, smali):
        """-> (insns_size_in_code_units, [(pc, line), ...]) or None (no code / no line table).
        In R8 output the dex 'line' IS the residual position used in mapping.txt."""
        if smali in self._pos_cache:
            return self._pos_cache[smali]
        res = None
        ent = self.code.get(smali)
        if ent:
            b = self._bufs[ent[0]]
            co = ent[1]
            dbg = struct.unpack_from("<I", b, co + 8)[0]
            insns = struct.unpack_from("<I", b, co + 12)[0]
            table = []
            if dbg:
                off = dbg
                line, off = _uleb(b, off)
                nparams, off = _uleb(b, off)
                for _ in range(nparams):
                    _, off = _uleb(b, off)
                addr = 0
                while True:
                    op = b[off]
                    off += 1
                    if op == 0x00:
                        break
                    elif op == 0x01:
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
            res = (insns, table) if table else (insns, None)
        self._pos_cache[smali] = res
        return res

    def instructions(self, smali):
        """-> [(pc, units, is_payload)] for the method's insns (switch / array payloads flagged)."""
        ent = self.code.get(smali)
        if not ent:
            return None
        b, co = self._bufs[ent[0]], self.code[smali][1]
        insns = struct.unpack_from("<I", b, co + 12)[0]
        base = co + 16
        out, pc = [], 0
        while pc < insns:
            unit = struct.unpack_from("<H", b, base + 2 * pc)[0]
            op = unit & 0xFF
            payload = op == 0 and unit in (0x0100, 0x0200, 0x0300)
            if unit == 0x0100:    # packed-switch-payload
                n = struct.unpack_from("<H", b, base + 2 * pc + 2)[0] * 2 + 4
            elif unit == 0x0200:  # sparse-switch-payload
                n = struct.unpack_from("<H", b, base + 2 * pc + 2)[0] * 4 + 2
            elif unit == 0x0300:  # fill-array-data-payload
                width = struct.unpack_from("<H", b, base + 2 * pc + 2)[0]
                size = struct.unpack_from("<I", b, base + 2 * pc + 4)[0]
                n = (size * width + 1) // 2 + 4
            else:
                n = OP_UNITS[op]
            out.append((pc, n, payload))
            pc += n
        return out

    def pc_ranges(self, smali, s, e):
        """Executable bytecode ranges [start, end) in 16-bit code units whose line-table position
        is in [s, e]. Clipped to instruction boundaries; switch/array payload data is excluded
        (R8's pc-encoded line tables also cover payloads, which never execute)."""
        p = self.positions(smali)
        if not p or p[1] is None:
            return None
        insns, table = p
        spans = []
        for i, (pc, line) in enumerate(table):
            if s <= line <= e:
                end = table[i + 1][0] if i + 1 < len(table) else insns
                if end > pc:
                    spans.append((pc, end))
        if not spans:
            return []
        out = []
        for ipc, n, payload in self.instructions(smali) or ():
            if payload or not any(a <= ipc < b for a, b in spans):
                continue
            if out and out[-1][1] == ipc:
                out[-1][1] = ipc + n
            else:
                out.append([ipc, ipc + n])
        return out


# --------------------------------------------------------------------------- Kotlin source fallback

KT_BASIC = {"Int": "int", "Long": "long", "Boolean": "boolean", "Float": "float", "Double": "double",
            "Short": "short", "Byte": "byte", "Char": "char", "Unit": "void", "String": "java.lang.String",
            "Any": "java.lang.Object", "List": "java.util.List", "MutableList": "java.util.List",
            "Map": "java.util.Map", "MutableMap": "java.util.Map", "Set": "java.util.Set",
            "MutableSet": "java.util.Set", "Collection": "java.util.Collection",
            "IntArray": "int[]", "LongArray": "long[]", "ByteArray": "byte[]", "BooleanArray": "boolean[]",
            "CharSequence": "java.lang.CharSequence", "Throwable": "java.lang.Throwable"}
KT_BOX = {"Int": "java.lang.Integer", "Long": "java.lang.Long", "Boolean": "java.lang.Boolean",
          "Float": "java.lang.Float", "Double": "java.lang.Double", "Short": "java.lang.Short",
          "Byte": "java.lang.Byte", "Char": "java.lang.Character"}


def _split_top(s, sep=","):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def kotlin_type_to_java(t: str):
    """Best effort. Returns a Java type name, or a '?Simple' pattern matched by simple name."""
    t = t.strip()
    t = re.sub(r"^@\S+\s+", "", t)
    nullable = t.endswith("?")
    t = t.rstrip("?").strip()
    if t.startswith("suspend "):
        t = t[len("suspend "):]
        suspend = True
    else:
        suspend = False
    if t.startswith("(") and "->" in t:  # function type
        inner = t[1:t.index(")")] if ")" in t else ""
        n = len([x for x in _split_top(inner) if x.strip()]) + (1 if suspend else 0)
        return f"kotlin.jvm.functions.Function{n}"
    if t.startswith("("):
        return "kotlin.jvm.functions.Function?"  # truncated lambda type, e.g. '()'
    base = re.sub(r"<.*>$", "", t).strip()
    if base == "Array":
        return "?[]"
    if nullable and base in KT_BOX:
        return KT_BOX[base]
    if base in KT_BASIC:
        return KT_BASIC[base]
    return "?" + base.split(".")[-1]


def parse_kotlin_params(src: str):
    """'(a: Int, b: String?)' -> ['int','java.lang.String']; None when unparseable."""
    if not src:
        return None
    s = src.strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1]
    elif s.startswith("("):
        s = s[1:]
    out = []
    for p in _split_top(s):
        p = p.strip()
        if not p:
            continue
        p = re.sub(r"^(?:vararg|noinline|crossinline)\s+", "", p)
        if ":" not in p:
            return None
        ty = p.split(":", 1)[1]
        ty = ty.split("=", 1)[0] if "=" in ty and "->" not in ty else ty
        out.append(kotlin_type_to_java(ty))
    return out


def kt_type_ok(pattern: str, java: str) -> bool:
    if not pattern.startswith("?") and not pattern.endswith("?"):
        return pattern == java
    if pattern == "kotlin.jvm.functions.Function?":
        return java.startswith("kotlin.jvm.functions.Function")
    if pattern == "?[]":
        return java.endswith("[]")
    return simple_name(java) == pattern[1:]


# --------------------------------------------------------------------------- resolution

class Target:
    def __init__(self, tid, cls, member=None, kind="method", desc=None, params_src=None, return_src=None,
                 original_smali=None):
        self.id, self.cls, self.member, self.kind = tid, cls, member, kind or "method"
        self.desc, self.params_src, self.return_src = desc, params_src, return_src
        self.original_smali = original_smali
        self.notes = []
        self.args = self.ret = None
        if desc:
            self.args, self.ret = parse_desc(desc)
        if not self.member:
            self.kind = "class"


def name_variants(name):
    return {name, name + "$default", name + "$suspendImpl"}


def resolve_class_name(cls, mp: Mapping, usage: Usage):
    """Accept 'a.b.Outer.Inner' as well as 'a.b.Outer$Inner'."""
    if cls in mp.cls_o2r or cls in mp.qualified_holders or cls in usage.removed_classes or cls in usage.members:
        return cls
    parts = cls.split(".")
    for i in range(len(parts) - 1, 0, -1):
        cand = ".".join(parts[:i]) + "$" + "$".join(parts[i:])
        if cand in mp.cls_o2r or cand in mp.qualified_holders or cand in usage.removed_classes:
            return cand
    return cls


def args_match(t: Target, ln: Line):
    """-> 'exact' | 'extra_params' | 'heuristic' | None"""
    if t.args is not None:
        if ln.args == t.args:
            return "exact"
        # simple-name fallback (R8 occasionally writes simple names for synthetics)
        if len(ln.args) == len(t.args) and all(simple_name(a) == simple_name(b) for a, b in zip(ln.args, t.args)):
            return "exact"
        return None
    pats = parse_kotlin_params(t.params_src)
    if pats is None:
        return "heuristic"  # name only
    if len(ln.args) == len(pats) and all(kt_type_ok(p, a) for p, a in zip(pats, ln.args)):
        return "heuristic"
    # truncated source text such as '(onDone: ()' -> treat the parsed params as a prefix
    src = t.params_src or ""
    if src.count("(") != src.count(")") and len(ln.args) >= len(pats) and \
            all(kt_type_ok(p, a) for p, a in zip(pats, ln.args)):
        return "heuristic_prefix"
    # suspend (+Continuation) or @Composable (+Composer,int[,int...])
    if len(ln.args) > len(pats) and all(kt_type_ok(p, a) for p, a in zip(pats, ln.args)):
        extra = ln.args[len(pats):]
        if extra == ["kotlin.coroutines.Continuation"] or (
                extra and extra[0] == "androidx.compose.runtime.Composer" and all(x == "int" for x in extra[1:])):
            return "extra_params"
    return None


def frame_str(ln: Line, with_line=True) -> str:
    """'net.a.B.m(int):42' — original frame; for outer frames the number is the call-site line."""
    base = f"{ln.holder}.{ln.name}({','.join(ln.args)})"
    return f"{base}:{src_lines(ln) or '?'}" if with_line else base


def src_lines(ln: Line):
    if ln.os is None:
        return None
    return ln.os if ln.oe is None else f"{ln.os}:{ln.oe}"


def add_pc_ranges(entry, dex: DexIndex):
    """Translate each residual position range into dex bytecode offsets (16-bit code units)."""
    p = dex.positions(entry["caller_smali"])
    if p is None:
        entry["line_table"] = "no_code" if entry["caller_smali"] not in dex.code else "absent"
        return
    insns, table = p
    entry["insns_size"] = insns
    entry["line_table"] = "present" if table else "absent"
    covered = []
    for r in entry.get("ranges", ()):
        if r["pos"] is None or table is None:
            r["dex_pc"] = None
            continue
        s, e = map(int, r["pos"].split(":"))
        if (s, e) == (0, 65535):  # catch-all: the whole method body
            r["dex_pc"] = [[0, insns]]
        else:
            r["dex_pc"] = dex.pc_ranges(entry["caller_smali"], s, e)
        covered += r["dex_pc"] or []
    # merged view over all ranges of this caller
    merged = []
    for a, b in sorted(covered):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    entry["dex_pc_all"] = merged
    entry["dex_pc_units"] = sum(b - a for a, b in merged)


def resolve(t: Target, mp: Mapping, usage: Usage, seeds: Seeds, dex: DexIndex | None):
    cls = resolve_class_name(t.cls, mp, usage)
    res_cls, cstat = mp.class_status(cls)
    rec = {
        "id": t.id,
        "query": {"class_fqn": t.cls, "member": t.member, "kind": t.kind,
                  "params_source": t.params_src, "return_source": t.return_src,
                  "original_smali": t.original_smali or (
                      f"L{cls.replace('.', '/')};" + (f"->{t.member}{t.desc}" if t.member and t.desc else ""))},
        "class": {"original": cls, "residual": res_cls, "status": cstat,
                  "residual_smali": f"L{res_cls.replace('.', '/')};" if res_cls else None,
                  "removed_in_usage": cls in usage.removed_classes,
                  "in_seeds": seeds.has(cls)},
    }
    if dex and res_cls:
        rec["class"]["in_dex"] = rec["class"]["residual_smali"] in dex.classes
    notes = list(t.notes)

    # ---- class-only query
    if t.kind == "class":
        removed = res_cls is None or cstat == "removed_tombstone"
        rec.update(fate=cstat, removed=removed, smali=None if removed else rec["class"]["residual_smali"])
        if cstat == "merged_or_inlined":
            notes.append("no class line; members appear qualified under other classes (merged or inlined)")
        rec["notes"] = notes
        return rec

    # ---- field query
    if t.kind == "field":
        hits = [f for f in mp.fields if f[2] == cls and f[4] == t.member]
        res = []
        for bo, br, holder, ftype, name, rname, meta in hits:
            rsig = next((m.get("signature") for m in meta if m.get("id") == "com.android.tools.r8.residualsignature"),
                        None) or java_to_desc(ftype, mp.rename_class)
            res.append({"smali": f"L{br.replace('.', '/')};->{rname}:{rsig}", "block": bo, "moved": bo != cls,
                        "type_changed": any(m.get("id") == "com.android.tools.r8.residualsignature" for m in meta)})
        ul = usage.lookup(cls, t.member)
        fate = ("moved" if res and all(r["moved"] for r in res) else
                ("kept" if res and res[0]["smali"].split("->")[1].split(":")[0] == t.member else "renamed") if res else
                ("tree_shaken" if ul or cls in usage.removed_classes else "optimized_away"))
        rec.update(fate=fate, removed=not res, smali=res[0]["smali"] if res else None, residual=res,
                   usage={"member_lines": ul}, notes=notes)
        return rec

    # ---- method query
    residual, inlined, near = [], {}, []
    match_kinds = set()
    for variant in sorted(name_variants(t.member)):
        is_main = variant == t.member
        for gi, pos in mp.by_key.get((cls, variant), ()):
            bo, br, group = mp.groups[gi]
            ln = group[pos]
            mk = args_match(t, ln) if is_main else ("variant" if t.args is None or ln.args[:len(t.args)] == t.args else None)
            if mk is None:
                near.append(ln.original())
                continue
            last = group[-1]
            smali, dsrc = mp.residual_smali_src(bo, br, last)
            # outer frame = the same method again with strengthened/simple-named types
            # (e.g. Continuation -> ContinuationImpl): that outer line IS this method's residual
            same_outer = pos < len(group) - 1 and last.holder == cls and last.name == ln.name and \
                len(last.args) == len(ln.args)
            if same_outer and pos != len(group) - 1:
                mk = mk + "+strengthened_types" if mk else mk
            if pos == len(group) - 1 or same_outer:
                entry = {"smali": smali, "original": last.original(), "block": bo,
                         "moved": bo != cls, "name_kept": last.res == t.member,
                         "signature_changed": mp.residual_desc_of(bo, last) is not None,
                         "descriptor_source": dsrc,
                         "synthesized": "com.android.tools.r8.synthesized" in last.meta_ids(),
                         "mapping_line": last.lineno, "variant": None if is_main else variant, "match": mk}
                if not any(r["smali"] == smali and r["variant"] == entry["variant"] for r in residual):
                    residual.append(entry)
            else:
                k = (smali, None if is_main else variant)
                e = inlined.setdefault(k, {"caller_smali": smali, "caller_original": last.original(),
                                           "caller_block": bo, "descriptor_source": dsrc,
                                           "depth": len(group) - 1 - pos,
                                           "positions": 0, "variant": None if is_main else variant,
                                           "match": mk, "first_mapping_line": ln.lineno})
                e["positions"] += 1
                e["depth"] = min(e["depth"], len(group) - 1 - pos)
                # inline chain innermost (this function) -> outermost (the dex method)
                # first frame without its own line (that is in src_lines); outer frames keep the call-site line
                chain = [frame_str(l, with_line=l is not ln) for l in group[pos:]]
                chains = e.setdefault("chains", [])
                if chain not in chains:
                    chains.append(chain)
                e.setdefault("ranges", []).append({
                    "pos": f"{ln.s}:{ln.e}" if ln.s is not None else None,
                    "src_lines": src_lines(ln),
                    "depth": len(group) - 1 - pos,
                    # >0: code of functions this one called was inlined here too (src_lines is then a call-site line)
                    "inner_frames": pos,
                    "chain": chains.index(chain),
                    "mapping_line": ln.lineno,
                })
            if is_main:
                match_kinds.add(mk)

    main_res = [r for r in residual if r["variant"] is None]
    main_inl = [v for v in inlined.values() if v["variant"] is None]
    # outlined parts: outlineCallsite metadata on any group whose residual line is this method
    outlined = False
    for gi, pos in mp.by_key.get((cls, t.member), ()):
        group = mp.groups[gi][2]
        if pos == len(group) - 1 and args_match(t, group[pos]) and \
                any("com.android.tools.r8.outlineCallsite" in l.meta_ids() for l in group):
            outlined = True
    # if Kotlin heuristic matched several overloads, keep note
    if t.args is None and len({r["original"] for r in main_res}) > 1:
        notes.append("ambiguous: several overloads match the Kotlin parameter list")

    ul = usage.lookup(cls, t.member, t.args)
    ul_any = ul or usage.lookup(cls, t.member)
    if main_res:
        if all(r["moved"] for r in main_res):
            fate = "moved"
        elif any(r["name_kept"] for r in main_res if not r["moved"]):
            fate = "kept"
        else:
            fate = "renamed"
        removed = False
    elif main_inl:
        fate, removed = "inlined", True
    elif ul or (cls in usage.removed_classes):
        fate, removed = "tree_shaken", True
    elif ul_any:
        # usage.txt prints some members with their already-optimized parameter list
        fate, removed = "tree_shaken", True
        ul = ul_any
        notes.append("usage.txt lists this name with a different (optimized) parameter list")
    elif cstat == "absent" and cls not in usage.members:
        fate, removed = "not_found", True
        notes.append("class appears nowhere in mapping.txt or usage.txt (not part of this build?)")
    else:
        fate, removed = "optimized_away", True
    flags = []
    if any(r["signature_changed"] for r in main_res):
        flags.append("signature_changed")
    if main_res and main_inl:
        flags.append("also_inlined")
    if outlined:
        flags.append("outlined_parts")
    if any(r["synthesized"] for r in main_res):
        flags.append("synthesized")
    if any(m and "strengthened_types" in m for m in match_kinds):
        flags.append("residual_has_strengthened_types")
    if "extra_params" in match_kinds:
        flags.append("matched_with_suspend_or_composable_params")
    if t.args is None:
        flags.append("matched_from_kotlin_source" if match_kinds else "unparsed_params")
    if ul and not removed:
        flags.append("listed_in_usage_but_present")
    if ul and fate == "inlined":
        notes.append("listed in usage.txt; body survives inlined into callers")
    if not main_res and not main_inl and near:
        notes.append(f"{len(near)} mapping line(s) with same name but different parameters")

    if dex:
        for r in residual:
            r["in_dex"] = r["smali"] in dex.methods
        for v in inlined.values():
            v["in_dex"] = v["caller_smali"] in dex.methods
            add_pc_ranges(v, dex)

    if fate == "inlined" and cstat in ("absent", "merged_or_inlined"):
        notes.append("class has no own class line: fully inlined/merged away")
    rec.update({
        "fate": fate,
        "removed": removed,
        "removed_reason": {"inlined": "inlined into every caller (no standalone method)",
                           "tree_shaken": "unreachable, listed in usage.txt",
                           "optimized_away": "absent from mapping and usage (optimized away)",
                           "not_found": "class not present in this build's mapping/usage"}.get(fate),
        "smali": main_res[0]["smali"] if main_res else None,
        "flags": flags,
        "residual": main_res,
        "inlined_into": sorted(main_inl, key=lambda v: (-v["positions"], v["caller_smali"])),
        "variants": [r for r in residual if r["variant"]] +
                    [dict(v, kind="inlined") for v in inlined.values() if v["variant"]],
        "usage": {"member_lines": ul, "class_removed": cls in usage.removed_classes},
        "in_seeds": seeds.has(cls, t.member, t.args),
        "notes": notes,
    })
    return rec


# --------------------------------------------------------------------------- CLI

def autodetect(d, pattern):
    hits = sorted(glob.glob(os.path.join(d, pattern)))
    return hits[0] if hits else None


def load_targets(path):
    out = []
    with open(path, newline="", encoding="utf-8") as fh:
        for i, row in enumerate(csv.DictReader(fh), 1):
            sig = (row.get("smali_signature") or "").strip()
            cls, member, desc = row.get("class_fqn", "").strip(), (row.get("member_name") or "").strip(), None
            note = None
            if sig:
                try:
                    scls, smem, sdesc = split_smali(sig)
                    if sdesc:
                        parse_desc(sdesc)
                except (ValueError, KeyError, IndexError):
                    scls = smem = sdesc = None
                    note = "smali_signature unparseable; matched from params_source instead"
                if scls and cls and scls != cls and smem == member:
                    note = f"class_fqn {cls} disagrees with smali_signature class {scls}; used the smali class"
                    cls = scls
                cls = cls or scls
                member = member or smem
                desc = sdesc if (sdesc and (smem == member or not member)) else None
            t = Target(row.get("id") or f"row{i}", cls, member or None, (row.get("kind") or "method").strip(),
                       desc, row.get("params_source"), row.get("return_source"), sig or None)
            if note:
                t.notes.append(note)
            out.append(t)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir")
    ap.add_argument("--mapping")
    ap.add_argument("--usage")
    ap.add_argument("--seeds")
    ap.add_argument("--apk")
    ap.add_argument("--no-apk", action="store_true", help="skip dex verification even if an APK is found")
    ap.add_argument("--targets")
    ap.add_argument("--class", dest="cls")
    ap.add_argument("--member")
    ap.add_argument("--kind", default="method", choices=["method", "field", "class"])
    ap.add_argument("--desc", help="original JVM descriptor, e.g. '(Ljava/lang/String;)V'")
    ap.add_argument("--params", help="Kotlin source params, e.g. '(id: String, n: Int?)' (fallback)")
    ap.add_argument("--returns")
    ap.add_argument("-o", "--out")
    ap.add_argument("--summary", action="store_true", help="print a fate summary to stderr")
    a = ap.parse_args(argv)

    d = a.dir
    mapping = a.mapping or (d and autodetect(d, "*mapping.txt"))
    usage_p = a.usage or (d and autodetect(d, "*usage.txt"))
    seeds_p = a.seeds or (d and autodetect(d, "*seeds.txt"))
    apk = None if a.no_apk else (a.apk or (d and autodetect(d, "*.apk")))
    if not mapping:
        ap.error("mapping.txt not found (use --mapping or --dir)")

    if a.targets:
        targets = load_targets(a.targets)
    elif a.cls:
        kind = "class" if not a.member else a.kind
        targets = [Target("q1", a.cls, a.member, kind, a.desc, a.params, a.returns)]
    else:
        ap.error("give --targets CSV or --class")

    wanted = set()
    wanted_f = set()
    for t in targets:
        if t.kind == "field":
            wanted_f.add(t.member)
        elif t.member:
            wanted |= name_variants(t.member)

    print(f"[dex-sig-map] mapping {mapping}", file=sys.stderr)
    mp = Mapping(mapping, wanted, wanted_f)
    print(f"[dex-sig-map]   {mp.n_lines} lines, {len(mp.cls_o2r)} class lines, "
          f"{len(mp.groups)} relevant inline groups, map version {mp.header.get('map_version')}", file=sys.stderr)
    usage = Usage(usage_p)
    print(f"[dex-sig-map] usage {usage_p}: {len(usage.removed_classes)} removed classes, "
          f"{len(usage.members)} classes with removed members", file=sys.stderr)
    seeds = Seeds(seeds_p)
    dex = None
    if apk:
        dex = DexIndex(apk)
        mp.dex = dex
        print(f"[dex-sig-map] apk {apk}: {len(dex.dex_files)} dex, {len(dex.classes)} classes, "
              f"{len(dex.methods)} defined methods", file=sys.stderr)

    meta = {"_meta": True, "mapping": mapping, "usage": usage_p, "seeds": seeds_p, "apk": apk,
            "compiler_version": mp.header.get("compiler_version"), "min_api": mp.header.get("min_api"),
            "pg_map_id": mp.header.get("pg_map_id"), "map_version": mp.header.get("map_version")}
    fh = open(a.out, "w", encoding="utf-8") if a.out else sys.stdout
    counts = defaultdict(int)
    try:
        if a.out:
            os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        fh.write(json.dumps(meta) + "\n")
        for t in targets:
            rec = resolve(t, mp, usage, seeds, dex)
            counts[rec["fate"]] += 1
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    finally:
        if a.out:
            fh.close()
    if a.summary or a.out:
        print("[dex-sig-map] fates: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())), file=sys.stderr)


if __name__ == "__main__":
    main()
