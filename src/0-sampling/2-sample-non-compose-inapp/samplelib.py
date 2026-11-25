"""samplelib — shared core of the src/0-sampling target samplers (Python 3.9+, stdlib only).

Every strategy folder carries an identical copy of this file, so each folder is standalone.
The strategy itself (which methods are candidates) lives in that folder's sample.py.

Pipeline per APK (one worker process per APK):
  1. read AndroidManifest.xml (binary AXML)  -> package, components, sdk levels
  2. read every classes*.dex                 -> every method with a code_item + its metrics
  3. optional <apk-stem>-mapping.txt next to the APK -> de-obfuscated class/method names,
     used for classification only (the .seed always holds the APK's own signatures)
  4. classify every method (library?, bucket, compose / lambda flags) and apply the
     strategy's exclusion rules -> candidate set (a set of unique smali signatures)
  5. sample min(n, |candidates|) uniformly at random, Random(f"{rng_seed}:{package}")
  6. scan bytecode for caller counts of the sampled targets, write .seed / .targets.tsv / .log
"""

import argparse
import hashlib
import json
import os
import random
import re
import statistics
import struct
import sys
import time
import traceback
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed

LIB_VERSION = "1.0"

# ============================================================================ DEX reader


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
INVOKE_OPS = frozenset(list(range(0x6E, 0x73)) + list(range(0x74, 0x79)) + [0xFA, 0xFB])
BRANCH_OPS = frozenset(list(range(0x32, 0x3E)) + [0x2B, 0x2C])      # if-*, packed/sparse-switch
ACC = [(0x1, "public"), (0x2, "private"), (0x4, "protected"), (0x8, "static"), (0x10, "final"),
       (0x20, "synchronized"), (0x40, "bridge"), (0x80, "varargs"), (0x100, "native"),
       (0x400, "abstract"), (0x1000, "synthetic"), (0x10000, "constructor")]


def acc_str(f):
    return ",".join(n for bit, n in ACC if f & bit) or "-"


class Method:
    __slots__ = ("sig", "dex", "acc", "code_off", "regs", "ins", "outs", "tries", "insns",
                 "invokes", "callees", "branches")

    def __init__(self, sig, dex, acc, code_off):
        self.sig, self.dex, self.acc, self.code_off = sig, dex, acc, code_off
        self.regs = self.ins = self.outs = self.tries = self.insns = 0
        self.invokes = self.callees = self.branches = 0


class Dex:
    """All classes*.dex of an APK. `methods`: smali sig -> Method (first definition wins).
    `supers`: class -> superclass, `class_acc`, `source_file`: class -> value."""

    def __init__(self, apk):
        self.methods, self.supers, self.class_acc, self.source_file = {}, {}, {}, {}
        self.dex_files, self._bufs, self._mids = [], [], []
        self.duplicate_defs = 0
        with zipfile.ZipFile(apk) as z:
            names = sorted((n for n in z.namelist() if re.fullmatch(r"classes\d*\.dex", n)),
                           key=lambda n: int(re.sub(r"\D", "", n) or 1))
            for n in names:
                self.dex_files.append(n)
                b = z.read(n)
                self._bufs.append(b)
                self._load(len(self._bufs) - 1, b)

    def _load(self, di, b):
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
        self._mids.append(mids)
        for i in range(nc):
            base = co + 32 * i
            cls = types[u32(base)]
            self.class_acc.setdefault(cls, u32(base + 4))
            sup = u32(base + 8)
            if sup != 0xFFFFFFFF:
                self.supers.setdefault(cls, types[sup])
            sf = u32(base + 16)
            if sf != 0xFFFFFFFF:
                self.source_file.setdefault(cls, strings[sf])
            cdo = u32(base + 24)
            if not cdo:
                continue
            off = cdo
            sfc, off = _uleb(b, off)
            ifc, off = _uleb(b, off)
            dm, off = _uleb(b, off)
            vm, off = _uleb(b, off)
            for _ in range(sfc + ifc):
                _, off = _uleb(b, off)
                _, off = _uleb(b, off)
            for cnt in (dm, vm):
                idx = 0
                for _ in range(cnt):
                    d, off = _uleb(b, off)
                    idx += d
                    acc, off = _uleb(b, off)
                    code_off, off = _uleb(b, off)
                    sm = mids[idx]
                    if sm in self.methods:
                        self.duplicate_defs += 1
                        continue
                    m = Method(sm, di, acc, code_off)
                    if code_off:
                        m.regs, m.ins, m.outs, m.tries = struct.unpack_from("<HHHH", b, code_off)
                        m.insns = u32(code_off + 12)
                    self.methods[sm] = m

    def scan(self, callers_for=None):
        """Walk all bytecode once. Fills invokes/callees/branches of every method with code and
        returns {callee sig: set(caller sig)} for callees in `callers_for` (exact signature
        match of the invoke's method_id; calls through a subclass/interface ref don't count)."""
        callers = defaultdict(set)
        for di, b in enumerate(self._bufs):
            mids = self._mids[di]
            want = [s in callers_for for s in mids] if callers_for else None
            units = memoryview(b if len(b) % 2 == 0 else b + b"\0").cast("H")
            for m in self.methods.values():
                if m.dex != di or not m.code_off:
                    continue
                pc, base, end = 0, (m.code_off + 16) // 2, m.insns
                inv = br = 0
                callees = set()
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
                        inv += 1
                        callees.add(midx)
                        if want and want[midx]:
                            callers[mids[midx]].add(m.sig)
                    elif op in BRANCH_OPS:
                        br += 1
                    pc += OP_UNITS[op]
                m.invokes, m.callees, m.branches = inv, len(callees), br
        return callers

    def chain(self, cls, limit=40):
        out = []
        while cls in self.supers and len(out) < limit:
            cls = self.supers[cls]
            out.append(cls)
        return out


# ============================================================================ AndroidManifest (AXML)

ATTR_IDS = {0x01010003: "name", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion",
            0x0101021B: "versionCode", 0x0101021C: "versionName"}
COMPONENT_TAGS = ("application", "activity", "activity-alias", "service", "receiver", "provider")


def _pool(b, off):
    n, _, flags, sstart = struct.unpack_from("<IIII", b, off + 8)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from(f"<{n}I", b, off + 28)
    base = off + sstart
    out = []
    for o in offs:
        p = base + o
        if utf8:
            n1 = b[p]; p += 2 if n1 & 0x80 else 1           # noqa: E702  char count
            n2 = b[p]
            if n2 & 0x80:
                n2 = ((n2 & 0x7F) << 8) | b[p + 1]; p += 2   # noqa: E702
            else:
                p += 1
            out.append(b[p:p + n2].decode("utf-8", errors="replace"))
        else:
            ln = struct.unpack_from("<H", b, p)[0]; p += 2   # noqa: E702
            if ln & 0x8000:
                ln = ((ln & 0x7FFF) << 16) | struct.unpack_from("<H", b, p)[0]; p += 2   # noqa: E702
            out.append(b[p:p + 2 * ln].decode("utf-16-le", errors="replace"))
    return out


def read_manifest(apk):
    """-> {package, versionCode, versionName, minSdk, targetSdk, application, components:[(tag, cls)],
    launcher:[cls]}. Best effort; missing values are ''."""
    info = {"package": "", "versionCode": "", "versionName": "", "minSdk": "", "targetSdk": "",
            "application": "", "components": [], "launcher": []}
    with zipfile.ZipFile(apk) as z:
        b = z.read("AndroidManifest.xml")
    strings, resmap = [], []
    off = 8
    stack, cur_comp, intent = [], None, {"main": False, "launcher": False}
    while off + 8 <= len(b):
        ctype, hsize, csize = struct.unpack_from("<HHI", b, off)
        if csize == 0:
            break
        if ctype == 0x0001:
            strings = _pool(b, off)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from(f"<{(csize - 8) // 4}I", b, off + 8))
        elif ctype == 0x0102:
            _, name_i, astart, asize, acount = struct.unpack_from("<IIHHH", b, off + 16)
            tag = strings[name_i] if name_i < len(strings) else ""
            attrs = {}
            for k in range(acount):
                a = off + 16 + astart + k * asize
                _, an, raw, _, _, dtype, data = struct.unpack_from("<IIIHBBI", b, a)
                key = strings[an] if an < len(strings) and strings[an] else ""
                if an < len(resmap) and resmap[an] in ATTR_IDS:
                    key = ATTR_IDS[resmap[an]]
                if raw != 0xFFFFFFFF and raw < len(strings):
                    val = strings[raw]
                elif dtype == 0x03 and data < len(strings):
                    val = strings[data]
                else:
                    val = str(data)
                attrs[key] = val
            stack.append(tag)
            if tag == "manifest":
                info["package"] = attrs.get("package", "")
                info["versionCode"] = attrs.get("versionCode", "")
                info["versionName"] = attrs.get("versionName", "")
            elif tag == "uses-sdk":
                info["minSdk"] = attrs.get("minSdkVersion", "")
                info["targetSdk"] = attrs.get("targetSdkVersion", "")
            elif tag in COMPONENT_TAGS and attrs.get("name"):
                cls = attrs["name"]
                if cls.startswith("."):
                    cls = info["package"] + cls
                elif "." not in cls:
                    cls = info["package"] + "." + cls
                info["components"].append((tag, cls))
                if tag == "application":
                    info["application"] = cls
                cur_comp = cls if tag in ("activity", "activity-alias") else None
            elif tag == "intent-filter":
                intent = {"main": False, "launcher": False}
            elif tag == "action" and attrs.get("name") == "android.intent.action.MAIN":
                intent["main"] = True
            elif tag == "category" and attrs.get("name") == "android.intent.category.LAUNCHER":
                intent["launcher"] = True
        elif ctype == 0x0103:
            tag = stack.pop() if stack else ""
            if tag == "intent-filter" and intent["main"] and intent["launcher"] and cur_comp:
                if cur_comp not in info["launcher"]:
                    info["launcher"].append(cur_comp)
        elif ctype == 0x0003:
            off += hsize
            continue
        off += csize
    return info


# ============================================================================ R8 mapping (optional)

_MEM = re.compile(r"^\s+(?:(\d+):(\d+):)?(\S+) (\S+?)\((.*?)\)(?::\d+(?::\d+)?)? -> (\S+)$")
PRIM_J2D = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S",
            "int": "I", "long": "J", "float": "F", "double": "D"}


def _j2d(t):
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2]
    return "[" * dims + (PRIM_J2D[t] if t in PRIM_J2D else "L" + t.replace(".", "/") + ";")


class Mapping:
    """Reverse ProGuard/R8 mapping: residual class desc -> original class desc, and
    (residual class desc, residual method name) -> {original desc: original name}.
    Only used to classify obfuscated APKs; never to rewrite the output signatures."""

    def __init__(self, path):
        self.path = path
        self.cls = {}                       # 'La/b;' -> 'Lorig/C;'
        self.meth = defaultdict(dict)       # ('La/b;', 'x') -> {'(Lorig..)V': 'origName'}
        self.class_collisions = 0
        cur_obf = None
        stack = None                        # (range, residual, [(orig name, orig desc)])

        def flush():
            if stack and cur_obf:
                name, desc = stack[2][-1]   # last line of an inline stack = the dex method
                self.meth[(cur_obf, stack[1])].setdefault(desc, name)

        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("#") or not line.strip():
                    continue
                if not line[0].isspace():
                    flush()
                    stack = None
                    if " -> " not in line:
                        cur_obf = None
                        continue
                    orig, obf = line.rstrip().rstrip(":").split(" -> ", 1)
                    od = _j2d(orig.strip())
                    cur_obf = _j2d(obf.strip())
                    if cur_obf in self.cls and self.cls[cur_obf] != od:
                        self.class_collisions += 1
                    else:
                        self.cls[cur_obf] = od
                    continue
                if line.lstrip().startswith("#"):
                    continue
                m = _MEM.match(line.rstrip())
                if not m:
                    continue                # field line
                a, z, ret, name, args, res = m.groups()
                rng = (a, z) if a is not None else None
                if "." in name:             # holder-qualified: inlined/moved from another class
                    if stack and rng is not None and stack[0] == rng and stack[1] == res:
                        continue
                    flush()
                    stack = None
                    continue
                desc = "(" + "".join(_j2d(t) for t in args.split(",") if t) + ")" + _j2d(ret)
                if stack and rng is not None and stack[0] == rng and stack[1] == res:
                    stack[2].append((name, desc))
                else:
                    flush()
                    stack = (rng, res, [(name, desc)])
            flush()

    def class_desc(self, d):
        return self.cls.get(d, d)

    def desc(self, d):
        return re.sub(r"L[^;]+;", lambda m: self.cls.get(m.group(0), m.group(0)), d)

    def method_name(self, cls, name, odesc):
        cands = self.meth.get((cls, name))
        if not cands:
            return name, "unmapped"
        if odesc in cands:
            return cands[odesc], "exact"
        names = set(cands.values())
        if len(names) == 1:
            return next(iter(names)), "name"
        return name, "ambiguous"


def find_mapping(apk):
    d, stem = os.path.dirname(apk), os.path.splitext(os.path.basename(apk))[0]
    p = os.path.join(d, stem + "-mapping.txt")
    if os.path.isfile(p):
        return p
    p = os.path.join(d, "mapping.txt")
    return p if os.path.isfile(p) else None


# ============================================================================ classification

COMPOSER = "Landroidx/compose/runtime/Composer;"
COMPOSE_PKG = "Landroidx/compose/"
LAMBDA_SUPERS = {"Lkotlin/jvm/internal/Lambda;", "Lkotlin/coroutines/jvm/internal/SuspendLambda;",
                 "Lkotlin/coroutines/jvm/internal/RestrictedSuspendLambda;",
                 "Lkotlin/jvm/internal/FunctionReferenceImpl;", "Lkotlin/jvm/internal/FunctionReference;",
                 "Lkotlin/jvm/internal/PropertyReference0Impl;", "Lkotlin/jvm/internal/PropertyReference1Impl;"}
COMPONENT_SUPERS = {"Landroid/app/Activity;", "Landroid/app/Service;", "Landroid/content/BroadcastReceiver;",
                    "Landroid/content/ContentProvider;", "Landroid/app/Application;"}
UI_SUPERS = ("Landroidx/fragment/app/Fragment;", "Landroid/app/Fragment;", "Landroid/view/View;",
             "Landroidx/recyclerview/widget/RecyclerView$Adapter;", "Landroidx/recyclerview/widget/RecyclerView$ViewHolder;")
DATA_SEGMENTS = {"data", "repository", "repositories", "repo", "database", "db", "datasource", "network",
                 "remote", "local", "api", "dao", "entity", "entities", "dto", "persistence", "storage"}
DATA_SUFFIXES = ("Repository", "RepositoryImpl", "Repo", "RepoImpl", "Dao", "DataSource", "Database",
                 "Api", "ApiService", "Dto", "Entity", "Store", "DataStore")
ANON_RE = re.compile(r"\$\d+(?=\$|;)")
SYNTH_LAMBDA_CLS = ("$$ExternalSyntheticLambda", "$$Lambda$", "-$$Lambda$")


def top_class(cls):
    return cls.split("$", 1)[0] + ";" if "$" in cls else cls


def lambda_kind(cls, name, chain):
    """'' or why the method is lambda/callback code: lambda-named body, synthetic lambda class,
    Kotlin Lambda/SuspendLambda/FunctionReference subclass, or anonymous class ($N)."""
    if "$lambda$" in name or name.startswith("lambda$") or "$lambda-" in name or name.startswith("$r8$lambda$"):
        return "lambda_body"
    if any(s in cls for s in SYNTH_LAMBDA_CLS):
        return "synthetic_lambda_class"
    if any(s in LAMBDA_SUPERS for s in chain):
        return "kotlin_lambda_class"
    if ANON_RE.search(cls):
        return "anonymous_class"
    return ""


class Info:
    """Per-method facts used by the strategies and written to the log/TSV.
    `cls`, `name`, `desc` are de-obfuscated when a mapping is available."""
    __slots__ = ("sig", "m", "cls", "name", "desc", "top", "chain", "is_lib", "lib_group", "lam",
                 "has_composer", "compose_type", "compose_sub", "compose_holder", "compose_host",
                 "bucket", "map_how")


def lib_group(cls):
    parts = cls[1:-1].split("/")[:-1]
    return "/".join(parts[:2]) if parts else "(default)"


def classify_all(dex, mapping, app_prefixes):
    """-> {sig: Info} for every method that has a code_item."""
    deobf_cls = mapping.class_desc if mapping else (lambda d: d)
    deobf_desc = mapping.desc if mapping else (lambda d: d)
    pref = tuple("L" + p.replace(".", "/") + "/" for p in app_prefixes)
    chain_cache = {}

    def ochain(cls):          # original-name super chain of a residual class
        if cls not in chain_cache:
            chain_cache[cls] = [deobf_cls(c) for c in dex.chain(cls)]
        return chain_cache[cls]

    infos = {}
    hosts = set()
    for sig, m in dex.methods.items():
        if not m.code_off:
            continue
        rcls, rest = sig.split("->", 1)
        rname, rdesc = rest.split("(", 1)
        rdesc = "(" + rdesc
        i = Info()
        i.sig, i.m = sig, m
        i.cls = deobf_cls(rcls)
        i.desc = deobf_desc(rdesc)
        if mapping:
            i.name, i.map_how = mapping.method_name(rcls, rname, i.desc)
        else:
            i.name, i.map_how = rname, "-"
        i.top = top_class(i.cls)
        i.chain = ochain(rcls)
        i.is_lib = not i.cls.startswith(pref)
        i.lib_group = lib_group(i.cls) if i.is_lib else ""
        i.has_composer = COMPOSER in i.desc
        if i.has_composer:
            hosts.add(i.top)
        infos[sig] = i
    for i in infos.values():
        simple = i.cls[1:-1].rsplit("/", 1)[-1]
        i.lam = lambda_kind(i.cls, i.name, i.chain)
        i.compose_type = COMPOSE_PKG in i.desc
        i.compose_sub = any(c.startswith(COMPOSE_PKG) for c in i.chain)
        i.compose_holder = simple.startswith("ComposableSingletons$") or simple.startswith("LiveLiterals$")
        i.compose_host = i.top in hosts
        i.bucket = bucket_of(i)
    return infos


def compose_rule(i):
    """Compose UI rule shared by 1-sample-non-compose and 2-sample-non-compose-inapp.
    -> rule name, or None if the method is not Compose UI code."""
    if i.cls.startswith(COMPOSE_PKG):
        return "compose:library"
    if i.has_composer and not i.lam:
        return "compose:composable"
    if i.lam and (i.has_composer or i.compose_host or i.compose_type or i.compose_holder):
        return "compose:lambda/callback"
    if i.compose_holder:
        return "compose:ComposableSingletons/LiveLiterals"
    if i.name in ("getStable", "$stable") or i.name.endswith("$stable"):
        return "compose:stability-marker"
    if i.compose_sub:
        return "compose:extends-compose-type"
    if i.compose_type:
        return "compose:compose-type-in-descriptor"
    return None


def bucket_of(i):
    """Descriptive bucket (first match wins); never used for selection, only for statistics."""
    if i.is_lib:
        return "library"
    if i.has_composer and not i.lam:
        return "composable"
    if i.lam and (i.has_composer or i.compose_host or i.compose_type or i.compose_holder):
        return "compose_lambda"
    if i.compose_holder or i.compose_sub or i.compose_type:
        return "compose_other"
    chain_top = [i.top] + i.chain
    if i.top.endswith("ViewModel;") or "Landroidx/lifecycle/ViewModel;" in chain_top:
        return "viewmodel"
    if any(c in COMPONENT_SUPERS for c in chain_top):
        return "component"
    if any(c in UI_SUPERS for c in chain_top):
        return "view_ui"
    path = i.top[1:-1]
    segs = set(path.split("/")[:-1])
    if segs & DATA_SEGMENTS or path.rsplit("/", 1)[-1].endswith(DATA_SUFFIXES):
        return "data_repository"
    if i.lam:
        return "lambda"
    return "other"


BUCKETS = ("library", "composable", "compose_lambda", "compose_other", "viewmodel", "component",
           "view_ui", "data_repository", "lambda", "other")


# ============================================================================ app package prefixes

def load_packages(path):
    if not path or not os.path.isfile(path):
        return {}
    with open(path) as fh:
        return {k: v for k, v in json.load(fh).items() if not k.startswith("_")}


LIB_COMPONENTS = ("android.", "androidx.", "com.google.android.", "com.google.firebase.", "kotlinx.", "io.sentry.",
                  "com.squareup.", "leakcanary.", "org.acra.")


def app_prefixes(manifest, dex, mapping, overrides):
    """-> (prefixes, source). packages.json override > applicationId > common package of the
    manifest components (for apps whose applicationId is not the code namespace)."""
    pkg = manifest["package"]
    if pkg in overrides:
        return list(overrides[pkg]), "packages.json"
    if pkg.rpartition(".")[0] in overrides:                     # debug build: <id>.debug / .dev
        return list(overrides[pkg.rpartition(".")[0]]), "packages.json(minus-suffix)"
    deobf = mapping.class_desc if mapping else (lambda d: d)
    classes = {deobf(c) for c in dex.class_acc}
    has = lambda p: any(c.startswith("L" + p.replace(".", "/") + "/") for c in classes)
    if pkg and has(pkg):
        return [pkg], "applicationId"
    # build-type / flavor suffix (applicationIdSuffix), e.g. com.x.app.debug -> com.x.app
    head, _, last = pkg.rpartition(".")
    if head.count(".") >= 1 and has(head) and re.fullmatch(r"[a-z]+", last or "-"):
        return [head], "applicationId-minus-suffix"
    pk = []
    for tag, c in manifest["components"]:
        if "L" + c.replace(".", "/") + ";" in classes and not c.startswith(LIB_COMPONENTS):
            pk.append(c.rsplit(".", 1)[0].split("."))
    if pk:
        common = pk[0]
        for p in pk[1:]:
            n = 0
            while n < min(len(common), len(p)) and common[n] == p[n]:
                n += 1
            common = common[:n]
        if len(common) >= 2:
            return [".".join(common)], "manifest-components"
        return sorted({".".join(p) for p in pk}), "manifest-components(multi)"
    return [pkg] if pkg else [], "applicationId(no-classes)"


# ============================================================================ inputs

def expand_inputs(items, variant=None):
    """APK paths, directories (searched recursively, symlinks followed, superseded/ skipped) and
    list files (one path per line, '#' comments) -> sorted unique list of APK paths."""
    out, missing = [], []

    def add_dir(d):
        for root, dirs, files in os.walk(d, followlinks=True):
            dirs[:] = sorted(x for x in dirs if x != "superseded")
            for f in sorted(files):
                if f.endswith(".apk"):
                    out.append(os.path.join(root, f))

    def add(p, base=None):
        if base and not os.path.exists(p) and os.path.exists(os.path.join(base, p)):
            p = os.path.join(base, p)
        if os.path.isdir(p):
            add_dir(p)
        elif os.path.isfile(p) and p.endswith(".apk"):
            out.append(p)
        elif os.path.isfile(p):
            with open(p) as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        add(line, os.path.dirname(os.path.abspath(p)))
        else:
            missing.append(p)

    for it in items:
        add(it)
    apks = sorted({os.path.abspath(p) for p in out})
    if variant:
        vs = set(variant.split(","))
        apks = [a for a in apks if os.path.basename(os.path.dirname(a)) in vs]
    return apks, missing


# ============================================================================ per-APK worker

TSV_COLS = ("id", "signature", "bucket", "is_lib", "lib_group", "orig_class", "orig_method", "orig_desc",
            "map_how", "lambda_kind", "has_composer", "compose_host", "access", "is_static",
            "is_constructor", "is_synthetic", "n_params", "registers", "ins", "outs", "tries",
            "insns_units", "invokes", "distinct_callees", "branches", "callers", "super", "source_file",
            "dex")


def n_params(desc):
    s = desc[1:desc.index(")")]
    return len(re.findall(r"\[*(?:L[^;]+;|[ZBCSIJFDV])", s))


def _dist(vals):
    if not vals:
        return "n=0"
    vals = sorted(vals)
    q = lambda p: vals[min(len(vals) - 1, int(p * (len(vals) - 1) + 0.5))]
    return (f"n={len(vals)} min={vals[0]} p25={q(.25)} median={statistics.median(vals):g} "
            f"mean={statistics.mean(vals):.2f} p75={q(.75)} max={vals[-1]}")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def process_apk(apk, strategy, opts):
    """Runs in a worker. -> summary dict (also writes the per-APK files)."""
    t0 = time.time()
    tm = {}
    manifest = read_manifest(apk)
    pkg = manifest["package"] or os.path.splitext(os.path.basename(apk))[0]
    tm["manifest"] = time.time() - t0
    t = time.time()
    dex = Dex(apk)
    tm["dex"] = time.time() - t
    t = time.time()
    mpath = None if opts["no_mapping"] else find_mapping(apk)
    mapping = Mapping(mpath) if mpath else None
    tm["mapping"] = time.time() - t
    t = time.time()
    prefixes, pref_src = app_prefixes(manifest, dex, mapping, opts["packages"])
    infos = classify_all(dex, mapping, prefixes)
    tm["classify"] = time.time() - t

    # ---- strategy filter -> candidate set (unique signatures)
    t = time.time()
    excluded = Counter()
    excluded_bucket = Counter()
    cands = set()
    for sig, i in infos.items():
        rule = strategy["rule"](i, opts)
        if rule:
            excluded[rule] += 1
            excluded_bucket[i.bucket] += 1
        else:
            cands.add(sig)
    cand_list = sorted(cands)
    rng = random.Random(f"{opts['rng_seed']}:{pkg}")
    k = min(opts["n"], len(cand_list))
    picked = sorted(rng.sample(cand_list, k))
    assert len(set(picked)) == len(picked)
    tm["filter_sample"] = time.time() - t

    t = time.time()
    want = set(cand_list) if opts["dump_candidates"] else set(picked)
    callers = dex.scan(callers_for=want)
    tm["scan"] = time.time() - t

    # ---- outputs
    label = os.path.basename(os.path.dirname(apk)) if opts["layout"] == "parent" else ""
    odir = os.path.join(opts["out"], label) if label else opts["out"]
    os.makedirs(odir, exist_ok=True)
    stem = pkg
    if opts["stem_suffix"].get(apk):
        stem = f"{pkg}@{opts['stem_suffix'][apk]}"
    base = os.path.join(odir, stem)

    with open(base + ".seed", "w") as fh:
        for s in picked:
            fh.write(s + "\n")

    def row(idx, sig):
        i = infos[sig]
        m = i.m
        return [f"{pkg}-{idx:03d}" if idx is not None else "", sig, i.bucket, int(i.is_lib), i.lib_group,
                i.cls, i.name, i.desc, i.map_how, i.lam or "-", int(i.has_composer), int(i.compose_host),
                acc_str(m.acc), int(bool(m.acc & 0x8)), int(bool(m.acc & 0x10000)), int(bool(m.acc & 0x1000)),
                n_params(i.desc), m.regs, m.ins, m.outs, m.tries, m.insns, m.invokes, m.callees, m.branches,
                len(callers.get(sig, ())), i.chain[0] if i.chain else "", dex.source_file.get(sig.split("->")[0], ""),
                dex.dex_files[m.dex]]

    with open(base + ".targets.tsv", "w") as fh:
        fh.write("\t".join(TSV_COLS) + "\n")
        for n, s in enumerate(picked):
            fh.write("\t".join(map(str, row(n, s))) + "\n")
    if opts["dump_candidates"]:
        with open(base + ".candidates.tsv", "w") as fh:
            fh.write("\t".join(TSV_COLS) + "\tpicked\n")
            ps = set(picked)
            for s in cand_list:
                fh.write("\t".join(map(str, row(None, s))) + f"\t{int(s in ps)}\n")

    total = time.time() - t0
    all_m = len(dex.methods)
    with_code = len(infos)
    lib_n = sum(1 for i in infos.values() if i.is_lib)
    pop_b = Counter(infos[s].bucket for s in cand_list)
    smp_b = Counter(infos[s].bucket for s in picked)
    all_b = Counter(i.bucket for i in infos.values())
    map_how = Counter(infos[s].map_how for s in picked)
    lam_k = Counter(infos[s].lam or "-" for s in picked)
    libg = Counter(infos[s].lib_group for s in picked if infos[s].is_lib)
    pick_lib = sum(1 for s in picked if infos[s].is_lib)

    L = []
    w = L.append
    w(f"# {strategy['name']} — target sampling log")
    w(f"strategy           : {strategy['name']}  (sample.py v{strategy['version']}, samplelib v{LIB_VERSION})")
    w(f"strategy rule      : {strategy['desc']}")
    w(f"generated          : {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    w(f"apk                : {apk}")
    w(f"apk_size_bytes     : {os.path.getsize(apk)}")
    w(f"apk_sha256         : {sha256(apk)}")
    w(f"label (variant dir): {label or '-'}")
    w(f"package            : {pkg}")
    w(f"versionCode/Name   : {manifest['versionCode']} / {manifest['versionName']}")
    w(f"minSdk/targetSdk   : {manifest['minSdk']} / {manifest['targetSdk']}")
    w(f"application class  : {manifest['application'] or '-'}")
    w(f"launcher activity  : {', '.join(manifest['launcher']) or '-'}")
    w(f"components         : {len(manifest['components'])} " +
      str(dict(Counter(tag for tag, _ in manifest['components']))))
    w(f"app prefixes       : {', '.join(prefixes) or '-'}  (source: {pref_src})")
    w(f"mapping            : {mpath or '-'}" + (f"  (classes={len(mapping.cls)}, class_collisions="
                                                f"{mapping.class_collisions})" if mapping else ""))
    w(f"dex files          : {len(dex.dex_files)} ({', '.join(dex.dex_files)})")
    w(f"classes            : {len(dex.class_acc)}")
    w(f"rng                : random.Random('{opts['rng_seed']}:{pkg}')   n_requested={opts['n']}")
    w("")
    w("## Method population (unique smali signatures)")
    w(f"methods_total               : {all_m}   (duplicate definitions across dex ignored: {dex.duplicate_defs})")
    w(f"methods_without_code        : {all_m - with_code}   (abstract/native; never targets)")
    w(f"methods_with_code           : {with_code}")
    w(f"  library (outside prefixes): {lib_n}")
    w(f"  app code                  : {with_code - lib_n}")
    w(f"excluded_by_strategy        : {sum(excluded.values())}")
    w(f"candidates                  : {len(cand_list)}")
    w(f"sampled                     : {k}" + ("   (SHORT: fewer candidates than n)" if k < opts["n"] else ""))
    w(f"sampled_library             : {pick_lib}")
    w(f"sampling_fraction           : {k / len(cand_list):.4f}" if cand_list else "sampling_fraction           : -")
    w("")
    w("## Exclusions by rule (method counts; first matching rule wins)")
    for r, c in excluded.most_common():
        w(f"  {c:8d}  {r}")
    if not excluded:
        w("  (none)")
    w("")
    w("## Buckets: all methods with code / candidates / sampled")
    w(f"  {'bucket':18s} {'all':>8s} {'cands':>8s} {'sampled':>8s}")
    for b in BUCKETS:
        if all_b.get(b):
            w(f"  {b:18s} {all_b[b]:8d} {pop_b.get(b, 0):8d} {smp_b.get(b, 0):8d}")
    w("")
    if libg:
        w("## Sampled library methods by package group")
        for g, c in libg.most_common():
            w(f"  {c:6d}  {g}")
        w("")
    w("## Sampled targets: lambda kind / name de-obfuscation")
    w("  lambda_kind: " + ", ".join(f"{a}={b}" for a, b in lam_k.most_common()))
    w("  map_how    : " + ", ".join(f"{a}={b}" for a, b in map_how.most_common()))
    w("")
    w("## Metric distributions (candidates vs sampled)")
    for key, f in (("insns_units", lambda m: m.insns), ("registers", lambda m: m.regs),
                   ("invokes", lambda m: m.invokes), ("branches", lambda m: m.branches)):
        w(f"  {key:12s} cands  : {_dist([f(infos[s].m) for s in cand_list])}")
        w(f"  {key:12s} sampled: {_dist([f(infos[s].m) for s in picked])}")
    w(f"  {'callers':12s} sampled: {_dist([len(callers.get(s, ())) for s in picked])}")
    if opts["dump_candidates"]:
        w(f"  {'callers':12s} cands  : {_dist([len(callers.get(s, ())) for s in cand_list])}")
    w(f"  zero-caller sampled targets: {sum(1 for s in picked if not callers.get(s))}"
      "  (no direct invoke of the exact signature: entry points, overrides, callbacks, reflection)")
    w("")
    w("## Timing (s)")
    tm["total"] = time.time() - t0
    w("  " + "  ".join(f"{a}={b:.2f}" for a, b in tm.items()))
    w("")
    w("## Outputs")
    w(f"  {base}.seed          ({k} lines)")
    w(f"  {base}.targets.tsv   (one row per target, columns: {', '.join(TSV_COLS)})")
    if opts["dump_candidates"]:
        w(f"  {base}.candidates.tsv ({len(cand_list)} rows)")
    w("")
    w("## Sampled targets (id  bucket  callers  insns  signature)")
    for n, s in enumerate(picked):
        w(f"  {pkg}-{n:03d}  {infos[s].bucket:16s} {len(callers.get(s, ())):5d} {infos[s].m.insns:6d}  {s}")
    with open(base + ".log", "w") as fh:
        fh.write("\n".join(L) + "\n")

    return {"label": label or "-", "package": pkg, "apk": apk, "strategy": strategy["name"],
            "n_requested": opts["n"], "rng_seed": opts["rng_seed"], "prefixes": ";".join(prefixes),
            "prefix_source": pref_src, "mapping": int(bool(mapping)), "dex_files": len(dex.dex_files),
            "classes": len(dex.class_acc), "methods_total": all_m, "methods_with_code": with_code,
            "library_methods": lib_n, "app_methods": with_code - lib_n, "excluded": sum(excluded.values()),
            "candidates": len(cand_list), "sampled": k, "sampled_library": pick_lib,
            "short": int(k < opts["n"]), "seconds": round(time.time() - t0, 2), "seed_file": base + ".seed",
            **{f"cand_{b}": pop_b.get(b, 0) for b in BUCKETS}, **{f"smp_{b}": smp_b.get(b, 0) for b in BUCKETS}}


def _worker(args):
    apk, strategy_mod, opts = args
    import importlib
    mod = importlib.import_module(strategy_mod)
    try:
        return process_apk(apk, mod.STRATEGY, opts), None
    except Exception:
        return None, (apk, traceback.format_exc())


# ============================================================================ CLI driver

def upsert_summary(path, rows):
    old = []
    cols = list(rows[0].keys()) if rows else []
    if os.path.isfile(path):
        with open(path) as fh:
            head = fh.readline().rstrip("\n").split("\t")
            for line in fh:
                old.append(dict(zip(head, line.rstrip("\n").split("\t"))))
        for c in head:
            if c not in cols:
                cols.append(c)
    keys = {(r["label"], r["package"], r["apk"]) for r in rows}
    merged = [r for r in old if (r.get("label"), r.get("package"), r.get("apk")) not in keys] + rows
    merged.sort(key=lambda r: (str(r.get("label")), str(r.get("package")), str(r.get("apk"))))
    with open(path, "w") as fh:
        fh.write("\t".join(cols) + "\n")
        for r in merged:
            fh.write("\t".join(str(r.get(c, "")) for c in cols) + "\n")


def default_out(here):
    """<repo>/src/<a>/<b>/sample.py -> <repo>/out/<a>/<b>  (same folder names as below src/)."""
    parts = os.path.abspath(here).split(os.sep)
    if "src" in parts:
        i = len(parts) - 1 - parts[::-1].index("src")
        return os.sep.join(parts[:i] + ["out"] + parts[i + 1:])
    return os.path.join(here, "output")


def main(strategy_mod, here):
    import importlib
    strategy = importlib.import_module(strategy_mod).STRATEGY
    ap = argparse.ArgumentParser(
        description=f"{strategy['name']}: {strategy['desc']}",
        epilog="inputs: APK files, folders (searched recursively; symlinks followed; superseded/ skipped) "
               "and/or text files listing APK paths/folders, one per line ('#' = comment).")
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("-n", "--max-targets", type=int, default=50, help="max targets per APK (default 50)")
    ap.add_argument("-o", "--out", default=default_out(here),
                    help="output folder (default: <repo>/out/<path of this folder below src/>, "
                         "e.g. out/0-sampling/1-sample-non-compose; ./output if not inside a src/ tree)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1, help="parallel workers (default: CPUs)")
    ap.add_argument("--rng-seed", default="20261108", help="RNG seed; per APK Random(f'{seed}:{package}')")
    ap.add_argument("--variant", help="only APKs whose parent folder is this name (comma list), e.g. release-noR8")
    ap.add_argument("--layout", choices=("parent", "flat"), default="parent",
                    help="parent: <out>/<apk parent dir>/<pkg>.seed (default), flat: <out>/<pkg>.seed")
    ap.add_argument("--packages", default=os.path.join(here, "packages.json"),
                    help="JSON {applicationId: [code package prefixes]} overrides")
    ap.add_argument("--no-mapping", action="store_true", help="ignore *-mapping.txt next to the APK")
    ap.add_argument("--dump-candidates", action="store_true",
                    help="also write <pkg>.candidates.tsv (whole candidate population, with metrics)")
    for a in strategy.get("args", []):
        ap.add_argument(*a[0], **a[1])
    args = ap.parse_args()
    if args.max_targets < 1:
        ap.error("--max-targets must be >= 1")

    apks, missing = expand_inputs(args.inputs, args.variant)
    for p in missing:
        print(f"[warn] input not found / not an APK or list: {p}", file=sys.stderr)
    if not apks:
        print("[error] no APKs found", file=sys.stderr)
        return 2
    os.makedirs(args.out, exist_ok=True)

    # same (label, package) twice would overwrite each other: disambiguate by APK file stem
    keyc = defaultdict(list)
    for a in apks:
        try:
            p = read_manifest(a)["package"]
        except Exception:
            p = os.path.basename(a)
        keyc[(os.path.basename(os.path.dirname(a)) if args.layout == "parent" else "", p)].append(a)
    stem_suffix = {}
    for (lbl, p), lst in keyc.items():
        if len(lst) > 1:
            for a in lst:
                stem_suffix[a] = os.path.splitext(os.path.basename(a))[0]
                print(f"[warn] {p} appears {len(lst)}x under '{lbl or args.out}': writing {p}@{stem_suffix[a]}.seed",
                      file=sys.stderr)

    opts = {"n": args.max_targets, "out": os.path.abspath(args.out), "rng_seed": str(args.rng_seed),
            "layout": args.layout, "packages": load_packages(args.packages), "no_mapping": args.no_mapping,
            "dump_candidates": args.dump_candidates, "stem_suffix": stem_suffix}
    for a in strategy.get("args", []):
        dest = a[1].get("dest") or a[0][0].lstrip("-").replace("-", "_")
        opts[dest] = getattr(args, dest)

    t0 = time.time()
    rows, errors = [], []
    print(f"[{strategy['name']}] {len(apks)} APK(s), n={args.max_targets}, jobs={args.jobs}, out={opts['out']}",
          file=sys.stderr)
    with ProcessPoolExecutor(max_workers=max(1, min(args.jobs, len(apks)))) as ex:
        futs = [ex.submit(_worker, (a, strategy_mod, opts)) for a in apks]
        for f in as_completed(futs):
            r, err = f.result()
            if err:
                errors.append(err)
                print(f"[error] {err[0]}\n{err[1]}", file=sys.stderr)
            else:
                rows.append(r)
                print(f"  {r['label']:22s} {r['package']:45s} cands={r['candidates']:6d} "
                      f"sampled={r['sampled']:3d}{' SHORT' if r['short'] else ''}  {r['seconds']:.1f}s",
                      file=sys.stderr)
    rows.sort(key=lambda r: (r["label"], r["package"]))
    if rows:
        upsert_summary(os.path.join(opts["out"], "summary.tsv"), rows)
    el = time.time() - t0
    with open(os.path.join(opts["out"], "runs.log"), "a") as fh:
        fh.write(f"=== {time.strftime('%Y-%m-%d %H:%M:%S %Z')}  {strategy['name']} v{strategy['version']} "
                 f"(samplelib v{LIB_VERSION}, python {sys.version.split()[0]})\n")
        fh.write(f"argv     : {' '.join(sys.argv[1:])}\n")
        fh.write(f"apks     : {len(apks)}  ok={len(rows)}  errors={len(errors)}  short={sum(r['short'] for r in rows)}"
                 f"  jobs={args.jobs}  wall={el:.1f}s\n")
        fh.write(f"targets  : {sum(r['sampled'] for r in rows)} total over {len(rows)} seed files\n")
        for r in rows:
            fh.write(f"  ok    {r['label']}\t{r['package']}\tcands={r['candidates']}\tsampled={r['sampled']}\t{r['apk']}\n")
        for a, tb in errors:
            fh.write(f"  ERROR {a}\n    " + tb.strip().splitlines()[-1] + "\n")
    print(f"[{strategy['name']}] done: {len(rows)} ok, {len(errors)} errors, "
          f"{sum(r['short'] for r in rows)} short, {el:.1f}s -> {opts['out']}", file=sys.stderr)
    return 1 if errors else 0
