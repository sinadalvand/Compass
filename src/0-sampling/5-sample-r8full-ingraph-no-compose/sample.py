"""5-sample-r8full-ingraph-no-compose: 4-sample-r8full-ingraph without any Compose-related target.
Uniform random targets for an obfuscated R8 (full-mode) build, drawn only from methods that are
IN_CALLGRAPH and exclusive (one original owner, see 4-sample-r8full-ingraph), that pass the
3-sample-inapp rules on their ORIGINAL names, and that are not Compose UI code or Compose-related.

    python3 -I sample.py [-n 50] [-j CPUS] [-o out] [--seeds-dir DIR] <apk | app folder | list.txt> ...

Inputs per APK (found automatically, or given explicitly):
  mapping    <apk-stem>-mapping.txt / mapping.txt next to the APK      (--mapping, list column 2)  REQUIRED
  reference  <app>/release-noR8/*.apk, the unobfuscated build          (--reference-apk, list column 3)
             optional but recommended: originals must exist in it, its Compose functions mark the
             Compose files, and the original (un-inlined) body is checked as well (--no-reference)
List files: one APK (or folder) per line; optional TAB-separated columns: apk<TAB>mapping<TAB>reference.

Status of every residual method with code (first match wins; names as in the .log):
  r8:synthesized-class / r8:no-owner / r8:synthesized / r8:shared / r8:split   as 4-sample-r8full-ingraph
  library / class:* / method:*        3-sample-inapp rules on the original class / method name
  compose:*  (original names; "Compose library" = androidx/compose/*, any library package with a
             'compose' segment such as androidx/navigation/compose, androidx/activity/compose,
             coil/compose, plus com/google/accompanist and androidx/glance)
    compose:library / composable / lambda/callback / ComposableSingletons/LiveLiterals /
    stability-marker / extends-compose-type / compose-type-in-descriptor
                                      the 1-sample-non-compose rule (samplelib.compose_rule)
    compose:in-compose-file           the method's top-level class (Kotlin file / outer class) holds a
                                      @Composable (seen in mapping.txt or in the noR8 APK)
    compose:theme                     original package has a 'theme' segment (Color/Type/Theme.kt)
    compose:value-class-holder        its class has a getter returning a Compose value class (Kotlin mangling
                                      -0d7_KjU Color, -D9Ej5fM Dp, -XSAIIZE TextUnit, ...), e.g. a colour holder
    compose:inlined-compose-code      R8 inlined Compose code into it: an inline frame (mapping.txt) is a
                                      @Composable or a Compose-library method
    compose:ref-body-calls-compose    the original method's body in the noR8 APK invokes a Compose-library
                                      method (Composer, remember, ComposableLambda, setContent, NavHost,
                                      Dp/Color ...), a @Composable or any method of a Compose file, or a
                                      member with a Compose type in its descriptor (a Compose-library type
                                      or an app class of a Compose file, e.g. NavigationState)
    compose:body-calls-compose        the same check on the R8 bytecode, used only WITHOUT a noR8 APK: R8
                                      class merging and outlining make R8 callees unreliable; ambiguous
                                      callees (merged classes, several owners) are skipped
    compose:body-uses-compose-state   only Compose runtime state is used (mutableStateOf, State.getValue,
    compose:ref-body-uses-compose-state  snapshots ...), e.g. a ViewModel that keeps Compose state.
                                      Excluded by default; --keep-compose-state keeps these
  ref:missing                         the original signature is not in the reference (noR8) APK
  (none)                              candidate
"""
import json
import os
import random
import re
import struct
import sys
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)          # samplelib.py lives next to this file (works with python3 -I)
import samplelib as SL            # noqa: E402

NAME, VERSION = "5-sample-r8full-ingraph-no-compose", "1.0"

# ============================================================================ 3-sample-inapp rules (verbatim)

EXCLUDE_CLASS = re.compile(r"""
  ^L(?:android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|org/(?:intellij|jetbrains|json|xmlpull|w3c)|
       com/google|com/squareup|okhttp3|okio|retrofit2|dagger|hilt_aggregated_deps|io/reactivex|
       coil|com/bumptech|org/koin|timber)/                                   # libraries / framework
  | /R(?:\$[^;/]*)?;$                                                        # R, R$id, R$string ...
  | /BuildConfig;$
  | /Manifest(?:\$[^;/]*)?;$
  | /(?:Hilt_|Dagger)[^;/]*;$                                                # Hilt/Dagger generated
  | _(?:Factory|MembersInjector|Provide[^;/]*Factory|HiltModules[^;/]*|GeneratedInjector|ComponentTreeDeps)[^;/]*;$
  | _Impl(?:\$[^;/]*)?;$                                                     # Room DAO/DB impls
  | \$\$serializer;$                                                         # kotlinx.serialization
  | /DataBinderMapperImpl;$ | /databinding/[^;]*Binding(?:Impl)?;$ | /DataBindingTriggerBackdoor;$
  | (?:Directions|Args)(?:\$[^;/]*)?;$                                       # Navigation Safe Args
  | /ComposableSingletons\$[^;]*;$                                           # Compose singleton lambdas holder
  | /LiveLiterals\$[^;]*;$                                                   # Compose live literals (debug)
  | \$\$ExternalSynthetic[^;]*;$                                             # D8/R8 synthetics
  | -\$\$Lambda\$[^;]*;$ | \$\$Lambda\$[^;]*;$                               # desugared lambda forwarders
  | \$WhenMappings;$ | \$DefaultImpls;$ | \$Creator;$                        # Kotlin/Parcelize helpers
""", re.VERBOSE)

EXCLUDE_METHOD = re.compile(r"""
  ^(?:<clinit>
    | access\$[^(]*                          # synthetic accessors
    | [^(]*\$default                         # Kotlin default-arg bridges
    | [^(]*\$lambda-\d+\$lambda[^(]*\$\d+    # (rare) nested bridge stubs   [orig: '\$\d+ ?' -> 'multiple repeat' on py3.13+; same matches under ^...$]
    | component\d+ | copy | equals | hashCode | toString      # data-class boilerplate
    | values | valueOf | getEntries | \$values                  # enum boilerplate
    | writeToParcel | describeContents | newArray | createFromParcel
    | getStable | \$stable                   # Compose stability markers
  )$
""", re.VERBOSE)

LIB_ALT = re.compile(r"^L(?:android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|org/(?:intellij|jetbrains|json|"
                     r"xmlpull|w3c)|com/google|com/squareup|okhttp3|okio|retrofit2|dagger|hilt_aggregated_deps|"
                     r"io/reactivex|coil|com/bumptech|org/koin|timber)/")
CLASS_ALTS = [(n, re.compile(p)) for n, p in [
    ("R", r"/R(?:\$[^;/]*)?;$"), ("BuildConfig", r"/BuildConfig;$"), ("Manifest", r"/Manifest(?:\$[^;/]*)?;$"),
    ("Hilt_*/Dagger*", r"/(?:Hilt_|Dagger)[^;/]*;$"),
    ("*_Factory/_MembersInjector/_HiltModules/...",
     r"_(?:Factory|MembersInjector|Provide[^;/]*Factory|HiltModules[^;/]*|GeneratedInjector|ComponentTreeDeps)[^;/]*;$"),
    ("*_Impl", r"_Impl(?:\$[^;/]*)?;$"), ("*$$serializer", r"\$\$serializer;$"),
    ("DataBinding", r"/DataBinderMapperImpl;$|/databinding/[^;]*Binding(?:Impl)?;$|/DataBindingTriggerBackdoor;$"),
    ("*Directions/*Args", r"(?:Directions|Args)(?:\$[^;/]*)?;$"),
    ("ComposableSingletons$*", r"/ComposableSingletons\$[^;]*;$"), ("LiveLiterals$*", r"/LiveLiterals\$[^;]*;$"),
    ("*$$ExternalSynthetic*", r"\$\$ExternalSynthetic[^;]*;$"), ("*$$Lambda$*", r"-\$\$Lambda\$[^;]*;$|\$\$Lambda\$[^;]*;$"),
    ("*$WhenMappings/*$DefaultImpls/*$Creator", r"\$WhenMappings;$|\$DefaultImpls;$|\$Creator;$")]]


def class_rule(cls):
    if not EXCLUDE_CLASS.search(cls):
        return None
    for n, p in CLASS_ALTS:
        if p.search(cls):
            return "class:" + n
    return None if LIB_ALT.search(cls) else "class:?"   # app package under a listed lib prefix


def method_rule(name):
    for cand, tag in ((name, ""), (name.split("-", 1)[0] if "-" in name and not name.startswith("$") else None, "(mangled)")):
        if cand and EXCLUDE_METHOD.match(cand):
            if cand.startswith("access$"):
                lab = "access$*"
            elif cand.endswith("$default"):
                lab = "*$default"
            elif re.fullmatch(r"component\d+", cand):
                lab = "componentN"
            else:
                lab = cand
            return "method:" + lab + tag
    return None


# ============================================================================ R8 mapping: owners per residual method

_MEM = re.compile(r"^\s+(?:(\d+):(\d+):)?(\S+) (\S+?)\((.*?)\)(?::(\d+)(?::(\d+))?)? -> (\S+)$")
_RESSIG = re.compile(r'"id":"com\.android\.tools\.r8\.residualsignature","signature":"([^"]*)"')
_SYNTH = '"id":"com.android.tools.r8.synthesized"'


class R8Map:
    """Parses an R8 mapping.txt into
      cls  : original class desc -> residual class desc       rcls : the reverse
      synth_classes : residual class descs of R8-synthesized classes
      sect : residual class -> residual method name -> {owner key: residual desc or None}
    An owner is the OUTERMOST non-synthesized frame of an inline stack (lines sharing one a:b range):
    the original method whose code this residual method is. Inlined callee frames are never owners.
    owner key = (original class desc, original name, original smali desc, java args text).
    frames : (residual class, residual name, owner key) -> {(orig class, name, smali desc)} of EVERY frame
             of its stacks (owner + inlined callees), for the Compose-inlining rule
    originals : every original (class, name, smali desc) named in the mapping (owners and inlined frames)"""

    def __init__(self, path):
        self.path = path
        self.cls, self.rcls, self.synth_classes = {}, {}, set()
        self.sect = defaultdict(lambda: defaultdict(dict))
        self.frames = defaultdict(set)
        self.originals = set()
        self.stats = Counter()
        cur_o = cur_r = None
        stack = []                     # frames: dict(q, name, args, ret, call, synth, key)
        stack_id = None                # (range, residual name)
        synth_keys = set()             # frames flagged synthesized in this section
        pending_res = [None]           # residualsignature seen for the current stack
        after_header = False

        def flush():
            if not stack or cur_r is None:
                return
            owner = None
            for f in reversed(stack):  # outermost first, skip synthesized wrappers / dispatchers
                is_syn = f["synth"] or f["skey"] in synth_keys
                if not is_syn and f["call0"] and len(stack) > 1 and f is stack[-1] and \
                        stack[-2]["name"].rsplit(".", 1)[-1] == f["name"].rsplit(".", 1)[-1]:
                    is_syn = True     # R8 merge dispatcher / continuation wrapper: 'X.m(..):0' over same-named frame
                if not is_syn:
                    owner = f
                    break
            res = stack_id[1]
            slot = self.sect[cur_r][res]
            fr = {(cur_o if f["q"] is None else f["q"], f["name"], f["desc"]) for f in stack}
            self.originals |= fr
            if owner is None:
                slot.setdefault(("<synthesized>", res, "", ""), pending_res[0])
                self.stats["stacks_synthesized"] += 1
                return
            q = owner["q"]
            ocls = cur_o if q is None else q
            key = (ocls, owner["name"], owner["desc"], owner["args"])
            if pending_res[0] or key not in slot:
                slot[key] = pending_res[0] or slot.get(key)
            self.frames[(cur_r, res, key)] |= fr
            self.stats["stacks"] += 1

        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip() or line.startswith("#"):
                    continue
                if not line[0].isspace():
                    flush()
                    stack, stack_id, pending_res[0] = [], None, None
                    synth_keys = set()
                    if " -> " not in line:
                        cur_o = cur_r = None
                        continue
                    o, r = line.rstrip().rstrip(":").split(" -> ", 1)
                    cur_o, cur_r = SL._j2d(o.strip()), SL._j2d(r.strip())
                    self.cls[cur_o] = cur_r
                    self.rcls.setdefault(cur_r, cur_o)
                    after_header = True
                    continue
                s = line.strip()
                if s.startswith("#"):
                    if after_header and _SYNTH in s:
                        self.synth_classes.add(cur_r)
                    elif stack:
                        m = _RESSIG.search(s)
                        if m and "(" in m.group(1):
                            pending_res[0] = m.group(1)
                        if _SYNTH in s:
                            stack[-1]["synth"] = True
                            synth_keys.add(stack[-1]["skey"])
                    continue
                after_header = False
                m = _MEM.match(line.rstrip())
                if not m:                       # field line
                    continue
                a, z, ret, name, args, c1, c2, res = m.groups()
                rid = ((a, z) if a is not None else ("nr", id(m)), res)
                q, mname = None, name
                if "." in name:
                    qc, mname = name.rsplit(".", 1)
                    if "." in qc:               # fully qualified holder: inlined from / moved from qc
                        qd = SL._j2d(qc)
                        q = None if qd == cur_o else qd
                    # simple-name qualifier (e.g. 'DeviceRepositoryImpl.send'): R8-synthesized frame
                f = {"q": q, "name": mname, "args": args, "ret": ret,
                     "synth": "." in name and "." not in name.rsplit(".", 1)[0],   # simple-name holder
                     "call0": c1 == "0" and c2 is None, "skey": (name, args, ret)}
                try:
                    f["desc"] = "(" + "".join(SL._j2d(t) for t in args.split(",") if t) + ")" + SL._j2d(ret)
                except KeyError:
                    f["desc"] = "?"
                if stack_id is not None and a is not None and rid == stack_id:
                    stack.append(f)
                else:
                    flush()
                    stack, stack_id, pending_res[0] = [f], rid, None
            flush()

    def to_residual_desc(self, d):
        return re.sub(r"L[^;]+;", lambda m: self.cls.get(m.group(0), m.group(0)), d)

    def to_original_desc(self, d):
        return re.sub(r"L[^;]+;", lambda m: self.rcls.get(m.group(0), m.group(0)), d)

    def class_desc(self, d):           # adapter for samplelib.app_prefixes
        return self.rcls.get(d, d)


def java_args(desc):
    out = []
    for t in re.findall(r"\[*(?:L[^;]+;|[ZBCSIJFDV])", desc[1:desc.index(")")]):
        dims = len(t) - len(t.lstrip("["))
        b = t.lstrip("[")
        j = {"Z": "boolean", "B": "byte", "C": "char", "S": "short", "I": "int", "J": "long", "F": "float",
             "D": "double", "V": "void"}.get(b) or b[1:-1].replace("/", ".")
        out.append(j + "[]" * dims)
    return ",".join(out)


def resolve(dex, r8):
    """-> {residual sig: (status, owner key or None, map_how)} for every method with code."""
    by_cls = defaultdict(lambda: defaultdict(list))
    for sig, m in dex.methods.items():
        c, rest = sig.split("->", 1)
        n, d = rest.split("(", 1)
        by_cls[c][n].append(("(" + d, sig, bool(m.code_off)))
    out = {}
    for c, names in by_cls.items():
        sect = r8.sect.get(c)
        for n, lst in names.items():
            owners = sect.get(n) if sect else None
            if c in r8.synth_classes:
                for d, sig, code in lst:
                    if code:
                        out[sig] = ("r8:synthesized-class", None, "-")
                continue
            if not owners:                # no member line: name and position unchanged (kept / unrenamed)
                oc = r8.rcls.get(c, c)
                for d, sig, code in lst:
                    if code:
                        od = r8.to_original_desc(d)
                        out[sig] = ("ok", [(oc, n, od, java_args(od))], "identity")
                continue
            want = defaultdict(list)       # residual desc -> owners
            unmatched = []
            descs = {d for d, _, _ in lst}
            for key, rd in owners.items():
                rd = rd or (r8.to_residual_desc(key[2]) if key[0] != "<synthesized>" else None)
                if rd in descs:
                    want[rd].append(key)
                else:
                    unmatched.append(key)
            for d, sig, code in lst:
                if not code:
                    continue
                ks, how = want.get(d, []), "exact"
                if not ks and len(lst) == 1 and unmatched:
                    ks, how = unmatched, "name-unique"
                real = [k for k in ks if k[0] != "<synthesized>"]
                if not ks:
                    out[sig] = ("r8:no-owner", None, "-")
                elif not real:
                    out[sig] = ("r8:synthesized", None, how)
                else:
                    out[sig] = ("ok", real, how)
    return out


# ============================================================================ Compose-related rules

# Compose library classes (original names): androidx/compose/*, androidx/glance/*, accompanist and any
# library package with a segment starting with 'compose' (androidx/navigation/compose, androidx/activity/compose,
# androidx/lifecycle/compose, androidx/hilt/navigation/compose, coil/compose, com/ramcosta/composedestinations ...).
# Only applied to classes OUTSIDE the app packages (an app may itself live under a '.compose.' package).
# Library classes that hold a @Composable are Compose code as well (ComposeCtx.hosts).
COMPOSE_LIB = re.compile(r"^L(?:androidx/compose/|androidx/glance/|com/google/accompanist/|(?:[^;]*/)?compose[^/;]*/)")
# Compose runtime state (snapshot system): mutableStateOf, State/MutableState, SnapshotStateList ...
COMPOSE_STATE = re.compile(r"^Landroidx/compose/runtime/(?:snapshots/|[^/;]*(?:State|Snapshot)[^/;]*;)")
TYPE_RE = re.compile(r"L[^;]+;")
# Compose value classes are inline classes (Color/Dp are a long/float in descriptors). Kotlin mangles a
# getter that RETURNS one with a fixed suffix of that class: Color -0d7_KjU, Dp -D9Ej5fM, TextUnit -XSAIIZE,
# Offset -F1C5BW0, Size -NH-jbRc, IntOffset -nOcc-ac, IntSize -YbymL2g. A class with such a member holds
# Compose values (theme colours, ActionColor(color: Color) ...).
VALUE_CLASS_SUFFIX = re.compile(r"-(?:0d7_KjU|D9Ej5fM|XSAIIZE|F1C5BW0|NH-jbRc|nOcc-ac|YbymL2g)$")
HOLDER_RE = re.compile(r"^(L(?:[^;]*/)?)(?:ComposableSingletons|LiveLiterals)\$([^;$]+)")


FIELD_OPS = frozenset(range(0x52, 0x6E))                       # iget*/iput*/sget*/sput*: field_idx at unit 1
TYPE_OPS = frozenset([0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25])  # const-class, check-cast, instance-of,
                                                                 # new-instance, new-array, filled-new-array*


class _Refs:
    """Lazy string / type / field_id tables of one dex buffer (samplelib.Dex keeps only method ids)."""

    def __init__(self, b):
        self.b = b
        u32 = lambda o: struct.unpack_from("<I", b, o)[0]
        self.so, self.to, self.fo = u32(0x3C), u32(0x44), u32(0x54)
        self._s, self._f = {}, {}

    def string(self, i):
        if i not in self._s:
            b = self.b
            off = struct.unpack_from("<I", b, self.so + 4 * i)[0]
            _, off = SL._uleb(b, off)
            self._s[i] = b[off:b.index(0, off)].decode("utf-8", errors="replace")
        return self._s[i]

    def type(self, i):
        return self.string(struct.unpack_from("<I", self.b, self.to + 4 * i)[0])

    def field(self, i):
        """-> pseudo signature '<class>-><field:name>()<type>' (parsed like a method signature)."""
        if i not in self._f:
            c, t, n = struct.unpack_from("<HHI", self.b, self.fo + 8 * i)
            self._f[i] = f"{self.type(c)}-><field:{self.string(n)}>(){self.type(t)}"
        return self._f[i]


def callees_of(dex, sigs):
    """{sig: set(referenced sig)} for the given methods, one walk over their bytecode (same instruction
    decoding as samplelib.Dex.scan). References: invoked method ids, accessed fields
    ('<class>-><field:name>()<type>') and used types ('<type>-><type>()V')."""
    by_dex = defaultdict(list)
    for s in sigs:
        m = dex.methods.get(s)
        if m is not None and m.code_off:
            by_dex[m.dex].append(m)
    out = {}
    for di, ms in by_dex.items():
        b, mids = dex._bufs[di], dex._mids[di]
        refs = _Refs(b)
        units = memoryview(b if len(b) % 2 == 0 else b + b"\0").cast("H")
        for m in ms:
            pc, base, end = 0, (m.code_off + 16) // 2, m.insns
            cs = set()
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
                elif op in SL.INVOKE_OPS:
                    cs.add(mids[units[base + pc + 1]])
                elif op in FIELD_OPS:
                    cs.add(refs.field(units[base + pc + 1]))
                elif op in TYPE_OPS:
                    t = refs.type(units[base + pc + 1]).lstrip("[")
                    if t.startswith("L"):
                        cs.add(f"{t}-><type>()V")
                pc += SL.OP_UNITS[op]
            out[m.sig] = cs
    return out


class ComposeCtx:
    """Compose knowledge of one app, on ORIGINAL names.
    hosts: top-level classes (Kotlin file facades / outer classes) that hold a @Composable (a Composer
    parameter) in mapping.txt or in the noR8 APK, plus the facades named by ComposableSingletons$X /
    LiveLiterals$X holders. App and library classes; host_src counts the app ones."""

    def __init__(self, pref, originals, ref_dex):
        self.pref = pref
        self.hosts = set()
        self.host_src = Counter()
        self.value_holders = set()     # app classes with a Compose value-class getter
        names = [(c, n) for c, n, _ in originals]
        sigs = [(c, d, "mapping") for c, _, d in originals]
        if ref_dex is not None:
            sigs += [(x.split("->", 1)[0], "(" + x.split("(", 1)[1], "noR8") for x in ref_dex.methods]
            names += [(x.split("->", 1)[0], x.split("->", 1)[1].split("(", 1)[0]) for x in ref_dex.methods]
        self.value_holders = {c for c, n in names if c.startswith(pref) and VALUE_CLASS_SUFFIX.search(n)}
        for c, d, src in sigs:
            h = HOLDER_RE.match(c)
            ts = (SL.top_class(c), h.group(1) + h.group(2) + ";") if h else \
                (SL.top_class(c),) if SL.COMPOSER in d else ()
            for t in ts:
                if t not in self.hosts:
                    self.hosts.add(t)
                    if t.startswith(pref):
                        self.host_src[src] += 1

    def is_app(self, c):
        return c.startswith(self.pref)

    def type_kind(self, t):
        """kind of a class used in a descriptor or called: 'ui', 'state' or None."""
        if self.is_app(t):
            return "ui" if SL.top_class(t) in self.hosts else None
        if COMPOSE_STATE.match(t):
            return "state"
        if COMPOSE_LIB.match(t) or SL.top_class(t) in self.hosts:
            return "ui"
        return None

    def desc_kind(self, d):
        """Compose kind of the types in a descriptor: Compose-library types, and app types of a Compose file
        (e.g. a NavigationState or a settings enum that holds a @Composable)."""
        kinds = {self.type_kind(t) for t in TYPE_RE.findall(d)}
        return "ui" if "ui" in kinds else ("state" if "state" in kinds else None)

    def method_kind(self, c, d):
        """Is a called / inlined original method (class c, smali desc d) Compose code?"""
        if SL.COMPOSER in d:
            return "ui"
        k = self.type_kind(c)
        if k == "ui":
            return "ui"
        dk = self.desc_kind(d)
        return "ui" if dk == "ui" else (k or dk)


def compose_status(i, ctx, sources, keep_state):
    """-> (rule, evidence) or (None, ''). `sources`: [(rule suffix, iterable of (cls, name, desc))]
    in priority order: inlined frames, R8 callees, noR8 callees."""
    r = SL.compose_rule(i)
    if r:
        return r, ""
    if i.compose_host:
        return "compose:in-compose-file", i.top
    if "/theme/" in i.cls:
        return "compose:theme", ""
    if i.cls in ctx.value_holders or VALUE_CLASS_SUFFIX.search(i.name):
        return "compose:value-class-holder", i.cls
    state = None
    for rule, it in sources:
        for c, n, d in it:
            k = ctx.method_kind(c, d)
            if k == "ui":
                return "compose:" + rule[0], f"{c}->{n}{d}"
            if k == "state" and state is None:
                state = ("compose:" + rule[1], f"{c}->{n}{d}")
    if state and not keep_state:
        return state
    return None, ""


# ============================================================================ per-APK worker

TSV_COLS = ("id", "signature", "original_signature", "source", "bucket", "map_how", "in_reference", "lambda_kind",
            "has_composer", "compose_host", "access", "is_static", "is_constructor", "is_synthetic", "n_params",
            "registers", "ins", "outs", "tries", "insns_units", "invokes", "distinct_callees", "branches", "callers",
            "super", "source_file", "dex")


def osig(k):
    return f"{k[0]}->{k[1]}{k[2]}"


def process(job, opts):
    apk, mpath, ref = job["apk"], job["mapping"], job["reference"]
    t0 = time.time()
    tm = {}
    manifest = SL.read_manifest(apk)
    pkg = manifest["package"] or os.path.splitext(os.path.basename(apk))[0]
    t = time.time(); dex = SL.Dex(apk); tm["dex"] = time.time() - t                      # noqa: E702
    t = time.time(); r8 = R8Map(mpath); tm["mapping"] = time.time() - t                  # noqa: E702
    ref_sigs = ref_dex = None
    if ref:
        t = time.time()
        ref_dex = SL.Dex(ref)
        ref_sigs = {s for s, m in ref_dex.methods.items() if m.code_off}
        tm["reference"] = time.time() - t
    t = time.time()
    prefixes, pref_src = SL.app_prefixes(manifest, dex, r8, opts["packages"])
    pref = tuple("L" + p.replace(".", "/") + "/" for p in prefixes)
    res = resolve(dex, r8)

    # originals that own several residual methods
    owned = Counter(osig(v[1][0]) for v in res.values() if v[0] == "ok" and len(v[1]) == 1)
    status, owner_of = {}, {}
    shared_owners = Counter()
    for sig, (st, owners, how) in res.items():
        if st == "ok" and len(owners) > 1:
            st = "r8:shared"
            shared_owners[len(owners)] += 1
        if st == "ok":
            k = owners[0]
            if owned[osig(k)] > 1:
                st = "r8:split"
            elif not k[0].startswith(pref):
                st = "library"
            else:
                st = class_rule(k[0]) or method_rule(k[1]) or "ok"
            owner_of[sig] = (k, how)
        status[sig] = st
    in_graph_app = sum(1 for s, (st, o, h) in res.items() if st == "ok" and o[0][0].startswith(pref))
    pre = sorted(s for s, st in status.items() if st == "ok")      # passed the 3-sample-inapp rules
    tm["resolve"] = time.time() - t

    # Compose rules on ORIGINAL names (+ inlined frames, R8 and noR8 bodies)
    t = time.time()
    ctx = ComposeCtx(pref, r8.originals, ref_dex)
    infos = {}
    for s in pre:
        key = owner_of[s][0]
        i = SL.Info()
        i.sig, i.m = s, dex.methods[s]
        i.cls, i.name, i.desc = key[0], key[1], key[2]
        i.top = SL.top_class(i.cls)
        i.chain = [r8.class_desc(c) for c in dex.chain(s.split("->")[0])]
        i.is_lib, i.lib_group, i.map_how = False, "", owner_of[s][1]
        i.has_composer = SL.COMPOSER in i.desc
        i.lam = SL.lambda_kind(i.cls, i.name, i.chain)
        i.compose_type = ctx.desc_kind(i.desc) is not None
        i.compose_sub = any(c.startswith(SL.COMPOSE_PKG) or (not ctx.is_app(c) and COMPOSE_LIB.match(c))
                            for c in i.chain)
        simple = i.cls[1:-1].rsplit("/", 1)[-1]
        i.compose_holder = simple.startswith(("ComposableSingletons$", "LiveLiterals$"))
        i.compose_host = i.top in ctx.hosts
        i.bucket = SL.bucket_of(i)
        infos[s] = i
    r8_calls = callees_of(dex, pre) if ref_dex is None else {}
    ref_calls = callees_of(ref_dex, {osig(owner_of[s][0]) for s in pre}) if ref_dex is not None else {}

    # R8 full mode merges classes horizontally (e.g. a ktor lambda and a Compose lambda share one residual
    # class, whose <init> takes a classId) and moves outlines/synthetics into unrelated classes. An R8 callee
    # is used only when its residual class is not merged and it resolves to ONE original method, or it has
    # no code in the APK (framework / interface call: the class name is then reliable). Inline frames of a
    # class that was merged are ignored as well. The noR8 body check below has none of these problems.
    merged = {r for r, c in Counter(r8.cls.values()).items() if c > 1} | r8.synth_classes

    def r8_callees(s):
        for c in sorted(r8_calls.get(s, ())):
            cl, rest = c.split("->", 1)
            if cl in merged:
                continue
            v = res.get(c)
            if v is None:
                if c not in dex.methods or not dex.methods[c].code_off:
                    n, d = rest.split("(", 1)
                    yield r8.rcls.get(cl, cl), n, r8.to_original_desc("(" + d)
            elif v[1] and len(v[1]) == 1:
                yield v[1][0][:3]

    def ref_callees(s):
        for c in sorted(ref_calls.get(osig(owner_of[s][0]), ())):
            cl, rest = c.split("->", 1)
            n, d = rest.split("(", 1)
            yield cl, n, "(" + d

    compose_ev = {}
    for s in pre:
        k = owner_of[s][0]
        rc, rn = s.split("->", 1)[0], s.split("->", 1)[1].split("(", 1)[0]
        # inline frames: Compose-library methods and @Composables only (app-class frames of merged lambdas
        # and coroutines are R8 artifacts); R8 callees only without a noR8 reference (whose body is exact)
        inl = sorted(f for f in r8.frames.get((rc, rn, k), ()) if f != k[:3] and r8.cls.get(f[0]) not in merged
                     and (SL.COMPOSER in f[2] or not ctx.is_app(f[0])))
        srcs = [(("inlined-compose-code", "inlined-compose-state"), inl)]
        if ref_dex is None:
            srcs.append((("body-calls-compose", "body-uses-compose-state"), r8_callees(s)))
        else:
            srcs.append((("ref-body-calls-compose", "ref-body-uses-compose-state"), ref_callees(s)))
        rule, ev = compose_status(infos[s], ctx, srcs, opts["keep_state"])
        if rule:
            status[s] = rule
            compose_ev[s] = ev
        elif ref_sigs is not None and osig(k) not in ref_sigs:
            status[s] = "ref:missing"
    tm["compose"] = time.time() - t

    t = time.time()
    cands = [s for s in pre if status[s] == "ok"]
    rng = random.Random(f"{opts['rng_seed']}:{pkg}")
    k = min(opts["n"], len(cands))
    picked = sorted(rng.sample(cands, k))
    assert len(set(picked)) == len(picked) and len({osig(owner_of[s][0]) for s in picked}) == len(picked)
    callers = dex.scan(callers_for=set(cands) if opts["dump_candidates"] else set(picked))
    tm["sample_scan"] = time.time() - t

    label = os.path.basename(os.path.dirname(apk)) if opts["layout"] == "parent" else ""
    odir = os.path.join(opts["out"], label) if label else opts["out"]
    os.makedirs(odir, exist_ok=True)
    stem = f"{pkg}@{job['suffix']}" if job.get("suffix") else pkg
    base = os.path.join(odir, stem)
    with open(base + ".seed", "w") as fh:
        fh.writelines(s + "\n" for s in picked)
    if opts["seeds_dir"]:
        os.makedirs(opts["seeds_dir"], exist_ok=True)
        with open(os.path.join(opts["seeds_dir"], stem + ".seed"), "w") as fh:
            fh.writelines(s + "\n" for s in picked)

    def src(key):
        return f"{key[0][1:-1].replace('/', '.')}.{key[1]}({key[3]})"

    def row(idx, s):
        i, m, key = infos[s], dex.methods[s], owner_of[s][0]
        inref = "-" if ref_sigs is None else int(osig(key) in ref_sigs)
        return [f"{pkg}-{idx:03d}" if idx is not None else "", s, osig(key), src(key), i.bucket, i.map_how, inref,
                i.lam or "-", int(i.has_composer), int(i.compose_host), SL.acc_str(m.acc), int(bool(m.acc & 0x8)),
                int(bool(m.acc & 0x10000)), int(bool(m.acc & 0x1000)), SL.n_params(i.desc), m.regs, m.ins, m.outs,
                m.tries, m.insns, m.invokes, m.callees, m.branches, len(callers.get(s, ())),
                i.chain[0] if i.chain else "", dex.source_file.get(s.split("->")[0], ""), dex.dex_files[m.dex]]

    with open(base + ".targets.tsv", "w") as fh:
        fh.write("\t".join(TSV_COLS) + "\n")
        for n, s in enumerate(picked):
            fh.write("\t".join(map(str, row(n, s))) + "\n")
    with open(base + ".seeds.jsonl", "w") as fh:      # same keys as temp/apks/<app>/seeds_all.jsonl IN_CALLGRAPH rows
        for n, s in enumerate(picked):
            key = owner_of[s][0]
            c, rest = s.split("->", 1)
            fh.write(json.dumps({"source": src(key), "class": c, "method": rest.split("(", 1)[0],
                                 "descriptor": "(" + rest.split("(", 1)[1], "smali": s, "status": "IN_CALLGRAPH",
                                 "id": f"{pkg}-{n:03d}", "original_smali": osig(key), "bucket": infos[s].bucket,
                                 "map_how": infos[s].map_how}) + "\n")
    with open(base + ".compose-excluded.tsv", "w") as fh:   # every Compose exclusion with its evidence
        fh.write("signature\toriginal_signature\trule\tbucket\tevidence\n")
        for s in pre:
            if status[s].startswith("compose:"):
                fh.write(f"{s}\t{osig(owner_of[s][0])}\t{status[s]}\t{infos[s].bucket}\t{compose_ev.get(s, '')}\n")
    if opts["dump_candidates"]:
        with open(base + ".candidates.tsv", "w") as fh:
            fh.write("\t".join(TSV_COLS) + "\tpicked\n")
            ps = set(picked)
            for s in cands:
                fh.write("\t".join(map(str, row(None, s))) + f"\t{int(s in ps)}\n")

    excl = Counter(st for st in status.values() if st != "ok")
    pop_b = Counter(infos[s].bucket for s in cands)
    smp_b = Counter(infos[s].bucket for s in picked)
    how = Counter(infos[s].map_how for s in picked)
    with_code = len(res)
    L = []
    w = L.append
    w(f"# {NAME} — target sampling log")
    w(f"strategy           : {NAME}  (sample.py v{VERSION}, samplelib v{SL.LIB_VERSION})")
    w("strategy rule      : R8 methods that are IN_CALLGRAPH and exclusive (one original owner), owner passes "
      "3-sample-inapp rules on original names and is not Compose-related, uniform random")
    w(f"compose state      : {'kept (--keep-compose-state)' if opts['keep_state'] else 'excluded'}")
    w(f"generated          : {time.strftime('%Y-%m-%d %H:%M:%S %Z')}")
    w(f"apk                : {apk}")
    w(f"apk_size_bytes     : {os.path.getsize(apk)}")
    w(f"apk_sha256         : {SL.sha256(apk)}")
    w(f"mapping            : {mpath}  (classes={len(r8.cls)}, synthesized classes={len(r8.synth_classes)}, "
      f"stacks={r8.stats['stacks']}, synthesized-only stacks={r8.stats['stacks_synthesized']})")
    w(f"reference (noR8)   : {ref or '-'}" + (f"  (methods with code={len(ref_sigs)})" if ref_sigs is not None else ""))
    w(f"label (variant dir): {label or '-'}")
    w(f"package            : {pkg}")
    w(f"versionCode/Name   : {manifest['versionCode']} / {manifest['versionName']}")
    w(f"minSdk/targetSdk   : {manifest['minSdk']} / {manifest['targetSdk']}")
    w(f"launcher activity  : {', '.join(manifest['launcher']) or '-'}")
    w(f"app prefixes       : {', '.join(prefixes) or '-'}  (source: {pref_src})")
    w(f"dex files          : {len(dex.dex_files)} ({', '.join(dex.dex_files)})   classes: {len(dex.class_acc)}")
    w(f"rng                : random.Random('{opts['rng_seed']}:{pkg}')   n_requested={opts['n']}")
    w("")
    w("## Residual method population (R8 APK)")
    w(f"methods_total                     : {len(dex.methods)}")
    w(f"methods_with_code                 : {with_code}")
    w(f"in_callgraph_exclusive (any pkg)  : {sum(1 for v in res.values() if v[0] == 'ok' and len(v[1]) == 1)}")
    w(f"in_callgraph_exclusive (app pkg)  : {in_graph_app}   (before split / regex / reference rules)")
    w(f"shared (merged) methods           : {excl.get('r8:shared', 0)}   owners per method: "
      + ", ".join(f"{a}={b}" for a, b in sorted(shared_owners.items())))
    w(f"after 3-sample-inapp rules        : {len(pre)}")
    w(f"compose files (app hosts)         : {sum(ctx.host_src.values())} (+ {len(ctx.hosts) - sum(ctx.host_src.values())} library)   found via " +
      ", ".join(f"{a}={b}" for a, b in sorted(ctx.host_src.items())))
    w(f"compose-related (excluded)        : {sum(1 for s in pre if status[s].startswith('compose:'))}")
    w(f"candidates                        : {len(cands)}")
    w(f"sampled                           : {k}" + ("   (SHORT: fewer candidates than n)" if k < opts["n"] else ""))
    w("")
    w("## Exclusions by rule (residual methods with code; first matching rule wins)")
    for r, c in excl.most_common():
        w(f"  {c:8d}  {r}")
    w("")
    pre_b = Counter(infos[s].bucket for s in pre)
    w("## Buckets (original names): after 3-sample-inapp rules / candidates / sampled")
    for b in SL.BUCKETS:
        if pre_b.get(b):
            w(f"  {b:18s} {pre_b[b]:8d} {pop_b.get(b, 0):8d} {smp_b.get(b, 0):8d}")
    w("")
    w("## Sampled targets: mapping resolution / lambda kind")
    w("  map_how    : " + ", ".join(f"{a}={b}" for a, b in how.most_common()))
    w("  lambda_kind: " + ", ".join(f"{a}={b}" for a, b in Counter(infos[s].lam or "-" for s in picked).most_common()))
    if ref_sigs is None:
        w("  in_reference: not checked (no reference APK)")
    w("")
    w("## Metric distributions (candidates vs sampled; R8 bytecode)")
    for key, f in (("insns_units", lambda m: m.insns), ("registers", lambda m: m.regs),
                   ("invokes", lambda m: m.invokes), ("branches", lambda m: m.branches)):
        w(f"  {key:12s} cands  : {SL._dist([f(dex.methods[s]) for s in cands])}")
        w(f"  {key:12s} sampled: {SL._dist([f(dex.methods[s]) for s in picked])}")
    w(f"  {'callers':12s} sampled: {SL._dist([len(callers.get(s, ())) for s in picked])}")
    w(f"  zero-caller sampled targets: {sum(1 for s in picked if not callers.get(s))}")
    w("")
    tm["total"] = time.time() - t0
    w("## Timing (s)")
    w("  " + "  ".join(f"{a}={b:.2f}" for a, b in tm.items()))
    w("")
    w("## Outputs")
    w(f"  {base}.seed  ({k} lines)" + (f"   copy: {os.path.join(opts['seeds_dir'], stem + '.seed')}" if opts["seeds_dir"] else ""))
    w(f"  {base}.seeds.jsonl / .targets.tsv / .compose-excluded.tsv")
    w("")
    w("## Sampled targets (id  bucket  map_how  residual  <=  original)")
    for n, s in enumerate(picked):
        w(f"  {pkg}-{n:03d}  {infos[s].bucket:16s} {infos[s].map_how:11s} {s}  <=  {osig(owner_of[s][0])}")
    with open(base + ".log", "w") as fh:
        fh.write("\n".join(L) + "\n")
    return {"label": label or "-", "package": pkg, "apk": apk, "mapping": mpath, "reference": ref or "",
            "strategy": NAME, "n_requested": opts["n"], "rng_seed": opts["rng_seed"], "prefixes": ";".join(prefixes),
            "prefix_source": pref_src, "methods_total": len(dex.methods), "methods_with_code": with_code,
            "in_callgraph_exclusive_app": in_graph_app, "shared": excl.get("r8:shared", 0),
            "split": excl.get("r8:split", 0), "ref_missing": excl.get("ref:missing", 0),
            "after_inapp_rules": len(pre), "compose_hosts": sum(ctx.host_src.values()),
            "compose_excluded": sum(1 for s in pre if status[s].startswith("compose:")),
            "compose_state_excluded": sum(1 for s in pre if status[s].endswith("uses-compose-state")),
            "candidates": len(cands), "sampled": k, "short": int(k < opts["n"]), "seconds": round(time.time() - t0, 2),
            "seed_file": base + ".seed", **{f"cand_{b}": pop_b.get(b, 0) for b in SL.BUCKETS},
            **{f"smp_{b}": smp_b.get(b, 0) for b in SL.BUCKETS}}


def _worker(args):
    job, opts = args
    try:
        return process(job, opts), None
    except Exception:
        return None, (job["apk"], traceback.format_exc())


# ============================================================================ inputs / CLI

def _rel(x, base):
    """list-file path: as given (absolute or relative to the cwd), else relative to the list's folder."""
    return x if os.path.isabs(x) or os.path.exists(x) else os.path.join(base, x)


def read_list_columns(items):
    """Explicit mapping/reference from TAB-separated list files: {abs apk: (mapping, reference)}."""
    cols = {}
    for it in items:
        if os.path.isfile(it) and not it.endswith(".apk"):
            base = os.path.dirname(os.path.abspath(it))
            for line in open(it):
                line = line.rstrip("\n")
                if not line.strip() or line.lstrip().startswith("#") or "\t" not in line:
                    continue
                p = [_rel(x.strip(), base) if x.strip() else "" for x in line.split("\t")]
                cols[os.path.abspath(p[0])] = (p[1] if len(p) > 1 and p[1] else None, p[2] if len(p) > 2 and p[2] else None)
    return cols


def find_reference(apk):
    d = os.path.join(os.path.dirname(os.path.dirname(apk)), "release-noR8")
    if os.path.isdir(d):
        a = sorted(f for f in os.listdir(d) if f.endswith(".apk"))
        if len(a) == 1:
            return os.path.join(d, a[0])
    return None


def main():
    import argparse
    ap = argparse.ArgumentParser(description=f"{NAME}: random IN_CALLGRAPH, unshared, non-Compose targets of an R8 build",
                                 epilog="inputs: R8 APKs, app folders / folders of apps (searched recursively, "
                                        "--variant filter) and list files (apk[<TAB>mapping[<TAB>reference]]).")
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("-n", "--max-targets", type=int, default=50)
    ap.add_argument("-o", "--out", default=SL.default_out(HERE))
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--rng-seed", default="20261108")
    ap.add_argument("--variant", default="release-R8full",
                    help="parent folder name of the APKs to take from folders (default release-R8full; 'any' = all)")
    ap.add_argument("--layout", choices=("parent", "flat"), default="parent")
    ap.add_argument("--packages", default=os.path.join(HERE, "packages.json"))
    ap.add_argument("--mapping", help="mapping.txt (only with a single APK input)")
    ap.add_argument("--reference-apk", help="unobfuscated (noR8) APK (only with a single APK input)")
    ap.add_argument("--no-reference", action="store_true", help="do not check originals against a noR8 APK")
    ap.add_argument("--seeds-dir", help="also write <pkg>.seed into this folder (e.g. evaluation_data/compass_R8Full_no_compose_seeds)")
    ap.add_argument("--keep-compose-state", action="store_true",
                    help="keep methods whose only Compose link is runtime state (mutableStateOf, State.getValue ...)")
    ap.add_argument("--dump-candidates", action="store_true")
    a = ap.parse_args()

    items = []                     # list files: keep only column 1 (apk / folder) for discovery
    for it in a.inputs:
        if os.path.isfile(it) and not it.endswith(".apk"):
            base = os.path.dirname(os.path.abspath(it))
            for line in open(it):
                c1 = line.rstrip("\n").split("\t", 1)[0].strip()
                if c1 and not c1.startswith("#"):
                    items.append(_rel(c1, base))
        else:
            items.append(it)
    explicit = {os.path.abspath(x) for x in items if x.endswith(".apk")}
    apks, missing = SL.expand_inputs(items, None)
    if a.variant != "any":         # the variant filter applies to APKs found in folders, not to named APKs
        apks = [x for x in apks if x in explicit or os.path.basename(os.path.dirname(x)) in a.variant.split(",")]
    for p in missing:
        print(f"[warn] input not found: {p}", file=sys.stderr)
    if not apks:
        print("[error] no APKs found", file=sys.stderr)
        return 2
    if (a.mapping or a.reference_apk) and len(apks) != 1:
        ap.error("--mapping / --reference-apk need exactly one APK; use a TAB-separated list file for several")
    cols = read_list_columns(a.inputs)
    jobs, skipped = [], []
    for apk in apks:
        mp, rf = cols.get(apk, (None, None))
        mp = mp or a.mapping or SL.find_mapping(apk)
        rf = None if a.no_reference else (rf or a.reference_apk or find_reference(apk))
        if not mp or not os.path.isfile(mp):
            skipped.append(apk)
            print(f"[skip] no mapping.txt for {apk}", file=sys.stderr)
            continue
        jobs.append({"apk": apk, "mapping": mp, "reference": rf})
    keyc = defaultdict(list)
    for jb in jobs:
        keyc[(os.path.dirname(jb["apk"]) if a.layout == "parent" else "", SL.read_manifest(jb["apk"])["package"])].append(jb)
    for lst in keyc.values():
        if len(lst) > 1:
            for jb in lst:
                jb["suffix"] = os.path.splitext(os.path.basename(jb["apk"]))[0]
    opts = {"n": a.max_targets, "out": os.path.abspath(a.out), "rng_seed": str(a.rng_seed), "layout": a.layout,
            "packages": SL.load_packages(a.packages), "dump_candidates": a.dump_candidates,
            "keep_state": a.keep_compose_state,
            "seeds_dir": os.path.abspath(a.seeds_dir) if a.seeds_dir else None}
    os.makedirs(opts["out"], exist_ok=True)
    print(f"[{NAME}] {len(jobs)} APK(s), n={a.max_targets}, jobs={a.jobs}, out={opts['out']}", file=sys.stderr)
    t0 = time.time()
    rows, errors = [], []
    with ProcessPoolExecutor(max_workers=max(1, min(a.jobs, len(jobs) or 1))) as ex:
        for f in as_completed([ex.submit(_worker, (jb, opts)) for jb in jobs]):
            r, err = f.result()
            if err:
                errors.append(err)
                print(f"[error] {err[0]}\n{err[1]}", file=sys.stderr)
            else:
                rows.append(r)
                print(f"  {r['label']:16s} {r['package']:45s} in-graph={r['in_callgraph_exclusive_app']:6d} "
                      f"compose-excl={r['compose_excluded']:6d} cands={r['candidates']:6d} sampled={r['sampled']:3d}{' SHORT' if r['short'] else ''}  "
                      f"{r['seconds']:.1f}s", file=sys.stderr)
    rows.sort(key=lambda r: (r["label"], r["package"]))
    if rows:
        SL.upsert_summary(os.path.join(opts["out"], "summary.tsv"), rows)
    el = time.time() - t0
    with open(os.path.join(opts["out"], "runs.log"), "a") as fh:
        fh.write(f"=== {time.strftime('%Y-%m-%d %H:%M:%S %Z')}  {NAME} v{VERSION} (samplelib v{SL.LIB_VERSION}, "
                 f"python {sys.version.split()[0]})\nargv     : {' '.join(sys.argv[1:])}\n"
                 f"apks     : {len(jobs)}  ok={len(rows)}  errors={len(errors)}  skipped(no mapping)={len(skipped)}  "
                 f"short={sum(r['short'] for r in rows)}  jobs={a.jobs}  wall={el:.1f}s\n"
                 f"targets  : {sum(r['sampled'] for r in rows)}\n")
        for r in rows:
            fh.write(f"  ok    {r['package']}\tcands={r['candidates']}\tsampled={r['sampled']}\t{r['apk']}\n")
        for p, tb in errors:
            fh.write(f"  ERROR {p}\n    {tb.strip().splitlines()[-1]}\n")
        for p in skipped:
            fh.write(f"  SKIP  {p} (no mapping)\n")
    print(f"[{NAME}] done: {len(rows)} ok, {len(errors)} errors, {len(skipped)} skipped, "
          f"{sum(r['short'] for r in rows)} short, {el:.1f}s -> {opts['out']}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
