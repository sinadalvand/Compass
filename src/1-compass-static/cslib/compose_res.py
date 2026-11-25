"""v9: Compose Multiplatform string resources (`Res.string.x` + `stringResource(Res.string.x)`).

KMP apps do not use Android `R.string`: the strings live in `assets/composeResources/<pkg>/values[-<locale>]/*.cvr`
(lines `string|<key>|<base64 utf-8>`), and the generated `Res.string.<key>` getters return a lazily built
`StringResource("string:<key>", "<key>"?, items)`. After R8 the getters, the lazy initialisers (one merged class
with a class-id switch) and StringResource itself are renamed, so the key is found from the code shape:

  initialiser   const-string "string:<key>" -> invoke-direct SR-><init>(String, ...)   (case N of a merged class)
  lazy field    <clinit>: F = lazy(new Init(N))                                          -> field_key[F]
  getter        G() { sget-object F; Lazy.getValue(); return }                           -> method_key[G]

`key_of(value)` resolves a tracked register value (('result', G, ..) | ('sget', F)) to its key.
"""
from __future__ import annotations

import base64
import collections
import re
import zipfile

from .dex import class_id_dispatch, sig_of, track

def _em(x):
    """androguard xref tuples differ ((cls, m) / (cls, m, off)): the encoded method in it."""
    for y in (x if isinstance(x, tuple) else (x,)):
        y = y.get_method() if hasattr(y, "get_method") else y
        if hasattr(y, "get_class_name") and hasattr(y, "get_name") and hasattr(y, "get_descriptor"):
            return y
    return None


CVR = re.compile(r"assets/composeResources/[^/]+/values(?:-([^/]+))?/[^/]+\.cvr$")


def cvr_strings(apk_path: str) -> dict[str, dict[str, str]]:
    """key -> {locale ('DEFAULT' for values/): value}."""
    out: dict = collections.defaultdict(dict)
    try:
        z = zipfile.ZipFile(apk_path)
    except Exception:
        return {}
    for name in z.namelist():
        m = CVR.match(name)
        if not m:
            continue
        loc = m.group(1) or "DEFAULT"
        for line in z.read(name).decode("utf-8", "replace").splitlines():
            parts = line.split("|")
            if len(parts) == 3 and parts[0] == "string":
                try:
                    out[parts[1]].setdefault(loc, base64.b64decode(parts[2]).decode("utf-8", "replace"))
                except Exception:
                    pass
    return dict(out)


class ComposeStrings:
    def __init__(self, dex, dx, apk_path: str):
        self.values = cvr_strings(apk_path)
        self.case_key: dict = {}            # (initialiser class, class id | None) -> key
        self.field_key: dict = {}           # lazy field -> key
        self.method_key: dict = {}          # getter / initialiser method -> key
        self.switched: set = set()          # initialiser classes with a class-id switch
        if not self.values:
            return
        self.dex, self.dx = dex, dx
        inits = set()
        for s in dx.find_strings(r"^string:"):
            for x in s.get_xref_from():
                em = _em(x)
                m = dex.get(sig_of(em)) if em else None
                if m is None:
                    continue
                disp = class_id_dispatch(m)
                for i in m.ins:
                    if i.op.startswith("const-string") and i.arg.startswith("string:"):
                        key = i.arg[7:]
                        cid = None
                        if disp:
                            cid = next((n for n, (lo, hi) in disp[1].items() if lo <= i.pc < hi and n != -1), None)
                        if disp:
                            self.case_key[(m.cls, cid)] = key
                        else:
                            self.method_key[m.sig] = key
                            self.case_key.setdefault((m.cls, None), key)
                        inits.add(m.cls)
        self._case_helpers(inits)
        for cls in inits:
            self._lazy_fields(cls)
        self._getters()

    def _case_helpers(self, inits: set) -> None:
        """v10: a merged initialiser whose case only calls a helper that builds the StringResource (`case 14: return
        z()`): the case gets the helper's key. A class with a class-id switch never falls back to one class-wide key
        (v9 did: every lazy field of such a class got the key of the last helper read)."""
        for cls in inits:
            for m in self.dex.methods(cls):
                disp = class_id_dispatch(m)
                if not disp:
                    continue
                self.switched.add(cls)
                for cid, (lo, hi) in disp[1].items():
                    if cid == -1 or (cls, cid) in self.case_key:
                        continue
                    for i in m.ins:
                        if lo <= i.pc < hi and i.op.startswith("invoke") and i.arg in self.method_key:
                            self.case_key[(cls, cid)] = self.method_key[i.arg]
                            break

    def _lazy_fields(self, cls: str) -> None:
        ca = self.dx.get_class_analysis(cls)
        if ca is None:
            return
        for x in ca.get_xref_new_instance():
            em = _em(x)
            m = self.dex.get(sig_of(em)) if em else None
            if m is None:
                continue
            val = track(m)
            for i in m.ins:
                if i.op.startswith(("sput-object", "iput-object")) and i.regs:
                    key = self._key_in(val(i.k, i.regs[0]), cls)
                    if key:
                        self.field_key[i.arg.split(" ")[0]] = key

    def _key_in(self, v, cls: str, depth=0):
        """Key of a value that holds `new cls(.., N)` (directly or as an argument of lazy(..))."""
        if not v or depth > 3:
            return None
        if v[0] == "new" and v[1] == cls:
            ints = [a[1] for a in (v[2] or []) if a and a[0] == "const" and isinstance(a[1], int)]
            if cls in self.switched:                           # merged: only the exact case id counts
                return next((self.case_key[(cls, n)] for n in reversed(ints) if (cls, n) in self.case_key), None)
            return self.case_key.get((cls, ints[-1] if ints else None)) or self.case_key.get((cls, None))
        if v[0] in ("result", "new"):                    # lazy(init) / SynchronizedLazyImpl(init, lock)
            for a in v[2] or []:
                k = self._key_in(a, cls, depth + 1)
                if k:
                    return k
        return None

    def _getters(self) -> None:
        """Small methods that read a lazy field (Res.string.<key> getters)."""
        for fld, key in list(self.field_key.items()):
            cls, name = fld.split("->")
            ca = self.dx.get_class_analysis(cls)
            if ca is None:
                continue
            for fa in ca.get_fields():
                if fa.get_field().get_name() != name:
                    continue
                for x in fa.get_xref_read():
                    em = _em(x)
                    m = self.dex.get(sig_of(em)) if em else None
                    if m is not None and len(m.ins) <= 14 and m.desc.endswith(";"):
                        self.method_key.setdefault(m.sig, key)

    def key_of(self, v, depth=0) -> str | None:
        if not v or not self.values or depth > 2:
            return None
        if v[0] == "result":                             # getter() | lazyField.getValue() inlined
            return self.method_key.get(v[1]) or next(
                (k for a in v[2] or [] for k in [self.key_of(a, depth + 1)] if k), None)
        if v[0] == "sget":
            return self.field_key.get(v[1].split(" ")[0])
        return None

    def record(self, key: str) -> dict | None:
        vals = self.values.get(key)
        if not vals:
            return None
        default = vals.get("DEFAULT", next(iter(vals.values())))
        return {"name": f"Res.string.{key}", "value": default, "kind": "compose-resource",
                "labels": {k: v for k, v in sorted(vals.items()) if k != "DEFAULT" and v != default} or None}


COMPOSE: ComposeStrings | None = None          # set per APK by the driver (inherited by forked workers)
