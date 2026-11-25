#!/usr/bin/env python3
"""Build data/framework_api.json.gz: the Android platform API model compass v5 uses to find entry points.

The framework can only run app code through methods the app OVERRIDES (or implements) from platform
types: lifecycle methods of manifest components, listener / callback interfaces, Runnable.run, ... R8
must keep the names of those overrides, so matching them against the platform API is name-free on the
app side and works the same for noR8 and R8full builds.

Reads the stub class files of an SDK android.jar (java.*, javax.*, android.*, org.json, org.xml, ...)
and keeps, per type: kind (class / interface / abstract), superclass, interfaces and every method an
app can override (non-static, non-final, non-private, not a constructor), with its access flags.

    python3 tools/build_framework_model.py ~/Library/Android/sdk/platforms/android-36/android.jar
"""
from __future__ import annotations

import gzip
import json
import struct
import sys
import zipfile
from pathlib import Path

ACC_PUBLIC, ACC_PRIVATE, ACC_PROTECTED, ACC_STATIC, ACC_FINAL = 0x1, 0x2, 0x4, 0x8, 0x10
ACC_INTERFACE, ACC_ABSTRACT = 0x200, 0x400


def parse_class(b: bytes) -> dict:
    """Minimal JVM class-file reader: constant pool, access flags, this / super / interfaces, methods."""
    o = 8                                                   # magic + minor + major
    (n,) = struct.unpack_from(">H", b, o)
    o += 2
    cp: list = [None] * n
    i = 1
    while i < n:
        tag = b[o]
        o += 1
        if tag == 1:                                        # Utf8
            (ln,) = struct.unpack_from(">H", b, o)
            cp[i] = b[o + 2:o + 2 + ln].decode("utf-8", "replace")
            o += 2 + ln
        elif tag in (3, 4):                                 # Integer, Float
            o += 4
        elif tag in (5, 6):                                 # Long, Double: two slots
            o += 8
            i += 1
        elif tag == 7:                                      # Class -> name index
            cp[i] = ("class", struct.unpack_from(">H", b, o)[0])
            o += 2
        elif tag in (8, 16, 19, 20):                        # String, MethodType, Module, Package
            o += 2
        elif tag in (9, 10, 11, 12, 17, 18):                # refs, NameAndType, (Invoke)Dynamic
            o += 4
        elif tag == 15:                                     # MethodHandle
            o += 3
        else:
            raise ValueError(f"constant pool tag {tag}")
        i += 1

    def cname(idx: int) -> str | None:
        if not idx:
            return None
        return "L" + cp[cp[idx][1]] + ";"
    acc, this, sup = struct.unpack_from(">HHH", b, o)
    o += 6
    (ni,) = struct.unpack_from(">H", b, o)
    o += 2
    ifaces = [cname(struct.unpack_from(">H", b, o + 2 * k)[0]) for k in range(ni)]
    o += 2 * ni

    def skip_members(o: int, keep: list | None) -> int:
        (cnt,) = struct.unpack_from(">H", b, o)
        o += 2
        for _ in range(cnt):
            macc, name, desc, na = struct.unpack_from(">HHHH", b, o)
            o += 8
            for _ in range(na):
                (alen,) = struct.unpack_from(">I", b, o + 2)
                o += 6 + alen
            if keep is not None:
                keep.append((macc, cp[name], cp[desc]))
        return o
    o = skip_members(o, None)                               # fields
    methods: list = []
    skip_members(o, methods)
    return {"name": cname(this), "acc": acc, "super": cname(sup), "interfaces": ifaces, "methods": methods}


def main() -> None:
    jar = Path(sys.argv[1] if len(sys.argv) > 1 else
               Path.home() / "Library/Android/sdk/platforms/android-36/android.jar")
    out = Path(__file__).resolve().parents[1] / "data" / "framework_api.json.gz"
    types = {}
    with zipfile.ZipFile(jar) as z:
        for e in z.namelist():
            if not e.endswith(".class") or e.startswith("META-INF/"):
                continue
            c = parse_class(z.read(e))
            if c["acc"] & ACC_PRIVATE:
                continue
            kind = "interface" if c["acc"] & ACC_INTERFACE else "abstract" if c["acc"] & ACC_ABSTRACT else "class"
            ms = {}
            for macc, name, desc in c["methods"]:
                if name in ("<init>", "<clinit>") or macc & (ACC_STATIC | ACC_PRIVATE):
                    continue
                if macc & ACC_FINAL or not macc & (ACC_PUBLIC | ACC_PROTECTED):
                    continue                                 # not overridable by app code
                ms[name + desc] = "a" if macc & ACC_ABSTRACT else ""
            types[c["name"]] = {"k": kind, "s": c["super"], "i": [x for x in c["interfaces"] if x],
                                "m": ms, "f": bool(c["acc"] & ACC_FINAL)}
    meta = {"source": str(jar.name), "platform": jar.parent.name, "types": len(types),
            "methods": sum(len(t["m"]) for t in types.values())}
    with gzip.open(out, "wt") as fh:
        json.dump({"meta": meta, "types": types}, fh, separators=(",", ":"))
    print(meta, "->", out, f"{out.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
