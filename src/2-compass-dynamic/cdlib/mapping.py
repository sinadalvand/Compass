"""R8 mapping.txt -> readable names for obfuscated smali signatures (groundtruth sets only).
Used for labels in reports and for checking runs by hand; never for running."""
from __future__ import annotations

import re
from pathlib import Path

CLS_RE = re.compile(r"^(\S+) -> (\S+):$")
MEM_RE = re.compile(r"^\s+(?:\d+:\d+:)?(\S+) ([^\s(]+)\(([^)]*)\)(?::\d+(?::\d+)?)? -> (\S+)$")


class Mapping:
    def __init__(self, path: Path):
        self.cls: dict[str, str] = {}                     # obf dotted -> original dotted
        self.meth: dict[tuple[str, str], list[str]] = {}  # (obf cls, obf name) -> ["orig.Class.method(args)"]
        cur = None
        for line in path.read_text(errors="replace").splitlines():
            if not line or line.startswith("#"):
                continue
            m = CLS_RE.match(line)
            if m:
                cur = m.group(2)
                self.cls[cur] = m.group(1)
                continue
            m = MEM_RE.match(line)
            if m and cur:
                ret, name, args, obf = m.groups()
                owner = self.cls[cur]
                if "." in name:                          # inlined/merged from another class
                    owner, name = name.rsplit(".", 1)
                lst = self.meth.setdefault((cur, obf), [])
                s = f"{owner}.{name}({args})"
                if s not in lst:
                    lst.append(s)

    def method(self, smali_sig: str) -> str:
        m = re.match(r"^L([^;]+);->([^(]+)\(", smali_sig)
        if not m:
            return smali_sig
        cls, name = m.group(1).replace("/", "."), m.group(2)
        if name in ("<init>", "<clinit>"):
            return f"{self.cls.get(cls, cls)}.{name}"
        cands = self.meth.get((cls, name))
        if not cands:
            return f"{self.cls.get(cls, cls)}.{name}"
        return cands[0] + (f" (+{len(cands) - 1} merged)" if len(cands) > 1 else "")

    def klass(self, smali_cls: str) -> str:
        c = smali_cls.strip("L;").replace("/", ".")
        return self.cls.get(c, c)
