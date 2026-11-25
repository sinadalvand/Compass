# Vendored unchanged from ../ui-navigation-path/navpath/mapping.py
"""R8 mapping.txt reader (labels / verification only; never used to detect anything).
Copied from ../ui-handlers/ui_handlers.py (parses only the classes asked for; method ranges are
pc+1 encoded; the outer frame of each inline stack names the method)."""
from __future__ import annotations

import collections
import re

from .dex import params_of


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
