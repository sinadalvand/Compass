"""Google Maven index: which androidx artifacts / versions to harvest, and where their AAR lives."""
from __future__ import annotations

import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

BASE = "https://dl.google.com/android/maven2/"
UA = {"User-Agent": "compose-widget-db/0.1"}

CORE_GROUPS = [
    "androidx.compose.runtime", "androidx.compose.ui", "androidx.compose.foundation",
    "androidx.compose.animation", "androidx.compose.material", "androidx.compose.material3",
    "androidx.compose.material3.adaptive",
]
# integration groups: only artifacts that are Compose bindings
INTEGRATION_GROUPS = {
    "androidx.activity": r"compose",
    "androidx.navigation": r"compose",
    "androidx.navigation3": r".",            # navigation3-ui / -runtime are Compose-only
    "androidx.lifecycle": r"compose",
    "androidx.paging": r"compose",
    "androidx.hilt": r"compose",
    "androidx.constraintlayout": r"compose",
    "androidx.navigationevent": r"compose",
}
# KMP platform variants; `-android` is handled separately (it holds the Android AAR of the base)
PLATFORM = re.compile(r"-(desktop|jvm|jvmstubs|linux\w*|ios\w*|macos\w*|tvos\w*|watchos\w*|mingw\w*|js|wasm\w*"
                      r"|uikit\w*|\w*stubs|native\w*|commonjvm\w*)$")
EXCLUDE = re.compile(r"(^|-)(lint|lint-checks|test|testing|tooling|samples?|benchmark|bom|compiler|icons|gradle"
                     r"|inspection|junit4|manifest|safeargs|preview|hotreload|android-stubs)(-|$)")
VER = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-(alpha|beta|rc|dev)(\d+))?$")
PRE_RANK = {"dev": 0, "alpha": 1, "beta": 2, "rc": 3, None: 4}


@dataclass
class Version:
    text: str
    major: int
    minor: int
    patch: int
    pre: str | None
    pre_n: int

    @property
    def order(self) -> tuple:
        return (self.major, self.minor, self.patch, PRE_RANK[self.pre], self.pre_n)

    @property
    def tier(self) -> int:
        return 1 if self.pre is None else 2 if self.pre == "rc" else 3


def parse_version(v: str) -> Version | None:
    m = VER.match(v)
    if not m:
        return None
    return Version(v, int(m[1]), int(m[2]), int(m[3] or 0), m[4], int(m[5] or 0))


@dataclass
class Artifact:
    group: str
    name: str                                   # base name (no -android)
    android_versions: set[str] = field(default_factory=set)   # versions of <name>-android
    root_versions: set[str] = field(default_factory=set)      # versions of <name>

    @property
    def versions(self) -> list[Version]:
        vs = [parse_version(v) for v in self.android_versions | self.root_versions]
        return sorted((v for v in vs if v), key=lambda v: v.order)

    def urls(self, v: str) -> list[str]:
        """Candidate archives for version v, most likely first (-android AAR holds the code since KMP)."""
        g = self.group.replace(".", "/")
        out = []
        for art in ([f"{self.name}-android"] if v in self.android_versions else []) + \
                   ([self.name] if v in self.root_versions else []):
            for ext in ("aar", "jar"):
                out.append(f"{BASE}{g}/{art}/{v}/{art}-{v}.{ext}")
        return out


def _get(url: str) -> str:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read().decode()


def group_index(group: str) -> list[tuple[str, list[str]]]:
    x = _get(f"{BASE}{group.replace('.', '/')}/group-index.xml")
    return [(a, v.split(",")) for a, v in re.findall(r'<([\w.-]+) versions="([^"]*)"', x)]


def list_artifacts() -> list[Artifact]:
    groups = CORE_GROUPS + list(INTEGRATION_GROUPS)
    with ThreadPoolExecutor(16) as ex:
        idx = dict(zip(groups, ex.map(group_index, groups)))
    arts: dict[tuple[str, str], Artifact] = {}
    for g, entries in idx.items():
        want = INTEGRATION_GROUPS.get(g)
        for name, versions in entries:
            if PLATFORM.search(name) or EXCLUDE.search(name):
                continue
            android = name.endswith("-android")
            base = name[:-len("-android")] if android else name
            if want and not re.search(want, base):
                continue
            a = arts.setdefault((g, base), Artifact(g, base))
            (a.android_versions if android else a.root_versions).update(versions)
    return sorted(arts.values(), key=lambda a: (a.group, a.name))


def head_size(url: str) -> int | None:
    try:
        req = urllib.request.Request(url, method="HEAD", headers=UA)
        with urllib.request.urlopen(req, timeout=30) as r:
            return int(r.headers.get("Content-Length") or 0)
    except Exception:
        return None


def bom_versions(bom: str) -> dict[str, str]:
    """compose-bom <bom> -> {'group:artifact': version} from its POM dependencyManagement."""
    pom = _get(f"{BASE}androidx/compose/compose-bom/{bom}/compose-bom-{bom}.pom")
    out = {}
    for g, a, v in re.findall(r"<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*"
                              r"<version>([^<]+)</version>", pom):
        out[f"{g}:{a}"] = v
    return out
