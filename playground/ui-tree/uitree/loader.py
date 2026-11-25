"""Load an APK with Androguard (all DEX files, one shared Analysis)."""

import time
from dataclasses import dataclass
from pathlib import Path

from loguru import logger

# Androguard logs every parsed DEX/class through loguru at DEBUG level; that is
# millions of lines on a 100k-method APK. Keep only real errors.
logger.remove()

from androguard.core.analysis.analysis import Analysis  # noqa: E402
from androguard.core.apk import APK  # noqa: E402
from androguard.misc import AnalyzeAPK  # noqa: E402


@dataclass
class LoadedApk:
    path: Path
    apk: APK
    dex: list  # androguard.core.dex.DEX, one per classesN.dex
    dx: Analysis
    seconds: float

    @property
    def package(self) -> str:
        return self.apk.get_package()


def load_apk(path: str | Path) -> LoadedApk:
    path = Path(path)
    start = time.time()
    apk, dex, dx = AnalyzeAPK(str(path))
    return LoadedApk(path, apk, dex, dx, time.time() - start)
