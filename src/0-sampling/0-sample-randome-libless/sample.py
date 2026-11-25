"""0-sample-randome-libless: uniform random targets over every method with a code_item that
belongs to the app's own packages (no library / framework code). No other filter.

    python3 -I sample.py [-n 50] [-j CPUS] [-o output] <apk | folder | list.txt> ...

App packages = packages.json override, else applicationId, else the common package of the
manifest components (see samplelib.app_prefixes).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)          # samplelib.py lives next to this file (works with python3 -I)


def rule(info, opts):
    return "library" if info.is_lib else None


STRATEGY = {"name": "0-sample-randome-libless", "version": "1.0", "rule": rule,
            "desc": "every app-package method with code (libraries excluded), uniform random"}

if __name__ == "__main__":
    import samplelib
    sys.exit(samplelib.main("sample", HERE))
