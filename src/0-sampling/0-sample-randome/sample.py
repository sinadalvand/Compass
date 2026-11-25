"""0-sample-randome: uniform random targets over EVERY method with a code_item in the APK,
library and framework code included (androidx, kotlin, okhttp, ...).

    python3 -I sample.py [-n 50] [-j CPUS] [-o output] <apk | folder | list.txt> ...
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)          # samplelib.py lives next to this file (works with python3 -I)


def rule(info, opts):
    return None                   # nothing is excluded (abstract/native methods have no code anyway)


STRATEGY = {"name": "0-sample-randome", "version": "1.0", "rule": rule,
            "desc": "every method with code in the APK (app + libraries), uniform random"}

if __name__ == "__main__":
    import samplelib
    sys.exit(samplelib.main("sample", HERE))
