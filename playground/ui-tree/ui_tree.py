#!/usr/bin/env python3
"""UI tree of a Jetpack Compose APK, from the APK alone.

    python reborn/ui-tree/ui_tree.py <app.apk> [...] [--keycat] [--out-dir DIR]

For each APK writes <out-dir>/<apk name>.ui-tree.json (default out-dir: reborn/ui-tree/output/).

Only the APK is read: no source code, no compiler reports, no R8 mapping, no other build of the app.
  Stage A  find the Composer type and its roles (startRestartGroup, changed, ...) by structure
  Stage B  classify every method into composable boundary classes (RESTARTABLE, LAMBDA_BODY, ...)
  Stage D  per boundary: what it emits (composable calls, inline layouts, remember, slots), and
           the tree edges between boundaries (call / content / builder) plus navigation routes

Names come from data/F5.yaml (library widgets by their DEX name, present on debug / non-minified
builds). --keycat also names library widgets on R8 builds by their compiler group key, from
data/keycat.json: androidx composables collected from 10 other apps' non-minified builds. Any
catalogue entry seen in a build of the APK's own package is dropped first, so the catalogue never
carries knowledge from the target app itself.
"""

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from uitree.boundaries import classify  # noqa: E402
from uitree.composer import resolve_composer  # noqa: E402
from uitree.loader import load_apk  # noqa: E402
from uitree.patterns import DEFAULT_FAMILY, load_family  # noqa: E402
from uitree.widgets import Namer, tree  # noqa: E402

OUT_DIR = HERE / 'output'
KEYCAT = HERE / 'data' / 'keycat.json'


def same_app(build: str, package: str) -> bool:
    """A catalogue build (`<package>_<cell>`) of the target package, or of a flavour of it (`.dev`, `.debug`)."""
    pkg = build.rpartition('_')[0]
    return pkg == package or pkg.startswith(package + '.') or package.startswith(pkg + '.')


def catalogue(package: str, path: Path = KEYCAT) -> tuple[dict, dict]:
    """Key catalogue without the target app's own builds: (keys, info for the output)."""
    cat = json.loads(path.read_text())
    excluded = sorted(b for b in cat['builds'] if same_app(b, package))
    keys = {}
    for k, e in cat['keys'].items():
        kept = [b for b in e['builds'] if b not in excluded]
        if kept:
            keys[k] = {**e, 'builds': kept}
    info = {'path': str(path.relative_to(HERE) if path.is_relative_to(HERE) else path),
            'builds': [b for b in cat['builds'] if b not in excluded], 'excluded_same_app': excluded,
            'keys': len(keys)}
    return keys, info


CWDB_DIR = HERE.parent / 'compose-widget-db'
CWDB_DEFAULT = CWDB_DIR / 'data' / 'compose_widgets.sqlite'
LIBRARY_FP = 0.5


def cwdb_names(apk: Path, dx, boundaries, db: Path) -> tuple[dict, dict]:
    """Library names from compose-widget-db (Google Maven harvest): group key, version-aware, then body
    fingerprint for keyless boundaries. Library lambda bodies are named `internal_lambda`.
    Returns ({method: (name, role=basic type, 'cwdb')}, info)."""
    sys.path.insert(0, str(CWDB_DIR))
    from cwdblib.detect import FingerprintIndex, KeyIndex, apk_versions, name_boundaries
    versions = apk_versions(str(apk))
    named, fp = name_boundaries(dx, boundaries, versions, KeyIndex(str(db)), FingerprintIndex(str(db)))
    methods = {m: (n['base_name'], n['basic_type'], 'cwdb') for m, n in named.items()}
    # keyless boundaries whose body fingerprint matches library code: marked as library (no name), so that
    # downstream tools do not expand them as app code. A fingerprint score >= LIBRARY_FP was library code in
    # 536/546 cases on the 12 eval apps (its *name* only in 84 %), see docs/progress report #35.
    lib = {x['method'] for x in fp if x['score'] >= LIBRARY_FP and x['method'] not in methods}
    methods.update({m: (None, None, 'cwdb-library') for m in lib})
    info = {'path': str(db), 'named': len(named), 'library_marked': len(lib),
            'by': dict(Counter(n['named_by'] for n in named.values())),
            'versions_from_apk': len(versions)}
    return methods, info


def run(apk: Path, out_dir: Path, family_name: str = DEFAULT_FAMILY, use_keycat: bool = False,
        cwdb: Path | None = None) -> Path:
    start = time.time()
    family = load_family(family_name)
    loaded = load_apk(apk)
    print(f'== {apk.name}  ({loaded.package}, {apk.stat().st_size / 1e6:.1f} MB, {len(loaded.dex)} dex, '
          f'loaded in {loaded.seconds:.1f}s)')
    res = resolve_composer(loaded.dx, family)
    keys, cat_info = catalogue(loaded.package) if use_keycat else (None, None)
    if res.top is None:                                   # Stage A: no Compose runtime in this APK
        print('   no Composer found: not a Compose app (empty tree)')
        t = {'family': family.name, 'nodes': {}, 'edges': [], 'routes': [], 'route_candidates': []}
    else:
        boundaries = classify(loaded.dx, res, family)
        methods, cwdb_info = cwdb_names(apk, loaded.dx, boundaries, cwdb) if cwdb else ({}, None)
        t = tree(loaded.dx, res, boundaries, family, Namer(family, keys, methods))
    t.update({'apk': apk.name, 'package': loaded.package, 'composer': res.top, 'keycat': cat_info,
              'cwdb': cwdb_info if res.top is not None else None,
              'seconds': round(time.time() - start, 1)})
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f'{apk.stem}.ui-tree.json'
    out.write_text(json.dumps(t, indent=1))
    kinds = Counter(e['kind'] for e in t['edges'])
    print(f'   {len(t["nodes"])} nodes, edges {dict(kinds)}, {len(t["routes"])} routes in {t["seconds"]}s')
    print(f'   -> {out}')
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('apks', nargs='+', type=Path, help='APK files (the base APK of a split install)')
    ap.add_argument('--keycat', action='store_true', help='also name library widgets by group key (R8 builds)')
    ap.add_argument('--cwdb', action='store_true', help='name library widgets from compose-widget-db')
    ap.add_argument('--cwdb-path', type=Path, default=CWDB_DEFAULT, help='compose-widget-db SQLite file')
    ap.add_argument('--out-dir', type=Path, default=OUT_DIR)
    ap.add_argument('--family', default=DEFAULT_FAMILY, help='pattern family in data/ (default F5)')
    a = ap.parse_args()
    missing = [p for p in a.apks if not p.is_file()]
    if missing:
        ap.error(f'not a file: {", ".join(map(str, missing))}')
    for apk in a.apks:
        run(apk.resolve(), a.out_dir, a.family, a.keycat, a.cwdb_path if a.cwdb else None)


if __name__ == '__main__':
    main()
