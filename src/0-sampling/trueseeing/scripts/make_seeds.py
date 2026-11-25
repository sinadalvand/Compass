"""Build Compass seed files from trueseeing results.

For each results_all/<stem>/report.json:
  candidates = unique method signatures (L..;->m(..)R) that trueseeing reports as a finding location,
               kept only if 1-compass-static's own Dex.get() finds a method with code (Compass would
               otherwise stop with "target ... is not a method with code in this APK");
  tier 0 app       = class in the app's own package (longest prefix of the manifest package, >= 2
                     segments, that owns >= 10 classes in the DEX);
  tier 1 unknown   = not a known library prefix (e.g. R8-repackaged root classes: origin unknown);
  tier 2 library   = known library prefix.
  within a tier    = round-robin over the trueseeing finding groups (severity High > ... > Info, then
                     sig/summary), items in a fixed sha1 order.
  --mode inapp (default) = tier 0 first, then tier 1; library never used.  -> real/inapp/
  --mode fair            = quota 50% app / 25% unknown / 25% library of -n; a tier short of its quota
                           gives its slots to the others (app > unknown > library).  -> real/fair/
Writes  real/<mode>/<package>.seed (N unique lines, sorted), real/<mode>/progress.csv,
        real/<mode>/seed_provenance/<package>.tsv.
Usage: run.sh-style env (androguard 4.1.4):  python make_seeds.py [--mode inapp|fair|random] [-n 50] [-j 4]
"""
import argparse, collections, csv, hashlib, json, os, random, re, sys, time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent            # src/0-sampling/trueseeing
REPO = HERE.parents[2]                                    # repo root (Gaps)
TARGET = REPO / 'temp' / 'target'                         # APK dir (symlink to Thesis Targets)
BASE = REPO / 'out' / '0-sampling' / 'trueseeing'         # output root
RESULTS = BASE / 'results_all'                            # trueseeing report.json per app (shared across variants)
OUT = BASE / 'real' / 'inapp'                             # set per --mode in main()
PROV = OUT / 'seed_provenance'
COMPASS = REPO / 'src' / '1-compass-static'
sys.path.insert(0, str(COMPASS))

SIG_RE = re.compile(r'^L[^;\s]+;->[^(\s]+\([^)\s]*\)\S+$')
LIB = ('Landroid/', 'Landroidx/', 'Lkotlin/', 'Lkotlinx/', 'Ljava/', 'Ljavax/', 'Lj$/', 'Ldalvik/',
       'Lcom/google/', 'Lcom/android/', 'Lokhttp3/', 'Lokio/', 'Lretrofit2/', 'Lio/ktor/', 'Lcoil/',
       'Lcoil3/', 'Lcom/bumptech/', 'Ldagger/', 'Lhilt_aggregated_deps/', 'Ltimber/', 'Lcom/squareup/',
       'Lcom/bugsnag/', 'Lorg/jetbrains/', 'Lorg/intellij/', 'Lorg/json/', 'Lorg/jsoup/', 'Lorg/koin/',
       'Lorg/slf4j/', 'Lorg/bouncycastle/', 'Lorg/apache/', 'Lorg/xmlpull/', 'Lorg/w3c/', 'Lorg/xml/',
       'Lorg/chromium/', 'Lorg/conscrypt/', 'Lorg/reactivestreams/', 'Lio/reactivex/', 'Lio/coil/',
       'Lio/github/aakira/', 'Lio/sentry/', 'Lcom/airbnb/', 'Lcom/facebook/', 'Lcom/fasterxml/',
       'Lcom/jakewharton/', 'Lcom/github/', 'Lnet/', 'Lcoil/', 'Lme/saket/', 'Lsh/calvin/',
       'Lorg/burnoutcrew/', 'Lcafe/adriel/', 'Lcom/mikepenz/', 'Lde/charlex/')
SEV = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
TIER_NAME = {0: 'app', 1: 'unknown-origin', 2: 'library'}


def hkey(s):
    return hashlib.sha1(s.encode()).hexdigest()


def app_prefix(pkg, classes):
    parts = pkg.split('.')
    for n in range(len(parts), 1, -1):
        p = 'L' + '/'.join(parts[:n]) + '/'
        if sum(1 for c in classes if c.startswith(p)) >= 10:
            return p
    return 'L' + '/'.join(parts) + '/'


def pick_tier(tier_groups, k, tier_id):
    """Round-robin over finding groups (group key sorted; sha1 order within a group); up to k picks."""
    groups = [sorted(v, key=hkey) for _, v in sorted(tier_groups.items())]
    keys = sorted(tier_groups)
    idx = [0] * len(groups)
    out = []
    while len(out) < k and any(idx[i] < len(groups[i]) for i in range(len(groups))):
        for i in range(len(groups)):
            if len(out) >= k:
                break
            if idx[i] < len(groups[i]):
                out.append((groups[i][idx[i]], tier_id, keys[i]))
                idx[i] += 1
    return out


def select(tiers, avail, n, mode, rng_seed=''):
    """Return the chosen [(sig, tier, group)] for one app."""
    if mode == 'inapp':
        picked = pick_tier(tiers[0], n, 0)
        picked += pick_tier(tiers[1], n - len(picked), 1)
        return picked, {t: sum(1 for p in picked if p[1] == t) for t in (0, 1, 2)}
    if mode == 'random':                                  # uniform random over ALL resolvable candidates
        pool = [(sig, t, g) for t in (0, 1, 2) for g, sigs in tiers[t].items() for sig in sigs]
        pool.sort(key=lambda x: hkey(x[0]))               # deterministic base order
        random.Random(rng_seed).shuffle(pool)             # seeded per app -> reproducible
        picked = pool[:n]
        return picked, {t: sum(1 for p in picked if p[1] == t) for t in (0, 1, 2)}
    # fair: 50% app / 25% unknown / 25% library
    app = n // 2
    rest = n - app
    unk = (rest + 1) // 2
    quota = {0: app, 1: unk, 2: rest - unk}
    take = {t: min(quota[t], avail[t]) for t in (0, 1, 2)}
    deficit = n - sum(take.values())
    for t in (0, 1, 2):                                   # hand leftover slots to app, then unknown, then library
        if deficit <= 0:
            break
        add = min(avail[t] - take[t], deficit)
        take[t] += add
        deficit -= add
    picked = []
    for t in (0, 1, 2):
        picked += pick_tier(tiers[t], take[t], t)
    return picked, take


def one(stem, n, mode, results_dir):
    from loguru import logger
    logger.remove()
    from cslib.dex import Dex
    t0 = time.time()
    rd = Path(results_dir) / stem
    run = json.loads((rd / 'run.json').read_text()) if (rd / 'run.json').exists() else {}
    log = (rd / 'scan.log').read_text(errors='replace') if (rd / 'scan.log').exists() else ''
    m = re.findall(r'found (\d+) issues \(([\d.]+) sec', log)
    apk_path = run.get('apk') or str(TARGET / (stem + '.apk'))   # run.json records the real APK path
    apk_mb = round(os.path.getsize(apk_path) / 1048576, 2) if os.path.exists(apk_path) else ''
    row = dict(apk=stem + '.apk', package='', apk_mb=apk_mb,
               ts_status='', ts_rc=run.get('rc', ''), ts_start=run.get('start', ''), ts_end=run.get('end', ''),
               ts_wall_s=run.get('wall_s', ''), ts_scan_s=m[-1][1] if m else '', ts_max_rss_mb=run.get('max_rss_mb', ''),
               ts_issue_types='', ts_instances='', method_candidates='', app_prefix='', cand_app='', cand_unknown='',
               cand_library='', cand_not_in_dex='', seeds_written=0, seeds_app=0, seeds_unknown=0, seeds_library=0,
               seed_finding_groups=0, seed_gen_s='', note='')
    if not (rd / 'report.json').exists() or run.get('rc') != 0:
        row['ts_status'] = 'failed'
        row['note'] = (log.strip().splitlines() or ['no log'])[-1][:200]
        return row, None, []
    d = json.loads((rd / 'report.json').read_text())
    row['ts_status'] = 'ok'
    pkg = (d.get('app') or {}).get('package') or ''
    row['package'] = pkg
    row['ts_issue_types'] = len(d['issues'])
    row['ts_instances'] = sum(len(i['instances']) for i in d['issues'])
    group_of = {}                                       # sig -> most severe (rank, tssig, summary, severity)
    for i in d['issues']:
        g = (SEV.get(i['severity'], 9), i['sig'], i['summary'], i['severity'])
        for y in i['instances']:
            s = (y.get('source') or '').strip()
            if SIG_RE.match(s) and (s not in group_of or g < group_of[s]):
                group_of[s] = g
    row['method_candidates'] = len(group_of)
    dex = Dex(apk_path)
    pre = app_prefix(pkg, dex.by_class.keys())
    row['app_prefix'] = pre
    tiers = {0: collections.defaultdict(list), 1: collections.defaultdict(list), 2: collections.defaultdict(list)}
    cnt = collections.Counter()
    for s, g in group_of.items():
        if s.startswith(pre):
            t = 0
        elif s.startswith(LIB):
            t = 2
        else:
            t = 1
        if dex.get(s) is None:
            cnt['nodex'] += 1
            continue
        cnt[t] += 1
        tiers[t][g].append(s)
    row.update(cand_app=cnt[0], cand_unknown=cnt[1], cand_library=cnt[2], cand_not_in_dex=cnt['nodex'])
    avail = {t: sum(len(v) for v in tiers[t].values()) for t in (0, 1, 2)}
    picked, take = select(tiers, avail, n, mode, rng_seed=pkg or stem)
    assert len({p[0] for p in picked}) == len(picked)
    row['seeds_written'] = len(picked)
    row['seeds_app'] = sum(1 for p in picked if p[1] == 0)
    row['seeds_unknown'] = sum(1 for p in picked if p[1] == 1)
    row['seeds_library'] = sum(1 for p in picked if p[1] == 2)
    row['seed_finding_groups'] = len({p[2] for p in picked})
    if mode in ('fair', 'random'):
        row['note'] = f"mix {row['seeds_app']}/{row['seeds_unknown']}/{row['seeds_library']} app/unknown/lib"
        if len(picked) < n:
            row['note'] += f' (short: only {len(picked)} candidates)'
    elif len(picked) < n:
        row['note'] = f'only {len(picked)} non-library candidates'
    row['seed_gen_s'] = round(time.time() - t0, 1)
    return row, pkg, picked


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--mode', choices=('inapp', 'fair', 'random'), default='inapp')
    ap.add_argument('--results', default=str(RESULTS), help='dir of <stem>/report.json (default: results_all)')
    ap.add_argument('--out-base', default=str(BASE / 'real'), help='output root; seeds go to <out-base>/<mode>')
    ap.add_argument('-n', type=int, default=50)
    ap.add_argument('-j', type=int, default=4)
    a = ap.parse_args()
    results_dir = Path(a.results)
    global OUT, PROV
    OUT = Path(a.out_base) / a.mode
    PROV = OUT / 'seed_provenance'
    OUT.mkdir(parents=True, exist_ok=True)
    PROV.mkdir(exist_ok=True)
    stems = sorted(p.name for p in results_dir.iterdir() if (p / 'report.json').exists())
    rows = []
    with ProcessPoolExecutor(a.j) as ex:
        fs = {ex.submit(one, s, a.n, a.mode, str(results_dir)): s for s in stems}
        for f in as_completed(fs):
            s = fs[f]
            try:
                row, pkg, picked = f.result()
            except Exception as e:                       # keep going; record the error
                row, pkg, picked = dict(apk=s + '.apk', ts_status='seed-error', note=repr(e)[:200]), None, []
            if pkg and picked:
                (OUT / f'{pkg}.seed').write_text(''.join(x + '\n' for x in sorted(p[0] for p in picked)))
                with open(PROV / f'{pkg}.tsv', 'w', newline='') as fh:
                    w = csv.writer(fh, delimiter='\t')
                    w.writerow(['signature', 'tier', 'severity', 'trueseeing_sig', 'summary'])
                    for sig, t, g in sorted(picked):
                        w.writerow([sig, TIER_NAME[t], g[3], g[1], g[2]])
            rows.append(row)
            print(f"{row.get('seeds_written', 0):3} seeds  {row.get('ts_status')}  {s}  {row.get('note', '')}", flush=True)
    cols = list(next(r for r in rows if len(r) > 5).keys())
    rows.sort(key=lambda r: r['apk'])
    with open(OUT / 'progress.csv', 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, '') for k in cols})
    print(f"-> {OUT}")


if __name__ == '__main__':
    main()
