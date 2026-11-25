"""Summarize trueseeing results/<app>/report.json into results/summary.csv, results/by_sig.csv and SUMMARY.md."""
import csv, json, sys, collections, pathlib, re
root = pathlib.Path(__file__).resolve().parent.parent / 'results'
sevs = ['Critical', 'High', 'Medium', 'Low', 'Info']
rows, bysig = [], collections.defaultdict(dict)
for rep in sorted(root.glob('*/report.json')):
    app = rep.parent.name
    d = json.load(open(rep))
    t = (rep.parent / 'time.txt').read_text().strip() if (rep.parent / 'time.txt').exists() else ''
    log = (rep.parent / 'scan.log').read_text(errors='replace')
    m = re.findall(r'found (\d+) issues \(([\d.]+) sec', log)
    sc = collections.Counter(); inst = 0
    for i in d['issues']:
        n = len(i['instances']); inst += n; sc[i['severity']] += n
        bysig[(i['sig'], i['summary'], i['severity'])][app] = bysig[(i['sig'], i['summary'], i['severity'])].get(app, 0) + n
    rows.append(dict(app=app, issue_types=len(d['issues']), instances=inst,
                     **{s.lower(): sc.get(s, 0) for s in sevs},
                     scan_s=m[-1][1] if m else '', run=t))
apps = [r['app'] for r in rows]
with open(root / 'summary.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
order = sorted(bysig, key=lambda k: (sevs.index(k[2]) if k[2] in sevs else 9, k[0], k[1]))
with open(root / 'by_sig.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['sig', 'summary', 'severity'] + apps)
    for k in order: w.writerow(list(k) + [bysig[k].get(a, 0) for a in apps])
md = ['# trueseeing results', '', '| App | Issue types | Instances | ' + ' | '.join(sevs) + ' | Scan s | Run |', '|' + '---|' * (5 + len(sevs))]
for r in rows:
    md.append(f"| {r['app']} | {r['issue_types']} | {r['instances']} | " + ' | '.join(str(r[s.lower()]) for s in sevs) + f" | {r['scan_s']} | {r['run']} |")
md += ['', '## Instances per signature', '', '| sig | summary | severity | ' + ' | '.join(f'A{i+1}' for i in range(len(apps))) + ' |', '|' + '---|' * (3 + len(apps))]
for k in order: md.append(f'| `{k[0]}` | {k[1]} | {k[2]} | ' + ' | '.join(str(bysig[k].get(a, 0)) for a in apps) + ' |')
md += [''] + [f'A{i+1} = {a}' + '  ' for i, a in enumerate(apps)]
(root.parent / 'SUMMARY.md').write_text('\n'.join(md) + '\n')
print('\n'.join(md[:3 + len(rows)]))
