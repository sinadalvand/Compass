"""Self-contained interactive viewer (vis-network) for a UIGraph and its UI trees."""
from __future__ import annotations

import json

from .graph import UIGraph, short

VIS = "https://cdnjs.cloudflare.com/ajax/libs/vis-network/9.1.9/standalone/umd/vis-network.min.js"


def graph_json(G: UIGraph, roots: list[int]) -> dict:
    g = G.g
    rootset = set(roots)
    nodes = []
    for i in g.node_indices():
        d = g[i]
        nodes.append({
            "i": i, "sig": d["id"], "type": d["type"], "origin": d["origin"],
            "cls": d.get("cls"), "name": d.get("name") or d.get("label") or short(d["id"]),
            "text": d.get("text") or [], "routes": d.get("routes") or [],
            "role": d.get("role"), "key": d.get("key"), "handlers": d.get("handlers") or [],
            "original": d.get("original") or d.get("original_callee"),
            "is_composable": d.get("is_composable"), "truth_origin": d.get("truth_origin"),
            "root": i in rootset,
        })
    edges = [{"from": u, "to": v, "kind": e["kind"].split("#")[0]} for u, v, e in g.weighted_edge_list()]
    return {"apk": g.attrs.get("apk"), "package": g.attrs.get("package"),
            "nodes": nodes, "edges": edges}


def write_html(G: UIGraph, roots: list[int], trees: list[dict], summary: dict, path: str) -> None:
    data = json.dumps({"graph": graph_json(G, roots), "trees": trees, "summary": summary})
    data = data.replace("</", "<\\/")
    title = f"UI graph {G.g.attrs.get('apk')}"
    page = TEMPLATE.replace("__TITLE__", title).replace("__VIS__", VIS).replace("__DATA__", data)
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<script src="__VIS__"></script>
<style>
:root { --bg:#f7f7f5; --panel:#ffffff; --ink:#1d1d1f; --muted:#6b6b70; --line:#e2e2e0;
  --app:#2f6fd6; --lib:#9a9aa0; --ext:#c9c9cc; --widget:#e08a1e; --hit:#d6336c; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --bg:#16171a; --panel:#1f2024;
  --ink:#ececee; --muted:#9a9aa3; --line:#2e3036; --app:#6ea0ff; --lib:#7c7c84; --ext:#4a4b52;
  --widget:#f0a542; --hit:#ff6b98; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:13px/1.4 system-ui,-apple-system,sans-serif;
  display:grid; grid-template-columns:320px 1fr 340px; grid-template-rows:auto 1fr; height:100vh; }
header { grid-column:1/4; padding:10px 16px; border-bottom:1px solid var(--line); background:var(--panel);
  display:flex; flex-wrap:wrap; gap:12px; align-items:center; }
header h1 { font-size:15px; margin:0 12px 0 0; }
header label { color:var(--muted); display:flex; gap:4px; align-items:center; }
header input[type=search] { padding:4px 8px; border:1px solid var(--line); border-radius:6px;
  background:var(--bg); color:var(--ink); min-width:220px; }
.stat { color:var(--muted); margin-left:auto; }
aside { background:var(--panel); overflow:auto; padding:10px 12px; border-right:1px solid var(--line); }
aside.right { border-right:0; border-left:1px solid var(--line); }
#net { min-width:0; min-height:0; }
h2 { font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); margin:8px 0; }
ul.tree { list-style:none; padding-left:14px; margin:0; } ul.tree.top { padding-left:0; }
.tree li > span { cursor:pointer; border-radius:4px; padding:0 3px; }
.tree li > span:hover { background:var(--bg); }
.tw { cursor:pointer; color:var(--muted); display:inline-block; width:12px; }
.o-app { color:var(--app); } .o-lib { color:var(--lib); } .o-external { color:var(--ext); }
.wd { color:var(--widget); } .txt { color:var(--muted); }
dl { margin:0; } dt { color:var(--muted); margin-top:6px; } dd { margin:0; word-break:break-all; }
.legend span { display:inline-flex; align-items:center; gap:4px; margin-right:10px; }
.dot { width:10px; height:10px; border-radius:50%; display:inline-block; }
@media (max-width: 900px) { body { grid-template-columns:1fr; grid-template-rows:auto 40vh 1fr auto; }
  header { grid-column:1; } aside { border:0; } }
</style></head>
<body>
<header>
  <h1 id="title"></h1>
  <label><input type="checkbox" id="f-app" checked>app</label>
  <label><input type="checkbox" id="f-lib">lib</label>
  <label><input type="checkbox" id="f-external">external</label>
  <label><input type="checkbox" id="f-widget" checked>widgets</label>
  <input type="search" id="q" placeholder="search name, text, signature, original">
  <span class="legend"><span><i class="dot" style="background:var(--app)"></i>app method</span>
  <span><i class="dot" style="background:var(--lib)"></i>lib</span>
  <span><i class="dot" style="background:var(--widget)"></i>widget</span>
  <span><i class="dot" style="background:var(--hit)"></i>root / match</span></span>
  <span class="stat" id="stat"></span>
</header>
<aside><h2>UI tree (per app root)</h2><div id="trees"></div></aside>
<div id="net"></div>
<aside class="right"><h2>Details</h2><div id="detail">Click a node.</div>
  <h2>Summary</h2><div id="summary"></div></aside>
<script>
const DATA = __DATA__;
const G = DATA.graph;
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
document.getElementById('title').textContent = G.apk + '  (' + G.package + ')';
const byI = new Map(G.nodes.map(n => [n.i, n]));
const bySig = new Map(G.nodes.map(n => [n.sig, n]));
// R8 original as Class.method (first one if R8 merged several originals into the method)
const orig = n => n && n.original ? n.original.split(' | ')[0].split('.').slice(-2).join('.') : null;
function label(n) {
  let s = n.type === 'widget' ? n.name : n.name;
  if (n.text.length) s += '\n"' + n.text.join('", "').slice(0, 40) + '"';
  return s;
}
function color(n) {
  if (n.type === 'widget') return css('--widget');
  return {app: css('--app'), lib: css('--lib'), external: css('--ext')}[n.origin];
}
const nodes = new vis.DataSet(), edges = new vis.DataSet();
let net;
function visible(n) {
  if (!document.getElementById('f-' + n.origin).checked) return false;
  if (n.type === 'widget' && !document.getElementById('f-widget').checked) return false;
  return true;
}
function render() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  const keep = G.nodes.filter(visible);
  const ks = new Set(keep.map(n => n.i));
  const hit = n => q && (n.name + ' ' + n.sig + ' ' + n.text.join(' ') + ' ' + (n.original || ''))
                          .toLowerCase().includes(q);
  nodes.clear(); edges.clear();
  nodes.add(keep.map(n => ({id: n.i, label: label(n),
    shape: n.type === 'widget' ? 'box' : 'dot', size: n.root ? 14 : 8,
    color: {background: hit(n) || n.root ? css('--hit') : color(n), border: color(n)},
    font: {color: css('--ink'), size: 11, face: 'system-ui'},
    title: n.original ? n.sig + '\n' + n.original : n.sig})));
  edges.add(G.edges.filter(e => ks.has(e.from) && ks.has(e.to)).map((e, k) => ({id: k,
    from: e.from, to: e.to, arrows: 'to', color: {color: css('--line'), highlight: css('--hit')},
    dashes: e.kind === 'calls' || e.kind === 'instance_of', title: e.kind})));
  document.getElementById('stat').textContent = keep.length + ' / ' + G.nodes.length + ' nodes shown';
}
function detail(i) {
  const n = byI.get(i);
  const rows = [['type', n.type + (n.cls ? ' · ' + n.cls : '')], ['origin', n.origin],
    ['name', n.name], ['signature', n.sig], ['text', n.text.join(' | ')], ['routes', n.routes.join(', ')],
    ['role', n.role], ['group key', n.key], ['handlers', n.handlers.join(', ')],
    ['R8 original', n.original], ['is composable (R8)', n.is_composable],
    ['true origin (R8)', n.truth_origin]];
  document.getElementById('detail').innerHTML = '<dl>' + rows.filter(r => r[1] !== null && r[1] !== undefined && r[1] !== '')
    .map(r => '<dt>' + r[0] + '</dt><dd>' + String(r[1]).replace(/</g, '&lt;') + '</dd>').join('') + '</dl>';
}
function focus(sig) {
  const n = G.nodes.find(x => x.sig === sig);
  if (!n) return;
  detail(n.i);
  if (nodes.get(n.i)) { net.selectNodes([n.i]); net.focus(n.i, {scale: 1.2, animation: true}); }
}
function treeHtml(t) {
  const li = document.createElement('li');
  const kids = t.children || [];
  const tw = document.createElement('span'); tw.className = 'tw'; tw.textContent = kids.length ? '▸' : '·';
  const sp = document.createElement('span');
  sp.className = t.type === 'widget' ? 'wd' : 'o-' + t.origin;
  const o = t.type === 'method' ? orig(bySig.get(t.id)) : null;
  sp.textContent = t.label + (o ? '  ' + o : '') + (t.cycle ? ' ↻' : '');
  if (t.text) { const x = document.createElement('span'); x.className = 'txt'; x.textContent = ' "' + t.text.join('", "') + '"'; sp.appendChild(x); }
  sp.onclick = () => focus(t.id);
  li.append(tw, sp);
  if (kids.length) {
    const ul = document.createElement('ul'); ul.className = 'tree'; ul.hidden = true;
    kids.forEach(k => ul.appendChild(treeHtml(k)));
    tw.onclick = () => { ul.hidden = !ul.hidden; tw.textContent = ul.hidden ? '▸' : '▾'; };
    li.appendChild(ul);
  }
  return li;
}
const treeRoot = document.createElement('ul'); treeRoot.className = 'tree top';
DATA.trees.forEach(t => treeRoot.appendChild(treeHtml(t)));
document.getElementById('trees').appendChild(treeRoot);
document.getElementById('summary').innerHTML = '<dl>' + Object.entries(DATA.summary)
  .map(([k, v]) => '<dt>' + k + '</dt><dd>' + (typeof v === 'object' ? JSON.stringify(v) : v) + '</dd>').join('') + '</dl>';
render();
net = new vis.Network(document.getElementById('net'), {nodes, edges}, {
  physics: {solver: 'forceAtlas2Based', stabilization: {iterations: 300}},
  layout: {improvedLayout: false},
  interaction: {hover: true, tooltipDelay: 150}, edges: {smooth: false, width: 0.6}});
net.once('stabilizationIterationsDone', () => net.setOptions({physics: false}));
net.on('click', p => { if (p.nodes.length) detail(p.nodes[0]); });
['f-app', 'f-lib', 'f-external', 'f-widget'].forEach(id => document.getElementById(id).onchange = () => {
  render(); net.setOptions({physics: true}); net.stabilize(300);
  net.once('stabilizationIterationsDone', () => net.setOptions({physics: false})); });
document.getElementById('q').oninput = render;
</script></body></html>
"""
