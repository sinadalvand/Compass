// Frida agent: inject a Compose testTag (exposed by UiAutomator as resource-id) into live widgets.
//
// How it works (no method hooks - on Android 17 / Frida 17 any Java method replacement of the
// Compose a11y delegate aborts the app with "invalid JNI transition frame reference"):
//   1. Java.choose() every live androidx.compose.ui.node.LayoutNode.
//   2. Read its SemanticsConfiguration (what the a11y delegate later turns into the node info).
//   3. For nodes matching a rule, SemanticsConfiguration.set(TestTag, <tag>) and
//      set(SemanticsPropertiesAndroid.TestTagsAsResourceId, true).
//   UiAutomator then reads the tag as resource-id.
import Java from "frida-java-bridge";

const LN = 'androidx.compose.ui.node.LayoutNode';
let rules = [];      // [{match: 'regex on config string', tag: 'x', climb: 'clickable'|'self'}]
let watcher = null;
let K = null;        // lazily resolved Compose keys

function keys() {
  if (K) return K;
  const SPKey = Java.use('androidx.compose.ui.semantics.SemanticsPropertyKey');
  const TestTag = Java.use('androidx.compose.ui.semantics.SemanticsProperties').INSTANCE.value.getTestTag();
  // SemanticsPropertiesAndroid.INSTANCE / static field are null until the class is initialised;
  // reflection Field.get(null) forces <clinit>.
  const cls = Java.use('androidx.compose.ui.semantics.SemanticsPropertiesAndroid').class;
  const f = cls.getDeclaredField('TestTagsAsResourceId'); f.setAccessible(true);
  K = { TestTag, ResId: Java.cast(f.get(null), SPKey), TRUE: Java.use('java.lang.Boolean').TRUE.value };
  return K;
}

const cfgOf = ln => { try { return ln.getSemanticsConfiguration(); } catch (_) { return null; } };
const str = c => c ? c.toString() : '';
const isClickable = s => s.includes('OnClick');

function climb(ln, mode) {
  if (mode === 'self') return ln;
  let p = ln;
  while (p) {                      // nearest clickable ancestor (self included)
    if (isClickable(str(cfgOf(p)))) return p;
    p = p.getParent$ui();
  }
  return ln;                       // no clickable ancestor -> tag the node itself
}

function applyRules() {
  const k = keys(), done = [];
  const nodes = [];
  Java.choose(LN, { onMatch(ln) { nodes.push(ln); }, onComplete() {} });
  for (const r of rules) {
    const re = new RegExp(r.match);
    for (const ln of nodes) {
      const s = str(cfgOf(ln));
      if (!s || !re.test(s)) continue;
      const target = climb(ln, r.climb || 'clickable');
      const c = cfgOf(target);
      if (!c) continue;
      if (/TestTag : /.test(str(c)) && str(c).includes('TestTag : ' + r.tag + ',')) { done.push({ tag: r.tag, already: true }); continue; }
      c.set(k.TestTag, r.tag);
      c.set(k.ResId, k.TRUE);
      done.push({ tag: r.tag, cfg: str(c).replace(/AccessibilityAction\([^)]*\)/g, 'AA').substring(0, 200) });
    }
  }
  return done;
}


// ---------- auto mode: discover every actionable node and give it a unique, deterministic id ----------
const KINDS = [['click', /OnClick/], ['longclick', /OnLongClick/], ['scroll', /ScrollBy/], ['input', /SetText\b|InsertTextAtCursor/], ['toggle', /ToggleableState/]];
const kindsOf = s => KINDS.filter(([, re]) => re.test(s)).map(([k]) => k);
const labelsOf = s => [...s.matchAll(/(?:Text|ContentDescription) : \[(.*?)\]/g)].map(m => m[1]);
const slug = t => t.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '').toLowerCase().substring(0, 24);
function fnv(str) { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h.toString(16).padStart(8, '0').substring(0, 6); }
const placed = ln => { try { return ln.isPlaced() && ln.isAttached(); } catch (_) { return true; } };

function applyAuto() {
  const k = keys(), System = Java.use('java.lang.System');
  const nodes = [];
  Java.choose(LN, { onMatch(ln) { if (placed(ln)) nodes.push(ln); }, onComplete() {} });
  const act = new Map();                     // identityHash -> {ln, cfg, kinds, labels}
  const info = nodes.map(ln => ({ ln, s: str(cfgOf(ln)) })).filter(x => x.s);
  for (const x of info) { const kinds = kindsOf(x.s); if (kinds.length) act.set(System.identityHashCode(x.ln), { ln: x.ln, kinds, labels: labelsOf(x.s) }); }
  // labels of descendants (text/contentDescription leaves) flow up to every actionable ancestor
  for (const x of info) {
    const ls = labelsOf(x.s); if (!ls.length) continue;
    let p = x.ln;
    while (p) { const a = act.get(System.identityHashCode(p)); if (a && p !== x.ln) a.labels.push(...ls); p = p.getParent$ui(); }
  }
  // id = kind + hash of the child-index path root->node: independent of text/locale/recomposition state
  const pathOf = ln => {
    const segs = []; let p = ln;
    while (true) {
      const par = p.getParent$ui(); if (!par) break;
      const kids = par.getChildren$ui(), me = System.identityHashCode(p); let idx = -1;
      for (let i = 0; i < kids.size(); i++) if (System.identityHashCode(kids.get(i)) === me) { idx = i; break; }
      segs.push(idx); p = par;
    }
    return segs.reverse().join('/');
  };
  const out = [];
  for (const a of act.values()) {
    const labels = [...new Set(a.labels)];
    const path = pathOf(a.ln);
    const id = `frida_${a.kinds[0]}_${fnv(a.kinds[0] + '@' + path)}`;
    const c = cfgOf(a.ln);
    if (!str(c).includes('TestTag : ' + id + ',') && !str(c).includes('TestTag : ' + id + ' ')) { c.set(k.TestTag, id); c.set(k.ResId, k.TRUE); }
    out.push({ id, kinds: a.kinds, labels, path });
  }
  return out;
}

const onMain = fn => new Promise((res, rej) => Java.scheduleOnMainThread(() => { try { res(fn()); } catch (e) { rej(e); } }));

rpc.exports = {
  // rulesJson: [{match, tag, climb?}]; repeatMs>0 re-applies periodically (survives recomposition)
  tag(rulesJson, repeatMs) {
    rules = rulesJson;
    if (watcher) { clearInterval(watcher); watcher = null; }
    return new Promise((res, rej) => Java.perform(() => {
      onMain(applyRules).then(d => {
        if (repeatMs > 0) watcher = setInterval(() => Java.scheduleOnMainThread(() => { try { applyRules(); } catch (_) {} }), repeatMs);
        res(d);
      }, rej);
    }));
  },
  // every live semantics config, one per line (to craft match regexes)
  list() {
    return new Promise((res, rej) => Java.perform(() => onMain(() => {
      const out = [];
      Java.choose(LN, { onMatch(ln) { const s = str(cfgOf(ln)); if (s) out.push(s.replace(/AccessibilityAction\([^)]*\)/g, 'AA').substring(0, 160)); }, onComplete() {} });
      return out;
    }).then(res, rej)));
  },
  // auto mode: tag every actionable (click/longclick/scroll/input/toggle) placed node; returns [{id,kinds,labels}]
  autoTag(repeatMs) {
    if (watcher) { clearInterval(watcher); watcher = null; }
    return new Promise((res, rej) => Java.perform(() => onMain(applyAuto).then(d => {
      if (repeatMs > 0) watcher = setInterval(() => Java.scheduleOnMainThread(() => { try { applyAuto(); } catch (_) {} }), repeatMs);
      res(d);
    }, rej)));
  },
  stop() { if (watcher) { clearInterval(watcher); watcher = null; } },
};
