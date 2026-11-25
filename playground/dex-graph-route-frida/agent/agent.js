// dex-graph-route-frida agent: tag the screens and widgets of a static route in the live app, so
// `uiautomator dump` shows them as resource-id:
//   <rid>-screen      on the screen of route step <rid>
//   <rid>-button-<x>  on widget x of that step (x = 0, 1, ... when the same handler is on several widgets)
//
// No method hooks: on this ART (Android 17, Frida 17) replacing any Java method of the Compose
// accessibility path aborts the app (see ../ui-tag-frida). Instead, live objects are mutated:
//   1. Java.choose(LayoutNode) -> every live layout node (class name resolved from the DEX: R8 renames it)
//   2. its cached SemanticsConfiguration (a field) -> what the a11y delegate turns into node info
//   3. a node is a step's WIDGET when its semantics actions reach the step's handler lambda object
//      (class + R8 class-id field, both known from the static route) - a bounded reflective search
//   4. a node is a step's SCREEN when it is the nearest semantics node above all nodes that hold the
//      screen's own handler lambdas (every handler ui-handlers found statically on that screen)
//   5. config.set(TestTag, tag) + config.set(TestTagsAsResourceId, true)
// Configs are rebuilt on recomposition, so tagging runs periodically.
import Java from "frida-java-bridge";

let P = null;          // plan (see dgr/frida_plan.py)
let R = null;          // resolved runtime handles
let timer = null;
let last = null;       // last scan result

const ACTION_RE = /OnClick|OnLongClick|SetText|ToggleableState|InsertTextAtCursor/;

function fieldOf(cls, name) {
  let c = cls;
  while (c !== null) {
    try { const f = c.getDeclaredField(name); f.setAccessible(true); return f; } catch (_) { c = c.getSuperclass(); }
  }
  return null;
}

function resolve() {
  const rt = P.runtime;
  const L = Java.use(rt.layout_node);
  const Lcls = L.class;
  const cfgF = fieldOf(Lcls, rt.config_field);
  const parentFs = rt.parent_fields.map(n => [n, fieldOf(Lcls, n)]).filter(x => x[1]);
  const C = Java.use(rt.config_class);
  const setter = C[rt.set_method].overload(rt.key_class, 'java.lang.Object');
  const key = (k) => {  // static key field; Field.get(null) forces <clinit> (Frida's static read does not)
    const f = fieldOf(Java.use(k.class).class, k.field);
    return Java.cast(f.get(null), Java.use(rt.key_class));
  };
  const Mod = Java.use('java.lang.reflect.Modifier');
  const ArrayR = Java.use('java.lang.reflect.Array');
  const System = Java.use('java.lang.System');
  R = { L, Lcls, cfgF, parentFs, C, setter, TestTag: key(rt.test_tag), ResId: key(rt.res_id),
        TRUE: Java.use('java.lang.Boolean').TRUE.value, Mod, ArrayR, System, parentF: null,
        fields: new Map(), idF: new Map() };
}

// ---- reflection helpers
const ihc = o => R.System.identityHashCode(o);
const SKIP_CLS = /^(java\.lang\.(String|Integer|Long|Boolean|Float|Double|Class|Byte|Short|Character)|android\.graphics\.)/;

function instFields(cls) {
  const name = cls.getName();
  if (R.fields.has(name)) return R.fields.get(name);
  const out = [];
  let c = cls;
  while (c !== null && !c.getName().startsWith('java.')) {
    for (const f of c.getDeclaredFields()) {
      if (R.Mod.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
      f.setAccessible(true);
      out.push(f);
    }
    c = c.getSuperclass();
  }
  R.fields.set(name, out);
  return out;
}

function intField(obj, cls, name) {
  const k = cls.getName() + '#' + name;
  if (!R.idF.has(k)) R.idF.set(k, fieldOf(cls, name));
  const f = R.idF.get(k);
  return f ? f.getInt(obj) : null;
}

// does the object graph below `root` contain one of the handler lambdas? -> set of matcher keys
function reach(root, matchers, maxDepth = 7, maxVisit = 400) {
  const hits = new Set();
  const seen = new Set();
  const q = [[root, 0]];
  while (q.length && seen.size < maxVisit) {
    const [o, d] = q.shift();
    if (o === null) continue;
    const h = ihc(o);
    if (seen.has(h)) continue;
    seen.add(h);
    const cls = o.getClass();
    const cn = cls.getName();
    for (const m of matchers) {
      if (cn === m.dotted && (m.id_field === null || m.class_id === null || intField(o, cls, m.id_field) === m.class_id)) hits.add(m.key);
    }
    if (d >= maxDepth || SKIP_CLS.test(cn) || cn === P.runtime.layout_node) continue;
    if (cls.isArray()) {
      if (cls.getComponentType().isPrimitive()) continue;
      const n = Math.min(R.ArrayR.getLength(o), 64);
      for (let i = 0; i < n; i++) q.push([R.ArrayR.get(o, i), d + 1]);
      continue;
    }
    for (const f of instFields(cls)) {
      let v = null;
      try { v = f.get(o); } catch (_) { v = null; }
      if (v !== null) q.push([v, d + 1]);
    }
  }
  return hits;
}

// ---- tree
function liveNodes() {
  const out = [];
  Java.choose(P.runtime.layout_node, { onMatch(ln) { out.push(ln); }, onComplete() {} });
  return out;
}
const cfgOf = ln => { try { const c = R.cfgF.get(ln); return c === null ? null : Java.cast(c, R.C); } catch (_) { return null; } };
function pickParentField(nodes) {
  if (R.parentF) return;
  let best = null;
  for (const [n, f] of R.parentFs) {
    let k = 0;
    for (const ln of nodes.slice(0, 200)) if (f.get(ln) !== null) k++;
    if (!best || k > best[1]) best = [f, k, n];
  }
  R.parentF = best[0];
  R.parentName = best[2];
}
const parentOf = ln => { const p = R.parentF.get(ln); return p === null ? null : Java.cast(p, R.L); };
function chain(ln) { const out = []; let p = ln; while (p !== null) { out.push(p); p = parentOf(p); } return out; }
function lca(nodes) {
  if (!nodes.length) return null;
  let common = chain(nodes[0]);
  for (const n of nodes.slice(1)) {
    const ids = new Set(chain(n).map(ihc));
    common = common.filter(x => ids.has(ihc(x)));
  }
  return common.length ? common[0] : null;
}

function tag(cfg, t) {
  R.setter.call(cfg, R.TestTag, t);
  R.setter.call(cfg, R.ResId, R.TRUE);
}

// ---- one pass over the live UI
function apply() {
  const nodes = liveNodes();
  pickParentField(nodes);
  const all = [];
  for (const st of P.steps) {
    for (const m of st.widget) all.push(m);
    for (const m of st.screen) all.push(m);
  }
  // which actionable node holds which handler
  const holders = new Map();        // matcher key -> [layout nodes]
  const actionable = new Set();
  for (const ln of nodes) {
    const c = cfgOf(ln);
    if (c === null) continue;
    const s = c.toString();
    if (!ACTION_RE.test(s)) continue;
    actionable.add(ihc(ln));
    for (const k of reach(c, all)) {
      if (!holders.has(k)) holders.set(k, []);
      holders.get(k).push(ln);
    }
  }
  const res = { parent_field: R.parentName, live_nodes: nodes.length, actionable: actionable.size, steps: [] };
  for (const st of P.steps) {
    const r = { step: st.step, rid: st.rid, screen_tag: null, buttons: [], screen_hits: 0 };
    // widgets: every node holding one of the step's widget handlers, in tree (depth-first) order
    const wn = [];
    for (const m of st.widget) for (const ln of holders.get(m.key) || []) if (!wn.some(x => ihc(x) === ihc(ln))) wn.push(ln);
    wn.forEach((ln, x) => {
      const c = cfgOf(ln);
      const t = `${st.rid}-button-${x}`;
      tag(c, t);
      r.buttons.push(t);
    });
    // screen: nearest semantics node (not a tagged widget) above the nodes of the screen's handlers
    const sn = [];
    for (const m of st.screen) for (const ln of holders.get(m.key) || []) sn.push(ln);
    r.screen_hits = sn.length;
    const minHits = Math.min(st.screen_min_hits, Math.max(1, st.screen.length));
    if (sn.length >= minHits || wn.length) {
      let a = lca(sn.length ? sn : wn);
      const btn = new Set(wn.map(ihc));
      while (a !== null) {
        const c = cfgOf(a);
        if (c !== null && !btn.has(ihc(a)) && !actionable.has(ihc(a))) { tag(c, `${st.rid}-screen`); r.screen_tag = `${st.rid}-screen`; break; }
        a = parentOf(a);
      }
    }
    res.steps.push(r);
  }
  last = res;
  return res;
}

const onMain = fn => new Promise((res, rej) => Java.scheduleOnMainThread(() => { try { res(fn()); } catch (e) { rej(e.stack || String(e)); } }));

// a random id per route step, unique within the plan (purpose 1.0)
function newIds() {
  const UUID = Java.use('java.util.UUID');
  const used = new Set();
  for (const st of P.steps) {
    let id;
    do { id = UUID.randomUUID().toString().replace(/-/g, '').substring(0, 8); } while (used.has(id));
    used.add(id);
    st.rid = id;
  }
  return P.steps.map(st => ({ step: st.step, rid: st.rid, screen_tag: `${st.rid}-screen`, button_tag_prefix: `${st.rid}-button-` }));
}

rpc.exports = {
  // plan.steps[].rid is generated here; returns [{step, rid, screen_tag, button_tag_prefix}]
  init(plan) {
    P = plan;
    return new Promise((res, rej) => Java.perform(() => onMain(() => { resolve(); return newIds(); }).then(res, rej)));
  },
  // one pass now; repeatMs > 0 keeps re-tagging (configs are rebuilt on recomposition)
  start(repeatMs) {
    if (timer) { clearInterval(timer); timer = null; }
    return new Promise((res, rej) => Java.perform(() => onMain(apply).then(r => {
      if (repeatMs > 0) timer = setInterval(() => Java.perform(() => Java.scheduleOnMainThread(() => { try { apply(); } catch (e) { send({ error: String(e) }); } })), repeatMs);
      res(r);
    }, rej)));
  },
  status() { return last; },
  scan() { return new Promise((res, rej) => Java.perform(() => onMain(apply).then(res, rej))); },
  stop() { if (timer) { clearInterval(timer); timer = null; } return true; },
};
