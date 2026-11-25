// compass-dynamic agent (Frida 17 + frida-java-bridge, built with frida.Compiler).
//
// Two jobs, both app-independent (everything app-specific comes in with configure()):
//
// 1. TARGET HOOKS - proof that a target method ran. Every target of the instr.json is hooked
//    (Java.use(cls)[m].overload(..)). R8-merged lambda classes hold several functions in ONE method,
//    selected by a switch on a class-id field: then a hit only counts when this.<id_field> is one of
//    the target case's class ids. The first hit of each target is sent to Python ({type:'hit'}).
//
// 2. IDS FOR UIAUTOMATOR - Compose nodes have no resource-id. No method is hooked on the Compose
//    side (on API 37 ART that aborts the app); live objects are mutated instead (see
//    playground/dex-graph-route-frida): every live LayoutNode's cached SemanticsConfiguration gets
//    TestTag=<id> + TestTagsAsResourceId=true, so `uiautomator dump` shows <id> as resource-id.
//      screen root : cd-s-<hash(route)>     LCA of the nodes holding the screen's handler lambdas
//      path widget : <prefix>-<x>           nodes whose semantics actions reach the step's handler
//      any action  : cd-a-<kind>-<hash>     every other actionable node (click/long/input/scroll/toggle)
//    Configs are rebuilt on recomposition, so tagging runs every repeat_ms.
import Java from "frida-java-bridge";

let CFG = null;        // {runtime, hooks, screens, generic}
let R = null;          // resolved compose runtime handles
let W = [];            // current widget plan: [{prefix, matchers:[{dotted,class_id,id_field,key}]}]
let timer = null;
let last = null;
let busy = false;
const hits = {};       // hook id -> {n, first}
const hookState = {};  // hook id -> 'ok' | 'missing: ...'
let hooksDone = false;

// keys as SemanticsConfiguration.toString() prints them ("{ OnClick : AccessibilityAction(..), ...")
// (exact key names: Text nodes carry SetTextSubstitution, which is not an input)
const K = n => new RegExp('(?:\\{|,)\\s*(?:' + n + ') :');
const ACTION_RE = K('OnClick|OnLongClick|SetText|ToggleableState|InsertTextAtCursor|ScrollBy');
const KIND = [['input', K('SetText|InsertTextAtCursor')], ['toggle', K('ToggleableState')], ['click', K('OnClick')],
              ['longclick', K('OnLongClick')], ['scroll', K('ScrollBy')]];
const SKIP_CLS = /^(java\.lang\.(String|Integer|Long|Boolean|Float|Double|Class|Byte|Short|Character)|android\.graphics\.|android\.view\.|android\.content\.|kotlinx?\.coroutines\.)/;

function fieldOf(cls, name) {
  let c = cls;
  while (c !== null) {
    try { const f = c.getDeclaredField(name); f.setAccessible(true); return f; } catch (_) { c = c.getSuperclass(); }
  }
  return null;
}

// ------------------------------------------------------------------ 1. target hooks
// Never call a method through the hooked class's own wrapper (this.getClass()): the bridge then
// resolves members of that (R8-renamed) class with JNI GetFieldID, which SIGSEGVs on API 37 x86_64.
// Go through pre-resolved java.lang.Object / reflection wrappers instead.
const idFieldCache = new Map();
let OGC = null;
function classIdOf(obj, name) {
  try {
    if (OGC === null) OGC = Java.use('java.lang.Object').getClass.overload();
    const cls = OGC.call(obj);
    const k = cls.getName() + '#' + name;
    if (!idFieldCache.has(k)) idFieldCache.set(k, fieldOf(cls, name));
    const f = idFieldCache.get(k);
    return f ? f.getInt(obj) : null;
  } catch (_) { return null; }
}

// v6 (CFG.stacks): the Java stack of a target's FIRST hit (class.method per frame, innermost first): the real
// call chain, to check the static call_sequence and to see where the target was run from.
let THR = null;
function stackOf() {
  if (!CFG || !CFG.stacks) return null;
  try {
    if (THR === null) THR = Java.use('java.lang.Thread');
    const st = THR.currentThread().getStackTrace();
    const out = [];
    for (let i = 0; i < st.length && out.length < 48; i++) out.push(st[i].getClassName() + '.' + st[i].getMethodName());
    return out;
  } catch (_) { return null; }
}

function hit(h) {
  const st = hits[h.id];
  if (st === undefined) {
    hits[h.id] = { n: 1, first: Date.now() };
    send({ type: 'hit', id: h.id, t: Date.now(), stack: stackOf() });
  } else st.n++;
}

// <clinit> cannot be replaced: hook every constructor and static method of the class instead.
// The first call of any of them means the class was initialised (its <clinit> ran just before).
function installClinitProxy(h) {
  // h.proxy = constructors + static methods of the class, listed from the DEX (enumerating
  // members through the bridge this early in the start crashes in JNI CallObjectMethod)
  const C = Java.use(h.cls);
  let n = 0;
  for (const p of h.proxy || []) {
    try {
      const ov = C[p.name].overload(...p.params);
      ov.implementation = function () { if (hits[h.id] === undefined) hit(h); return ov.apply(this, arguments); };
      n++;
    } catch (_) {}
  }
  return n;
}

// call-chain probes (debug): every method of the current path's call_sequence; the first call of
// each one in this process is reported -> how far along the static chain execution got
const probeHits = {};
function installProbes() {
  for (const p of CFG.probes || []) {
    try {
      const ov = Java.use(p.cls)[p.name].overload(...p.params);
      ov.implementation = function () {
        if (probeHits[p.id] === undefined) { probeHits[p.id] = Date.now(); send({ type: 'probe', id: p.id, t: Date.now() }); }
        return ov.apply(this, arguments);
      };
      hookState['p' + p.id] = 'ok';
    } catch (e) {
      hookState['p' + p.id] = 'missing: ' + String(e).split('\n')[0].substring(0, 120);
    }
  }
}

function installHooks() {
  try { installProbes(); } catch (e) { send({ type: 'error', where: 'probes', error: String(e) }); }
  for (const h of CFG.hooks) {
    try {
      if (h.clinit) {
        const n = installClinitProxy(h);
        hookState[h.id] = n ? 'ok (clinit proxy: ' + n + ' methods)' : 'missing: no constructor/static method';
        continue;
      }
      const C = Java.use(h.cls);
      const m = C[h.name];
      if (m === undefined) { hookState[h.id] = 'missing: no method ' + h.name; continue; }
      const ov = m.overload(...h.params);
      const ids = h.case_ids && h.case_ids.length && h.id_field ? new Set(h.case_ids) : null;
      ov.implementation = function () {
        const st = hits[h.id];
        if (st === undefined || st.n < 3) {
          let ok = true;
          if (ids !== null && !h.static) ok = ids.has(classIdOf(this, h.id_field));
          if (ok) {
            if (st === undefined) {
              hits[h.id] = { n: 1, first: Date.now() };
              send({ type: 'hit', id: h.id, t: Date.now(), stack: stackOf() });
            } else st.n++;
          }
        }
        return ov.apply(this, arguments);
      };
      hookState[h.id] = 'ok';
    } catch (e) {
      hookState[h.id] = 'missing: ' + String(e).split('\n')[0].substring(0, 160);
    }
  }
  try { installNav3(); } catch (e) { send({ type: 'error', where: 'nav3', error: String(e) }); }
  hooksDone = true;
  send({ type: 'hooks', state: hookState });
}

// ------------------------------------------------------------------ 3b. Navigation 3 back stack (v8)
// Navigation 3 has no controller: the app owns its back stack, a list of route keys handed to NavDisplay. Static
// 15.0 names the method each NavDisplay host calls (`callee`) and the key class of every route. The hook keeps,
// on every recomposition, the argument that is a list whose last element is (or wraps) a known key.
const N3 = { lists: new Map(), keys: null, sys: null, ListT: null };
function n3KeyRoute(o) {
  if (o === null || o === undefined) return null;
  try {
    const cn = o.getClass().getName();
    if (N3.keys[cn] !== undefined) return [cn, N3.keys[cn]];
    // a NavEntry / decorated entry wraps its key: one field down
    if (NV_SKIP.test(cn) && !cn.startsWith('androidx.')) return null;
    nvInit();
    for (const f of nvFields(o.getClass())) {
      let v = null;
      try { v = f.get(o); } catch (_) {}
      if (v === null) continue;
      let vn = null;
      try { vn = v.getClass().getName(); } catch (_) {}
      if (vn !== null && N3.keys[vn] !== undefined) return [vn, N3.keys[vn]];
    }
  } catch (_) {}
  return null;
}
function installNav3() {
  const hs = (CFG.nav && CFG.nav.nav3) || [];
  if (!hs.length) return;
  N3.keys = (CFG.nav && CFG.nav.keys) || {};
  N3.sys = Java.use('java.lang.System'); N3.ListT = Java.use('java.util.List');
  const done = new Set();
  for (const h of hs) {
    const sig = h.cls + '.' + h.name + '(' + h.params.join(',') + ')';
    if (done.has(sig)) continue;
    done.add(sig);
    try {
      const ov = Java.use(h.cls)[h.name].overload(...h.params);
      const listIdx = h.params.map((p, i) => p === 'java.util.List' ? i : -1).filter(i => i >= 0);
      ov.implementation = function () {
        try {
          for (const i of listIdx) {
            const a = arguments[i];
            if (a === null || a === undefined) continue;
            const hh = N3.sys.identityHashCode(a);
            const known = N3.lists.get(hh);
            if (known !== undefined) { known.seen = Date.now(); break; }
            const L = Java.cast(a, N3.ListT);
            const n = L.size();
            if (n < 1 || n3KeyRoute(L.get(n - 1)) === null) continue;
            if (N3.lists.size >= 12) {                      // keep the 12 most recently seen
              let old = null;
              for (const [k, v] of N3.lists) if (old === null || v.seen < N3.lists.get(old).seen) old = k;
              N3.lists.delete(old);
            }
            N3.lists.set(hh, { list: Java.retain(L), seen: Date.now(), host: h.cls + '.' + h.name });
            break;
          }
        } catch (_) {}
        return ov.apply(this, arguments);
      };
      hookState['nav3:' + h.name] = 'ok';
    } catch (e) {
      hookState['nav3:' + h.name] = 'missing: ' + String(e).split('\n')[0].substring(0, 160);
    }
  }
}
// The live Navigation 3 back stacks: the lists seen within 2.5 s of the newest one (a NavDisplay that left the
// composition is not seen again), newest first, in the shape of nvStacks.
function nav3State() {
  if (!N3.lists.size) return [];
  let newest = 0;
  for (const v of N3.lists.values()) newest = Math.max(newest, v.seen);
  const out = [];
  const live = [...N3.lists.entries()].filter(([k, v]) => v.seen >= newest - 2500).sort((a, b) => b[1].seen - a[1].seen);
  for (const [hh, v] of live) {
    const entries = [];
    try {
      const n = v.list.size();
      for (let i = 0; i < Math.min(n, 60); i++) {
        const e = v.list.get(i);
        const kr = n3KeyRoute(e);
        let en = '?';
        try { en = e.getClass().getName(); } catch (_) {}
        entries.push(kr !== null ? { cls: en, nav: 'nav3', dest: [kr[1]] } : { cls: en, nav: 'nav3', dest: [en] });
      }
    } catch (_) { continue; }
    if (entries.length) out.push({ host: hh, cls: 'nav3:' + v.host, nav3: true, seen: v.seen,
                                   stacks: [{ depth: 0, coll: 'nav3', entries }] });
  }
  return out;
}
// Assisted entry on a Navigation 3 back stack: add the route's key object (on the main thread)
function nav3Goto(hostHash, routeCls) {
  return new Promise((resolve) => {
    nvInit();
    // nested NavDisplays each have their own list, and a key a list's entry provider does not know kills the app:
    // the list whose keys are siblings of the route key (same enclosing class, else same super class) wins,
    // then the most recently seen one
    const enc = c => c.lastIndexOf('$') > 0 ? c.substring(0, c.lastIndexOf('$')) : null;
    const sup = c => { try { const x = Java.use(c).class.getSuperclass(); return x === null ? null : x.getName(); } catch (_) { return null; } };
    const re = enc(routeCls || ''), rs = sup(routeCls || '');
    let v, best = -1;
    for (const [hh, x] of N3.lists) {
      let score = 0;
      try {
        const n = x.list.size();
        for (let i = 0; i < Math.min(n, 20); i++) {
          const c = x.list.get(i).getClass().getName();
          if (re !== null && enc(c) === re) score = Math.max(score, 2);
          else if (rs !== null && rs !== 'java.lang.Object' && sup(c) === rs) score = Math.max(score, 1);
        }
      } catch (_) { continue; }
      if (score > best || (score === best && x.seen > v.seen)) { best = score; v = x; }
    }
    if (v === undefined) { resolve({ error: 'no Navigation 3 back stack seen' }); return; }
    const [obj, how] = nvRouteObj(routeCls);
    if (obj === null) { resolve({ error: 'nav3: no instance of the route key class ' + routeCls }); return; }
    Java.scheduleOnMainThread(() => {
      try { v.list.add(obj); resolve({ ok: 'nav3 add ' + how }); }
      catch (e) { resolve({ error: 'nav3 add: ' + String(e).substring(0, 200) }); }
    });
  });
}

// ------------------------------------------------------------------ 2. tagging
const T = s => { if (CFG && CFG.debug) send({ type: 'trace', s }); };
function resolveRuntime() {
  const rt = CFG.runtime;
  T('use layout_node ' + rt.layout_node);
  const L = Java.use(rt.layout_node);
  const Lcls = L.class;
  T('fieldOf config');
  const cfgF = fieldOf(Lcls, rt.config_field);
  const parentFs = rt.parent_fields.map(n => [n, fieldOf(Lcls, n)]).filter(x => x[1]);
  T('use config_class');
  const C = Java.use(rt.config_class);
  T('overload setter');
  const setter = C[rt.set_method].overload(rt.key_class, 'java.lang.Object');
  const key = (k) => {  // static key; Field.get(null) runs <clinit> (Frida's own static read does not)
    const f = fieldOf(Java.use(k.class).class, k.field);
    return Java.cast(f.get(null), Java.use(rt.key_class));
  };
  T('keys');
  R = { L, Lcls, cfgF, parentFs, C, setter, TestTag: key(rt.test_tag), ResId: key(rt.res_id),
        TRUE: Java.use('java.lang.Boolean').TRUE.value, Mod: Java.use('java.lang.reflect.Modifier'),
        ArrayR: Java.use('java.lang.reflect.Array'), System: Java.use('java.lang.System'),
        parentF: null, parentName: null, fields: new Map(), idF: new Map(), index: null, trN: 0,
        MapT: Java.use('java.util.Map'), CollT: Java.use('java.util.Collection') };
  T('resolved');
  // matcher index: dotted class -> [{key, class_id, id_field}]
  R.index = new Map();
  CFG.screens.forEach((s, si) => s.matchers.forEach((m, mi) => addMatcher(m, `s${si}:${mi}`)));
}

function addMatcher(m, key) {
  if (!R.index.has(m.dotted)) R.index.set(m.dotted, []);
  R.index.get(m.dotted).push({ key, class_id: m.class_id, id_field: m.id_field });
}

const ihc = o => R.System.identityHashCode(o);

// Class.getDeclaredFields() called directly through the bridge SIGSEGVs in JNI GetFieldID on the
// x86_64 API 37 emulators; the same call through java.lang.reflect.Method.invoke is fine.
function declaredFields(c) {
  if (!R.gdf) { R.gdf = Java.use('java.lang.Class').class.getMethod('getDeclaredFields', []); R.FieldT = Java.use('java.lang.reflect.Field'); }
  const arr = R.gdf.invoke(c, []);
  const n = R.ArrayR.getLength(arr);
  const out = [];
  for (let i = 0; i < n; i++) out.push(Java.cast(R.ArrayR.get(arr, i), R.FieldT));
  return out;
}

function instFields(cls) {
  const name = cls.getName();
  if (R.fields.has(name)) return R.fields.get(name);
  const out = [];
  let c = cls;
  while (c !== null && !c.getName().startsWith('java.')) {
    for (const f of declaredFields(c)) {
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
  try { return f ? f.getInt(obj) : null; } catch (_) { return null; }
}

// bounded BFS over the object graph below a semantics config -> matcher keys found
function reach(root, maxDepth = (CFG && CFG.reach ? CFG.reach[0] : 7), maxVisit = (CFG && CFG.reach ? CFG.reach[1] : 400)) {
  const found = new Set();
  const seen = new Set();
  const q = [[root, 0]];
  let qi = 0;
  while (qi < q.length && seen.size < maxVisit) {
    const [o, d] = q[qi++];
    if (o === null) continue;
    const h = ihc(o);
    if (seen.has(h)) continue;
    seen.add(h);
    const cls = o.getClass();
    const cn = cls.getName();
    if (R.traceReach && d <= 5 && R.traceReach.length < 60) R.traceReach.push(d + ':' + cn + (R.idF && cn.length <= 3 ? '#' + (intField(o, cls, 'l')) : ''));
    const ms = R.index.get(cn);
    if (ms) for (const m of ms) {
      if (m.id_field === null || m.class_id === null || intField(o, cls, m.id_field) === m.class_id) found.add(m.key);
    }
    if (d >= maxDepth || SKIP_CLS.test(cn) || cn === CFG.runtime.layout_node) continue;
    // older Compose keeps semantics props in a java.util.LinkedHashMap (newer: androidx
    // ScatterMap + arrays): walk the values of java.util maps / elements of collections
    if (cn.startsWith('java.util.')) {
      try {
        let arr = null;
        if (R.MapT.class.isInstance(o)) arr = Java.cast(o, R.MapT).values().toArray();
        else if (R.CollT.class.isInstance(o)) arr = Java.cast(o, R.CollT).toArray();
        if (arr !== null) {
          // the bridge hands Object[] back as a JS array
          const items = Array.isArray(arr) || typeof arr.length === 'number' ? arr : null;
          const n = Math.min(items ? items.length : R.ArrayR.getLength(arr), 64);
          for (let i = 0; i < n; i++) q.push([items ? items[i] : R.ArrayR.get(arr, i), d + 1]);
        }
      } catch (e) { if (!R.mapErr) { R.mapErr = 1; T('map walk failed: ' + e); } }
      continue;
    }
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
  return found;
}

function liveNodes() {
  const out = [];
  Java.choose(CFG.runtime.layout_node, { onMatch(ln) { out.push(ln); }, onComplete() {} });
  return out;
}
// Newer Compose computes a node's SemanticsConfiguration lazily (only when accessibility asks):
// on a fresh start the cached field is null for every node. Then call
// the node's zero-arg getter(s) returning the config type (found by reflection, R8-safe): they
// compute and cache it.
function cfgGetters() {
  if (R.getters) return R.getters;
  R.getters = [];
  try {
    const gdm = Java.use('java.lang.Class').class.getMethod('getDeclaredMethods', []);
    const MethodT = Java.use('java.lang.reflect.Method');
    let c = R.Lcls;
    while (c !== null && !c.getName().startsWith('java.')) {
      const arr = gdm.invoke(c, []);
      for (let i = 0; i < R.ArrayR.getLength(arr); i++) {
        const m = Java.cast(R.ArrayR.get(arr, i), MethodT);
        if (R.Mod.isStatic(m.getModifiers()) || m.getParameterTypes().length !== 0) continue;
        if (m.getReturnType().getName() !== CFG.runtime.config_class) continue;
        m.setAccessible(true);
        R.getters.push(m);
      }
      c = c.getSuperclass();
    }
  } catch (e) { T('cfgGetters failed: ' + e); }
  T('config getters: ' + R.getters.map(m => m.getName()).join(','));
  return R.getters;
}
let cfgErr = 0;
const cfgOf = ln => {
  try {
    let c = R.cfgF.get(ln);
    if (c === null) {
      for (const g of cfgGetters()) {
        try { const v = g.invoke(ln, []); if (v !== null && c === null) c = R.cfgF.get(ln) || v; } catch (_) {}
      }
    }
    return c === null ? null : Java.cast(c, R.C);
  } catch (e) { if (!cfgErr++) T('cfgOf failed: ' + e); return null; }
};
function pickParentField(nodes) {
  if (R.parentF) return;
  let best = null;
  for (const [n, f] of R.parentFs) {
    let k = 0;
    for (const ln of nodes.slice(0, 200)) { try { if (f.get(ln) !== null) k++; } catch (_) {} }
    if (!best || k > best[1]) best = [f, k, n];
  }
  if (best) { R.parentF = best[0]; R.parentName = best[2]; }
}
const parentOf = ln => { if (!R.parentF) return null; const p = R.parentF.get(ln); return p === null ? null : Java.cast(p, R.L); };
function chain(ln) { const out = []; let p = ln; let g = 0; while (p !== null && g++ < 400) { out.push(p); p = parentOf(p); } return out; }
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

function fnv(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h.toString(16).padStart(8, '0').substring(0, 6);
}
function labelOf(s) {
  const m = s.match(/(?:ContentDescription|Text|EditableText) = \[([^\]]{0,60})/);
  return m ? m[1] : '';
}
const existingTag = s => { const m = s.match(/TestTag = ([^,}]{1,80})/); return m ? m[1].trim() : null; };

// one pass over the live UI
function apply() {
  if (R === null) resolveRuntime();
  // widget matchers of the current plan
  const wIndexKeys = [];
  for (const [d, arr] of R.index) R.index.set(d, arr.filter(m => !m.key.startsWith('w')));
  W.forEach((w, wi) => w.matchers.forEach((m, mi) => { const k = `w${wi}:${mi}`; addMatcher(m, k); wIndexKeys.push(k); }));

  T('choose');
  const nodes = liveNodes();
  T('nodes ' + nodes.length);
  pickParentField(nodes);
  T('parent ' + R.parentName);
  let nNull = 0, nExc = 0, nSample = 0;
  const holders = new Map();       // matcher key -> [nodes]
  const actionable = [];           // [node, cfgString]
  const actSet = new Set();
  for (const ln of nodes) {
    const c = cfgOf(ln);
    if (c === null) { nNull++; continue; }
    let s;
    try { s = c.toString(); } catch (e) { if (!nExc++) T('toString failed: ' + e); continue; }
    if (!nSample++) T('cfg sample: ' + String(s).substring(0, 160));
    if (!ACTION_RE.test(s)) continue;
    if (!R.tr) { T('first actionable ' + s.substring(0, 120)); }
    actionable.push([ln, s]);
    actSet.add(ihc(ln));
    if (CFG.debug && !R.trDone) R.traceReach = [];
    const rk = reach(c);
    if (CFG.debug && !R.trDone && R.traceReach) { T('reach visit: ' + R.traceReach.join(' ')); if (++R.trN >= 4) R.trDone = true; R.traceReach = null; }
    for (const k of rk) {
      if (!holders.has(k)) holders.set(k, []);
      holders.get(k).push(ln);
    }
  }
  T('actionable ' + actionable.length + ' (null cfg ' + nNull + ', toString errors ' + nExc + ')');
  const res = { live_nodes: nodes.length, actionable: actionable.length, parent_field: R.parentName,
                screens: [], widgets: {}, generic: [] };
  const tagged = new Set();
  // widgets
  W.forEach((w, wi) => {
    const wn = [];
    w.matchers.forEach((m, mi) => { for (const ln of holders.get(`w${wi}:${mi}`) || []) if (!wn.some(x => ihc(x) === ihc(ln))) wn.push(ln); });
    wn.forEach((ln, x) => { const c = cfgOf(ln); if (c) { tag(c, `${w.prefix}-${x}`); tagged.add(ihc(ln)); } });
    res.widgets[w.prefix] = wn.length;
  });
  // screens: score = sum over distinct hit matchers of 1/df (df = #screens with that handler)
  CFG.screens.forEach((s, si) => {
    let score = 0, uniq = 0;
    const sn = [];
    s.matchers.forEach((m, mi) => {
      const hs = holders.get(`s${si}:${mi}`);
      if (hs && hs.length) { score += 1 / (m.df || 1); if ((m.df || 1) === 1) uniq++; for (const h of hs) sn.push(h); }
    });
    if (score > 0) res.screens.push({ i: si, tag: s.tag, score: Math.round(score * 1000) / 1000, uniq, holders: sn.length, _sn: sn });
  });
  res.screens.sort((a, b) => b.score - a.score);
  const best = res.screens.length ? res.screens[0].score : 0;
  for (const sc of res.screens) {
    if (sc.uniq === 0 && sc.score < best) { delete sc._sn; continue; }
    let a = lca(sc._sn);
    while (a !== null) {
      const c = cfgOf(a);
      if (c !== null && !tagged.has(ihc(a)) && !actSet.has(ihc(a))) { tag(c, sc.tag); sc.tagged = true; break; }
      a = parentOf(a);
    }
    delete sc._sn;
  }
  // generic ids on every other actionable node
  if (CFG.generic) {
    const seenId = new Map();
    for (const [ln, s] of actionable) {
      if (tagged.has(ihc(ln))) continue;
      const own = existingTag(s);
      if (own && !own.startsWith('cd-a-')) { res.generic.push({ tag: own, kind: 'app', label: labelOf(s) }); continue; }
      const kind = (KIND.find(k => k[1].test(s)) || ['click'])[0];
      const label = labelOf(s);
      const depth = chain(ln).length;
      let id = `cd-a-${kind}-${fnv(kind + '|' + label + '|' + depth)}`;
      const n = (seenId.get(id) || 0);
      seenId.set(id, n + 1);
      if (n) id += `-${n}`;
      try { tag(cfgOf(ln), id); } catch (_) {}
      res.generic.push({ tag: id, kind, label });
    }
  }
  last = res;
  return res;
}

const onMain = fn => new Promise((res, rej) => Java.scheduleOnMainThread(() => { try { res(fn()); } catch (e) { rej(e.stack || String(e)); } }));

// Tagging runs on the main thread: on heavy pages one pass can take long enough to starve the UI
// (Neo-Store: "isn't responding" dialog). The periodic pass is therefore re-scheduled after each run
// with delay = max(repeatMs, 4 x the last pass duration), so it never takes more than ~20% of the
// main thread.
let repeatMs = 0;
let lastMs = 0;
function timedApply() {
  const t0 = Date.now();
  const r = apply();
  lastMs = Date.now() - t0;
  r.ms = lastMs;
  return r;
}
function loop() {
  timer = null;
  if (busy || repeatMs <= 0) return;
  busy = true;
  Java.perform(() => Java.scheduleOnMainThread(() => {
    try { timedApply(); } catch (e) { send({ type: 'error', where: 'apply', error: String(e).substring(0, 300) }); }
    busy = false;
    schedule();
  }));
}
function schedule() {
  if (repeatMs > 0 && timer === null) timer = setTimeout(loop, Math.max(repeatMs, 4 * lastMs));
}

// ------------------------------------------------------------------ 3. navigation state (v7)
// Which page is shown is read from the app's own NavController objects (CFG.nav.controllers: class names
// from compass-static 14, found by shape). No method is hooked: the live back stack is read by reflection.
// A back stack is a java.util.Collection under the controller whose elements carry a route string a few
// references deep (entry -> destination -> route); Python picks the collection and maps strings to routes.
let NV = null;
function nvInit() {
  if (NV !== null) return;
  NV = { Mod: Java.use('java.lang.reflect.Modifier'), ArrayR: Java.use('java.lang.reflect.Array'),
         System: Java.use('java.lang.System'), CollT: Java.use('java.util.Collection'),
         gdf: Java.use('java.lang.Class').class.getMethod('getDeclaredFields', []),
         gdm: Java.use('java.lang.Class').class.getMethod('getDeclaredMethods', []),
         FieldT: Java.use('java.lang.reflect.Field'), MethodT: Java.use('java.lang.reflect.Method'),
         ActT: Java.use('android.app.Activity'), CtxC: Java.use('android.content.Context').class,
         ViewC: Java.use('android.view.View').class, heavy: new Map(), fields: new Map(), hosts: [], at: 0 };
}
const nvH = o => NV.System.identityHashCode(o);
// Every Java object the agent touches costs one JNI global reference until the JS wrapper is collected, and an
// app dies at 51,200 of them. The walks below release each reference as soon as the object is done (nvDrop).
function nvDrop(o) { try { if (o !== null && o !== undefined && typeof o.$dispose === 'function') o.$dispose(); } catch (_) {} }
function nvDrain(q, qi) { for (; qi < q.length; qi++) if (q[qi] !== null && q[qi][1] > 0) nvDrop(q[qi][0]); }
// an Activity / Application / View: the whole app hangs below it, a walk must not enter it
function nvHeavy(cls, cn) {
  if (NV.heavy.has(cn)) return NV.heavy.get(cn);
  let v = false;
  try { v = NV.CtxC.isAssignableFrom(cls) || NV.ViewC.isAssignableFrom(cls); } catch (_) {}
  NV.heavy.set(cn, v);
  return v;
}
// the first `cap` elements of a collection (by its iterator: toArray of a large collection is too many references)
function nvElems(o, cap) {
  const out = [];
  let c = null, it = null;
  try {
    c = Java.cast(o, NV.CollT); it = c.iterator();
    while (out.length < cap && it.hasNext()) out.push(it.next());
  } catch (_) {}
  nvDrop(it); nvDrop(c);
  return out;
}
// instance reference fields of a class and its app super classes (cached); `.str[i]`: field i is a String
function nvFields(cls) {
  const name = cls.getName();
  if (NV.fields.has(name)) return NV.fields.get(name);
  const out = [], str = [];
  let c = cls;
  while (c !== null && !c.getName().startsWith('java.')) {
    const arr = NV.gdf.invoke(c, []);
    const n = NV.ArrayR.getLength(arr);
    for (let i = 0; i < n; i++) {
      const f = Java.cast(NV.ArrayR.get(arr, i), NV.FieldT);
      const ft = f.getType();
      if (NV.Mod.isStatic(f.getModifiers()) || ft.isPrimitive()) continue;
      f.setAccessible(true);
      out.push(f); str.push(ft.getName() === 'java.lang.String');
    }
    c = c.getSuperclass();
  }
  out.str = str;
  NV.fields.set(name, out);
  return out;
}
const NV_SKIP = /^(java\.|android\.|kotlinx?\.coroutines\.|dalvik\.)/;
// strings below an object, with their depth: [[depth, string], ...] shallowest first
function nvStrings(root, maxDepth, cap) {
  const out = [], seen = new Set(), q = [[root, 0]];
  let qi = 0;
  try {
    while (qi < q.length && seen.size < cap) {
      const [o, d] = q[qi]; q[qi++] = null;
      if (o === null || o === undefined) continue;
      let cls = null;
      try {
        let cn;
        try { const h = nvH(o); if (seen.has(h)) continue; seen.add(h); cls = o.getClass(); cn = cls.getName(); } catch (_) { continue; }
        if (cn === 'java.lang.String') { const v = String(o); if (v.length && v.length < 200) out.push([d, v]); continue; }
        if (d >= maxDepth || NV_SKIP.test(cn) || cls.isArray() || (d > 0 && nvHeavy(cls, cn))) continue;
        for (const f of nvFields(cls)) { let v = null; try { v = f.get(o); } catch (_) {} if (v !== null) q.push([v, d + 1]); }
      } finally { if (d > 0) nvDrop(o); nvDrop(cls); }
    }
  } finally { nvDrain(q, qi); }
  return out;
}
// The destination of a back stack entry: an object within 2 references of the entry that has a String field
// naming its navigator ("composable", "dialog", "navigation" for a graph ...; string literals survive R8).
// Its other String fields are its route (and label). null when no such object is found.
const NAV_TOKENS = new Set(['composable', 'dialog', 'navigation', 'activity', 'fragment', 'bottomSheet',
                            'BottomSheetNavigator', 'animatedComposable', 'include-dynamic']);
// Route strings of a destination object. Old navigation versions keep the route in a String field of the
// destination. Newer ones (and R8) drop that field: the route survives in the destination's internal deep link
// ("android-app://androidx.navigation/<route>", a library string literal), a few references below. Objects that
// are destinations themselves (the parent graph) are not entered.
const NAV_URI = 'android-app://androidx.navigation/';
function nvRouteStrings(dest, direct) {
  const out = direct.slice(), seen = new Set(), q = [[dest, 0]];
  let qi = 0;
  try {
    while (qi < q.length && seen.size < 140) {
      const [o, d] = q[qi]; q[qi++] = null;
      if (o === null || o === undefined) continue;
      let cls = null;
      try {
        let cn;
        try { const h = nvH(o); if (seen.has(h)) continue; seen.add(h); cls = o.getClass(); cn = cls.getName(); } catch (_) { continue; }
        if (cn === 'java.lang.String') {
          const sv = String(o);
          if (sv.startsWith(NAV_URI)) { const r = sv.substring(NAV_URI.length); if (r.length && !out.includes(r)) out.unshift(r); }
          continue;
        }
        if (d >= 5) continue;
        if (cls.isArray()) {
          if (!cls.getComponentType().isPrimitive()) { const n = Math.min(NV.ArrayR.getLength(o), 8); for (let i = 0; i < n; i++) q.push([NV.ArrayR.get(o, i), d + 1]); }
          continue;
        }
        let isColl = false; try { isColl = NV.CollT.class.isInstance(o); } catch (_) {}
        if (isColl) { for (const x of nvElems(o, 8)) q.push([x, d + 1]); continue; }
        if (NV_SKIP.test(cn) || (d > 0 && nvHeavy(cls, cn))) continue;
        const fs = nvFields(cls), kids = [];
        let other = false;
        for (let i = 0; i < fs.length; i++) {
          let v = null;
          try { v = fs[i].get(o); } catch (_) {}
          if (v === null) continue;
          kids.push(v);
          if (d > 0 && fs.str[i] && NAV_TOKENS.has(String(v))) { other = true; break; }
        }
        if (other) for (const k of kids) nvDrop(k); else for (const k of kids) q.push([k, d + 1]);
      } finally { if (d > 0) nvDrop(o); nvDrop(cls); }
    }
  } finally { nvDrain(q, qi); }
  return out;
}
function nvDest(e) {
  const seen = new Set(), q = [[e, 0]];
  let qi = 0;
  try {
    while (qi < q.length && seen.size < 160) {
      const [o, d] = q[qi]; q[qi++] = null;
      if (o === null || o === undefined) continue;
      let cls = null;
      try {
        let cn;
        try { const h = nvH(o); if (seen.has(h)) continue; seen.add(h); cls = o.getClass(); cn = cls.getName(); } catch (_) { continue; }
        if (cn === 'java.lang.String' || NV_SKIP.test(cn) || cls.isArray() || (d > 0 && nvHeavy(cls, cn))) continue;
        const fs = nvFields(cls), kids = [], strs = [];
        let tok = null;
        for (let i = 0; i < fs.length; i++) {
          let v = null;
          try { v = fs[i].get(o); } catch (_) {}
          if (v === null) continue;
          if (fs.str[i]) {
            const sv = String(v);
            nvDrop(v);
            if (NAV_TOKENS.has(sv)) tok = sv; else if (sv.length && sv.length < 200) strs.push(sv);
          } else kids.push(v);
        }
        if (d > 0 && tok !== null) { for (const k of kids) nvDrop(k); return { nav: tok, dest: nvRouteStrings(o, strs) }; }
        if (d < 2) for (const k of kids) q.push([k, d + 1]); else for (const k of kids) nvDrop(k);
      } finally { if (d > 0) nvDrop(o); nvDrop(cls); }
    }
  } finally { nvDrain(q, qi); }
  return null;
}
function nvControllers(force) {
  nvInit();
  const now = Date.now();
  if (!force && NV.hosts.length && now - NV.at < 4000) return NV.hosts;
  const list = [];
  for (const cn of (CFG.nav && CFG.nav.controllers) || []) {
    try {
      Java.choose(cn, { onMatch(h) {
        // a controller of a destroyed activity is still on the heap until the next GC: skip it
        let dead = false;
        try {
          for (const f of nvFields(h.getClass())) {
            if (f.getType().getName() !== 'android.app.Activity') continue;
            const a = f.get(h);
            if (a !== null && Java.cast(a, NV.ActT).isDestroyed()) dead = true;
          }
        } catch (_) {}
        if (!dead) list.push(Java.retain(h));
      }, onComplete() {} });
    } catch (_) {}
  }
  NV.hosts = list; NV.at = now;
  return list;
}
function nvStacks(h) {
  // every collection up to 3 references below the controller whose elements look like back stack entries
  const out = [], seen = new Set(), q = [[h, 0]];
  let qi = 0;
  try {
    while (qi < q.length && seen.size < 600) {
      const [o, d] = q[qi]; q[qi++] = null;
      if (o === null || o === undefined) continue;
      let cls = null;
      try {
        let cn;
        try { const hh = nvH(o); if (seen.has(hh)) continue; seen.add(hh); cls = o.getClass(); cn = cls.getName(); } catch (_) { continue; }
        let isColl = false;
        try { isColl = NV.CollT.class.isInstance(o); } catch (_) {}
        if (isColl) {
          if (cn.startsWith('java.util.concurrent.')) continue;      // listener lists, not a back stack
          const arr = nvElems(o, 61);
          if (arr.length >= 1 && arr.length <= 60) {
            const entries = []; let same = true;
            for (const e of arr) {
              if (e === null || e === undefined) { same = false; break; }
              let en;
              try { const ec = e.getClass(); en = ec.getName(); nvDrop(ec); } catch (_) { same = false; break; }
              if (NV_SKIP.test(en)) { same = false; break; }
              const de = nvDest(e);
              entries.push(de !== null ? { cls: en, nav: de.nav, dest: de.dest } : { cls: en, strings: nvStrings(e, 3, 200).slice(0, 16) });
            }
            if (same && entries.length && entries.some(x => x.dest || (x.strings && x.strings.length))) out.push({ depth: d, coll: cn, entries });
          }
          for (const e of arr) nvDrop(e);
          continue;
        }
        if (d >= 3 || NV_SKIP.test(cn) || cls.isArray() || (d > 0 && nvHeavy(cls, cn))) continue;
        for (const f of nvFields(cls)) { let v = null; try { v = f.get(o); } catch (_) {} if (v !== null) q.push([v, d + 1]); }
      } finally { if (d > 0) nvDrop(o); nvDrop(cls); }
    }
  } finally { nvDrain(q, qi); }
  return out;
}
// Walk controller -> graphs -> destinations. A destination is an object with a String field naming its navigator
// (see nvDest). Only graphs ("navigation") are entered: a screen destination holds its content lambda, and below
// that the whole app. Activities, Views and Contexts are never entered. cb(obj, navigator, direct strings) may
// return true to stop the walk (the object is then kept alive for the caller).
function nvWalkDests(host, cb) {
  const seen = new Set(), q = [[host, 0]];
  let qi = 0;
  try {
    while (qi < q.length && seen.size < 3000) {
      const [o, d] = q[qi]; q[qi++] = null;
      if (o === null || o === undefined) continue;
      let cls = null, keep = d === 0;
      try {
        let cn;
        try { const hh = nvH(o); if (seen.has(hh)) continue; seen.add(hh); cls = o.getClass(); cn = cls.getName(); } catch (_) { continue; }
        if (cn === 'java.lang.String') continue;
        if (cls.isArray()) {
          if (!cls.getComponentType().isPrimitive() && d < 10) { const n = Math.min(NV.ArrayR.getLength(o), 256); for (let i = 0; i < n; i++) q.push([NV.ArrayR.get(o, i), d + 1]); }
          continue;
        }
        let isColl = false; try { isColl = NV.CollT.class.isInstance(o); } catch (_) {}
        if (isColl) { if (d < 10 && !cn.startsWith('java.util.concurrent.')) for (const x of nvElems(o, 256)) q.push([x, d + 1]); continue; }
        if ((NV_SKIP.test(cn) && !cn.startsWith('android.util.Sparse')) || (d > 0 && nvHeavy(cls, cn))) continue;
        const fs = nvFields(cls), kids = [], strs = [];
        let tok = null;
        for (let i = 0; i < fs.length; i++) {
          let v = null;
          try { v = fs[i].get(o); } catch (_) {}
          if (v === null) continue;
          if (fs.str[i]) {
            const sv = String(v);
            nvDrop(v);
            if (NAV_TOKENS.has(sv)) tok = sv; else if (sv.length && sv.length < 300) strs.push(sv);
          } else kids.push(v);
        }
        let enter = d < 10;
        if (tok !== null && d > 0) {
          if (cb(o, tok, strs) === true) { keep = true; for (const k of kids) nvDrop(k); return; }
          if (tok !== 'navigation') enter = false;             // a screen: not entered
        }
        if (enter) for (const k of kids) q.push([k, d + 1]); else for (const k of kids) nvDrop(k);
      } finally { if (!keep) nvDrop(o); nvDrop(cls); }
    }
  } finally { nvDrain(q, qi); }
}
// Every destination of the live navigation graphs: [[navigator name, [route, label ...]], ...]
function navRoutes() {
  const out = [], keys = new Set();
  for (const host of nvControllers(true)) {
    nvWalkDests(host, (o, tok, strs) => {
      const rs = nvRouteStrings(o, strs);
      const k = tok + '|' + rs.join('|');
      if (!keys.has(k)) { keys.add(k); out.push([tok, rs]); }
      return false;
    });
  }
  return out;
}
function navState(force) {
  if (!CFG || !CFG.nav) return null;
  const out = nav3State();
  if (!(CFG.nav.controllers || []).length) return (CFG.nav.nav3 || []).length ? out : null;
  const hosts = nvControllers(force);
  return hosts.map(h => ({ host: nvH(h), cls: h.getClass().getName(), stacks: nvStacks(h) })).concat(out);
}
// The route object of a typed route: the singleton of the route class (`data object Home`), else a new instance
// from its plain constructor (`data class Details(id)`): references null first, then strings "1". [obj, how]
function nvRouteObj(routeCls, depth) {
  depth = depth || 0;
  let routeObj = null, routeHow = '';
  if (routeCls && depth <= 2) {
    try {
      const rc = Java.use(routeCls).class;
      const arr = NV.gdf.invoke(rc, []);
      for (let i = 0; i < NV.ArrayR.getLength(arr); i++) {
        const f = Java.cast(NV.ArrayR.get(arr, i), NV.FieldT);
        if (NV.Mod.isStatic(f.getModifiers()) && f.getType().getName() === routeCls) { f.setAccessible(true); routeObj = f.get(null); routeHow = 'singleton'; break; }
      }
      if (routeObj === null) {
        const BOX = { int: ['java.lang.Integer', 1], long: ['java.lang.Long', 1], boolean: ['java.lang.Boolean', false], float: ['java.lang.Float', 1],
                      double: ['java.lang.Double', 1], short: ['java.lang.Short', 1], byte: ['java.lang.Byte', 1] };
        // every constructor, fewest parameters first; simple parameters (primitives, java.lang.*) before others.
        // References are null first, then strings "1" and a random UUID (Kotlin rejects a null non-null parameter)
        const ctors = rc.getDeclaredConstructors(), list = [];
        for (let i = 0; i < ctors.length; i++) {
          const ps = ctors[i].getParameterTypes().map(x => x.getName());
          const simple = ps.every(x => BOX[x] !== undefined || x.startsWith('java.lang.'));
          list.push([ctors[i], ps, simple ? 0 : 1]);
        }
        list.sort((x, y) => x[2] - y[2] || x[1].length - y[1].length);
        const val = (x, full) => BOX[x] !== undefined ? Java.use(BOX[x][0]).valueOf(BOX[x][1])
          : !full ? null
          : x === 'java.lang.String' || x === 'java.lang.CharSequence' ? Java.use('java.lang.String').$new('1')
          : x === 'java.util.UUID' ? Java.use('java.util.UUID').randomUUID()
          : x === 'java.lang.Integer' ? Java.use('java.lang.Integer').valueOf(1)
          : x === 'java.lang.Long' ? Java.use('java.lang.Long').valueOf(1)
          : x === 'java.util.List' ? Java.use('java.util.ArrayList').$new()
          : x === 'java.util.Map' ? Java.use('java.util.HashMap').$new()
          : !NV_SKIP.test(x) && !x.startsWith('[') ? nvRouteObj(x, depth + 1)[0]      // an app object: built the same way
          : null;
        outer:
        for (const [ctor, ps] of list.slice(0, 6)) {
          try { ctor.setAccessible(true); } catch (_) {}
          for (const full of [false, true]) {
            try {
              routeObj = ctor.newInstance(Java.array('java.lang.Object', ps.map(x => val(x, full))));
              routeHow = 'constructor(' + ps.length + (full ? ', filled)' : ', references null)');
              break outer;
            } catch (_) { routeObj = null; }
          }
        }
      }
    } catch (_) {}
  }

  return [routeObj, routeHow];
}
// Assisted entry: go to a route through the app's own NavController, on the main thread, by reflection. R8
// keeps a different navigate variant in each app; the shapes are tried in this order:
//   1 instance navigate(String, obj..)   2 static navigate(controller, String, obj..)   3 instance navigate(Uri, obj..)
//   4 instance navigate(destination, Bundle, obj..) with the live destination object of the route
//   5 static navigate(controller, Object route, obj..) with the singleton of the route's class (type-safe routes)
function navGoto(hostHash, route, routeCls, pattern) {
  // route: the page to open (arguments already filled in); pattern: its route pattern in the live graph
  return new Promise((resolve) => {
    if (N3.lists.has(hostHash) || !((CFG.nav && CFG.nav.controllers) || []).length) { nav3Goto(hostHash, routeCls).then(resolve); return; }
    const hosts = nvControllers(true);
    const host = hosts.find(h => nvH(h) === hostHash) || hosts[0] || null;
    if (host === null) { resolve({ error: 'no controller' }); return; }
    const cands = [];
    let c = host.getClass();
    while (c !== null && !c.getName().startsWith('java.')) {
      const arr = NV.gdm.invoke(c, []);
      for (let i = 0; i < NV.ArrayR.getLength(arr); i++) {
        const m = Java.cast(NV.ArrayR.get(arr, i), NV.MethodT);
        const ps = m.getParameterTypes();
        if (m.getReturnType().getName() !== 'void' || ps.length < 1 || ps.length > 5) continue;
        const st = NV.Mod.isStatic(m.getModifiers());
        const names = ps.map(x => x.getName());
        const restObj = from => { for (let j = from; j < ps.length; j++) if (ps[j].isPrimitive()) return false; return true; };
        // a typed navigate(route, options, extras) keeps its default-argument mask after R8: (controller, Object, .., int)
        const restObjInt = from => { for (let j = from; j < ps.length; j++) if (ps[j].isPrimitive() && names[j] !== 'int') return false; return true; };
        if (!st && names[0] === 'java.lang.String' && ps.length <= 3 && restObj(1)) cands.push([1, m, 'string']);
        else if (st && ps.length >= 2 && ps.length <= 4 && ps[0].isInstance(host) && names[1] === 'java.lang.String' && restObj(2)) cands.push([2, m, 'static-string']);
        else if (!st && names[0] === 'android.net.Uri' && ps.length <= 3 && restObj(1)) cands.push([3, m, 'uri']);
        else if (!st && ps.length >= 2 && ps.length <= 4 && names[1] === 'android.os.Bundle' && !NV_SKIP.test(names[0]) && restObj(2)) cands.push([4, m, 'dest']);
        else if (st && routeCls && ps.length >= 2 && ps.length <= 5 && ps[0].isInstance(host) && names[1] === 'java.lang.Object' && restObjInt(2)) cands.push([5, m, 'static-object']);
      }
      c = c.getSuperclass();
    }
    cands.sort((a, b) => a[0] - b[0] || b[1].getParameterTypes().length - a[1].getParameterTypes().length);
    if (!cands.length) { resolve({ error: 'no usable navigate method' }); return; }
    // the live destination object of the route (shape 4): an instance of the method's first parameter type,
    // found below the controller, whose own strings include the route
    const destFor = (T) => {
      let hit = null;
      nvWalkDests(host, (o, tok, strs) => {
        if (!T.isInstance(o)) return false;
        const rs = nvRouteStrings(o, strs);
        if (rs.includes(route) || rs.includes(pattern)) { hit = o; return true; }
        return false;
      });
      return hit;
    };
    let routeObj = null, routeHow = '';
    if (routeCls && cands.some(x => x[2] === 'static-object')) [routeObj, routeHow] = nvRouteObj(routeCls);
    const filled = route.replace(/\{[^}]*\}/g, '1');
    pattern = pattern || route;
    Java.scheduleOnMainThread(() => {
      const tried = [];
      for (const [rank, m, shape] of cands) {
        try {
          m.setAccessible(true);
          const n = m.getParameterTypes().length;
          let args;
          if (shape === 'string') args = [Java.use('java.lang.String').$new(filled)].concat(Array(n - 1).fill(null));
          else if (shape === 'static-string') args = [host, Java.use('java.lang.String').$new(filled)].concat(Array(n - 2).fill(null));
          else if (shape === 'uri') args = [Java.use('android.net.Uri').parse('android-app://androidx.navigation/' + filled)].concat(Array(n - 1).fill(null));
          else if (shape === 'static-object') {
            if (routeObj === null) { tried.push('static-object: no instance of the route class'); continue; }
            args = [host, routeObj].concat(m.getParameterTypes().slice(2).map(x => x.isPrimitive() ? Java.use('java.lang.Integer').valueOf(0) : null));
          }
          else { const dobj = destFor(m.getParameterTypes()[0]); if (dobj === null) { tried.push('dest: no live destination for the route'); continue; } args = [dobj].concat(Array(n - 1).fill(null)); }
          m.invoke(shape.startsWith('static') ? null : host, Java.array('java.lang.Object', args));
          resolve({ ok: shape + ' ' + m.getName() + '/' + n + (shape === 'static-object' ? ' ' + routeHow : ''), tried }); return;
        } catch (e) { tried.push(shape + ' ' + m.getName() + ': ' + String(e).substring(0, 160)); }
      }
      resolve({ error: 'all candidates failed', tried });
    });
  });
}

rpc.exports = {
  navstate(force) {
    return new Promise((res) => Java.perform(() => { try { res(navState(!!force)); } catch (e) { res({ error: String(e.stack || e).substring(0, 400) }); } }));
  },
  navroutes() {
    return new Promise((res) => Java.perform(() => { try { nvInit(); res(navRoutes()); } catch (e) { res({ error: String(e.stack || e).substring(0, 400) }); } }));
  },
  navgoto(hostHash, route, routeCls, pattern) {
    return new Promise((res) => Java.perform(() => { try { nvInit(); navGoto(hostHash, route, routeCls || null, pattern || null).then(res, e => res({ error: String(e).substring(0, 300) })); } catch (e) { res({ error: String(e.stack || e).substring(0, 300) }); } }));
  },
  // called right after spawn, before resume: hooks go in as soon as the app's class loader exists
  configure(cfg) {
    CFG = cfg;
    Java.perform(() => { try { installHooks(); } catch (e) { send({ type: 'error', where: 'hooks', error: String(e) }); } });
    return true;
  },
  hooksReady() { return hooksDone ? hookState : null; },
  hits() { return hits; },
  resetHits() { for (const k of Object.keys(hits)) delete hits[k]; return true; },
  // tagging: start the periodic pass (needs the UI: call after the first frame)
  start(ms) {
    if (timer) { clearTimeout(timer); timer = null; }
    if (!CFG.runtime || CFG.runtime.error) return { error: 'no frida_runtime' };
    repeatMs = ms;
    return new Promise((res, rej) => Java.perform(() => onMain(timedApply).then(r => {
      schedule();
      res(r);
    }, rej)));
  },
  setWidgets(ws) { W = ws; return true; },
  scan() {
    if (!CFG.runtime || CFG.runtime.error) return null;
    return new Promise((res, rej) => Java.perform(() => onMain(timedApply).then(res, rej)));
  },
  status() { return last; },
  stop() { repeatMs = 0; if (timer) { clearTimeout(timer); timer = null; } return true; },
};
