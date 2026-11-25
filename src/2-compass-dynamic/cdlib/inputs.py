"""compass-static v8 outputs -> one App job.

v8 instr layout (normalised file, see guide.md section A):
  tool_version, package, counts
  screens[route]        screen_id, component, handlers (+opens on the shell), fingerprint, layout,
                        root_layout, inbound, launch_chain
  triggers[Tid]         screen, kind, gesture, runs_when, match, text, candidates, component_id, entry
  trigger_index         route -> Tid -> [targets]
  targets[target]       {paths: [path, ...]} in rank order; a path = rank, dyn_cost, screen, trigger_id,
                        actions (actions[0] = launch, actions[-1] = the trigger), blockers, call_sequence,
                        path_type, origin, length, target_case, guide_summary, ...
On load every matcher is normalised (dotted always present, id_field always the short field name),
the actions of a path are grouped into page steps, and each path gets a stable name path_<i>."""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from loguru import logger

ROOT = Path(__file__).resolve().parents[3]                 # repo root
STATIC_ROOT = ROOT / "out" / "1-compass-static"
# CD_STATIC_VERSION: the compass-static output version whose groups run-group / campaign read (run-app
# takes any vN file); CD_DYN_VERSION: this tool's output version (v2 = runs on v8/v9 seeds, v3 = v11)
STATIC_OUT = STATIC_ROOT / os.environ.get("CD_STATIC_VERSION", "v8")
DYN_VERSION = os.environ.get("CD_DYN_VERSION", "v2")
DYN_ROOT = ROOT / "out" / "2-compass-dynamic" / DYN_VERSION
DYN_OUT = DYN_ROOT                                         # set_tag("test1") -> DYN_ROOT / "test1"
PLAIN_ROOT = DYN_ROOT
LLM_ROOT = ROOT / "out" / "2-compass-dynamic-llm" / DYN_VERSION  # runs with the LLM guide (--llm), same layout


def use_llm_root(on: bool = True):
    """--llm runs write to out/2-compass-dynamic-llm/v2/<tag>/... (call before set_tag)."""
    global DYN_ROOT, DYN_OUT
    DYN_ROOT = LLM_ROOT if on else PLAIN_ROOT
    DYN_OUT = DYN_ROOT


def root_of(tag: str) -> tuple:
    """'llm:final' -> (LLM_ROOT, 'final'); 'final' -> (DYN_ROOT, 'final')."""
    if tag.startswith("llm:"):
        return LLM_ROOT, tag[4:]
    return DYN_ROOT, tag


def set_tag(tag: str | None):
    """Each campaign pass writes to its own folder (v2/<tag>/<set>/<mode>/<pkg>/<stem>), so earlier
    passes are kept."""
    global DYN_OUT
    DYN_OUT = DYN_ROOT / tag if tag else DYN_ROOT
APKS = ROOT / "temp" / "apks"
TARGETS = ROOT / "temp" / "target"
INSTR_MAJOR = ("8.", "9.", "10.", "11.", "12.", "13.", "14.", "15.", "16.")                               # v9: + top-level components / transitions / strings
SHELL = "<app-shell>"
ACTIVITY = "<activity:"            # static 13: the content of an activity other than the launcher (`<activity:Name>`)


def is_shell(route: str | None) -> bool:
    return route == SHELL or (route or "").startswith(ACTIVITY)


def activity_of(route: str | None) -> str | None:
    return route[len(ACTIVITY):-1] if (route or "").startswith(ACTIVITY) else None


def env_on(name: str, default: bool = True) -> bool:
    """v6 switches (inherited by the campaign's run-app subprocesses): CD_EXPLORE, CD_FIXTURES, CD_STACKS."""
    return os.environ.get(name, "1" if default else "0").strip().lower() not in ("0", "", "no", "false", "off")
ENTRY = "<entry-point>"

PRIM = {"I": "int", "Z": "boolean", "B": "byte", "S": "short", "C": "char", "J": "long", "F": "float", "D": "double", "V": "void"}
SIG_RE = re.compile(r"^(L[^;]+;)->([^(]+)\(([^)]*)\)(.+)$")


def split_params(body: str) -> list[str]:
    out, i = [], 0
    while i < len(body):
        j = i
        while body[j] == "[":
            j += 1
        if body[j] == "L":
            j = body.index(";", j)
        out.append(body[i:j + 1])
        i = j + 1
    return out


def nav_cfg(app) -> dict:
    """v7 / v8: what the agent needs to read the live back stack (static 14 / 15 `nav_runtime`): the NavController
    classes, and for Navigation 3 the method each NavDisplay host calls (as a Frida overload) and the route of
    every key class."""
    nr = (app.summary.get("nav_runtime") or {}) if app.summary else {}
    nav3 = []
    for h in nr.get("navigation3_hosts") or []:
        c = h.get("callee") or {}
        if not c.get("cls") or not c.get("params"):
            continue
        try:
            ps = [java_type(t) for t in split_params(c["params"][0].strip("()"))]
        except Exception:
            continue
        nav3.append({"cls": c["cls"], "name": c["name"], "params": ps})
    return {"controllers": nr.get("controllers") or [], "nav3": nav3,
            "keys": nr.get("route_keys") or {} if nav3 else {}}


def java_type(t: str) -> str:
    """smali type -> the name Frida's overload() wants."""
    if t.startswith("["):
        return t.replace("/", ".")                         # '[I', '[Ljava.lang.String;'
    if t.startswith("L"):
        return t[1:-1].replace("/", ".")
    return PRIM[t]


def dotted(cls: str) -> str:
    return cls[1:-1].replace("/", ".")


def short_hash(s: str, n: int = 8) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:n]


@dataclass
class App:
    set: str             # real | groundtruth/R8Full | groundtruth/noR8
    mode: str            # fair | inapp | random
    pkg: str
    stem: str
    instr_path: Path
    summary_path: Path
    apk: Path
    mapping: Path | None
    instr: dict = field(default_factory=dict, repr=False)       # the raw v8 document (untouched)
    summary: dict = field(default_factory=dict, repr=False)
    screens: dict = field(default_factory=dict, repr=False)     # route -> screen (normalised matchers)
    triggers: dict = field(default_factory=dict, repr=False)    # Tid -> trigger (normalised)
    components: dict = field(default_factory=dict, repr=False)  # component_id -> layout record (+ "screen")
    paths: dict = field(default_factory=dict, repr=False)       # target -> {path_<i>: normalised path}

    @property
    def out_dir(self) -> Path:
        return globals()["DYN_OUT"] / self.set / self.mode / self.pkg / self.stem

    @property
    def label(self) -> str:
        return f"{self.set}/{self.mode}/{self.pkg}"


def resolve_apk(set_: str, pkg: str, stem: str, summary: dict) -> tuple[Path, Path | None]:
    if set_ == "groundtruth/R8Full":
        d = APKS / pkg / "release-R8full"
        m = d / f"{stem}-mapping.txt"
        return d / f"{stem}.apk", (m if m.exists() else None)
    if set_ == "groundtruth/noR8":
        return APKS / pkg / "release-noR8" / f"{stem}.apk", None
    p = TARGETS / f"{stem}.apk"
    if not p.exists() and summary.get("apk"):
        p = Path(summary["apk"])
    return p, None


# ------------------------------------------------------------------ v8 normalisation
def norm_match(m: dict) -> dict:
    """One matcher format: {class, dotted, class_id, id_field(short)}. v8 mixes `s` and `Lcls;->s`
    for id_field and leaves out `dotted` on layout / some action matchers."""
    cls = m.get("class") or ""
    idf = m.get("id_field")
    out = {"class": cls, "dotted": m.get("dotted") or (cls[1:-1].replace("/", ".") if cls.startswith("L") else cls),
           "class_id": m.get("class_id"), "id_field": idf.split("->")[-1] if idf else None}
    if out["class_id"] is None or out["id_field"] is None:      # no switch: any instance of the class
        out["class_id"] = out["id_field"] = None
    if m.get("opens"):
        out["opens"] = m["opens"]
    return out


def norm_matches(ms) -> list[dict]:
    return [norm_match(m) for m in ms or [] if m and m.get("class")]


def split_text(t) -> list[str]:
    """layout/fingerprint text may be one joined string ("title | subtitle"); triggers give a string."""
    if not t:
        return []
    items = t if isinstance(t, list) else [t]
    out = []
    for x in items:
        out += [s.strip() for s in str(x).split(" | ") if s.strip()]
    return out


def page_steps(actions: list[dict]) -> list[dict]:
    """actions[1:] grouped into page steps: consecutive actions on the same screen. (`step` is a
    screen-step index shared by several actions, so the list order decides, not `step`.)"""
    steps: list[dict] = []
    for a in actions[1:]:
        if not steps or steps[-1]["screen"] != a["screen"]:
            steps.append({"screen": a["screen"], "actions": []})
        steps[-1]["actions"].append(a)
    return steps


LABEL_SOURCES = ("literal", "string-resource", "content-description", "test-tag")


def v9_component(cid: str, c: dict) -> dict:
    """A v9 component record in the v8 layout-record shape the executor uses: normalised `match`,
    and its static label as `text` when the label is fixed (not app data)."""
    r = dict(c, component_id=cid, match=norm_matches(c.get("match")))
    if not r.get("text") and c.get("label") and str(c.get("label_source") or "").startswith(LABEL_SOURCES):
        r["text"] = c["label"]
    return r


def expand_transitions(doc: dict, acts: list[dict]) -> list[dict]:
    """v9 path actions: each {"step", "screen", "transition_id"} becomes the transition's `touch`
    actions (guard enablers, scroll_to, then the navigating click / swipe, each with its
    component_id). The navigating action gets purpose "open <to>" (as v8 hop actions had); an `auto`
    hop without a component becomes one `wait`. Same expansion as cslib.instr_norm.path_recipe."""
    out = []
    for a in acts:
        tid = a.get("transition_id")
        if not tid:
            out.append(a)
            continue
        tr = (doc.get("transitions") or {}).get(tid) or {}
        touch = [t for t in tr.get("touch") or [] if t.get("component_id") or not tr.get("auto")]
        if tr.get("auto") and not touch:
            out.append({"step": a["step"], "screen": a["screen"], "action": "wait", "gesture": "wait",
                        "purpose": f"open {tr.get('to')}", "transition_id": tid, "why": tr.get("why")})
            continue
        nav_i = max((i for i, t in enumerate(touch) if not is_guard_action(t)), default=len(touch) - 1)
        for i, t in enumerate(touch):
            comp = (doc.get("components") or {}).get(t.get("component_id")) or {}
            x = {**t, "step": a["step"], "screen": a["screen"], "transition_id": tid}
            if not x.get("match") and comp.get("match"):
                x["match"] = comp["match"]
            if i == nav_i and not str(x.get("purpose") or "").startswith("open "):
                x["purpose"] = f"open {tr.get('to')}"
            out.append(x)
    return out


def normalise(doc: dict) -> tuple[dict, dict, dict, dict]:
    screens, components = {}, {}
    v9 = isinstance(doc.get("components"), dict)
    if v9:
        components = {cid: v9_component(cid, c) for cid, c in doc["components"].items()}
    for route, s in (doc.get("screens") or {}).items():
        s2 = dict(s)
        s2["handlers"] = norm_matches(s.get("handlers"))
        lay = []
        for rec in s.get("layout") or []:
            if isinstance(rec, str):                       # v9: layout = component ids
                if rec in components:
                    lay.append(dict(components[rec], screen=route))
                continue
            r2 = dict(rec, match=norm_matches(rec.get("match")), screen=route)
            lay.append(r2)
            if r2.get("component_id"):
                components[r2["component_id"]] = r2
        s2["layout"] = lay
        screens[route] = s2
    triggers = {tid: dict(t, match=norm_matches(t.get("match"))) for tid, t in (doc.get("triggers") or {}).items()}
    paths: dict[str, dict] = {}
    for target, entry in (doc.get("targets") or {}).items():
        ps = {}
        for i, p in enumerate((entry or {}).get("paths") or []):
            acts = expand_transitions(doc, p.get("actions") or []) if v9 else p.get("actions") or []
            acts = [dict(a, match=norm_matches(a.get("match"))) for a in acts]
            p2 = dict(p, actions=acts, _index=i, _name=f"path_{i}")
            p2["_trigger"] = triggers.get(p.get("trigger_id")) or {}
            if acts:
                p2["_launch"] = acts[0]
                p2["_steps"] = page_steps(acts)
            else:
                p2["_launch"], p2["_steps"] = None, []
            ps[p2["_name"]] = p2
        paths[target] = ps
    return screens, triggers, components, paths


def load_app(instr_path: Path) -> App:
    instr_path = instr_path.resolve()
    rel = instr_path.relative_to(STATIC_ROOT)
    parts = rel.parts[1:]                                  # v<N>/<set...>/<mode>/<pkg>/<stem>/<file>
    stem, pkg, mode = parts[-2], parts[-3], parts[-4]
    set_ = "/".join(parts[:-4])
    doc = json.loads(instr_path.read_text())
    ver = str(doc.get("tool_version") or "")
    if not ver.startswith(INSTR_MAJOR) or "targets" not in doc or "screens" not in doc:
        raise ValueError(f"{rel}: instr tool_version {ver!r} is not one of {INSTR_MAJOR} (compass-dynamic v2 reads the v8 / v9 layout)")
    summary_path = instr_path.with_name(f"{stem}-summary.json")
    summary = json.loads(summary_path.read_text())
    apk, mapping = resolve_apk(set_, pkg, stem, summary)
    if not apk.exists():
        raise FileNotFoundError(f"APK for {rel} not found: {apk}")
    if doc.get("package") and doc["package"] != (summary.get("package") or doc["package"]):
        logger.warning(f"{rel}: instr package {doc['package']} != summary package {summary.get('package')}")
    screens, triggers, components, paths = normalise(doc)
    return App(set_, mode, doc.get("package") or summary.get("package") or pkg, stem, instr_path, summary_path, apk,
               mapping, doc, summary, screens, triggers, components, paths)


def group_apps(set_: str, mode: str) -> list[Path]:
    d = STATIC_OUT / set_ / mode
    return sorted(d.glob("*/*/*-instr.json"))


# ------------------------------------------------------------------ hook spec
def _dispatch_fields(apk: Path, wanted: dict[str, set[str]], proxy_classes: set[str] = frozenset()) -> dict[str, dict]:
    """For each wanted method sig: exists?, static?, and the R8 class-id switch field if the method
    starts with `iget vX, p0, <own class>-><f>:I` followed by a switch on vX (R8 class merging)."""
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    info: dict[str, dict] = {}
    a = APK(str(apk))
    for raw in a.get_all_dex():
        d = DEX(raw)
        for c in d.get_classes():
            cn = c.get_name()
            if cn in proxy_classes:      # <clinit> proxy: every constructor + static method
                px = []
                for em in c.get_methods():
                    n, desc = em.get_name(), em.get_descriptor().replace(" ", "")
                    if n == "<clinit>" or not (n == "<init>" or em.get_access_flags() & 0x8):
                        continue
                    px.append({"name": "$init" if n == "<init>" else n,
                               "params": [java_type(p) for p in split_params(desc[1:desc.index(")")])]})
                info.setdefault(f"{cn}-><clinit>()V", {})["proxy"] = px[:40]
            if cn not in wanted:
                continue
            for em in c.get_methods():
                sig = f"{cn}->{em.get_name()}{em.get_descriptor().replace(' ', '')}"
                if sig not in wanted[cn]:
                    continue
                rec = {"exists": True, "static": bool(em.get_access_flags() & 0x8), "id_field": None}
                code = em.get_code()
                if code:
                    reg = fld = None
                    for k, ins in enumerate(code.get_bc().get_instructions()):
                        if k > 40:
                            break
                        op, out = ins.get_name(), ins.get_output()
                        if op.startswith("iget") and f"{cn}->" in out and re.search(r" [IBS]$", out.strip()):
                            reg = out.split(",")[0].strip()
                            fld = re.search(r"->([^ ]+) ", out.strip() + " ").group(1)
                        elif fld and op in ("packed-switch", "sparse-switch") and out.split(",")[0].strip() == reg:
                            rec["id_field"] = fld
                            break
                info[sig] = {**info.get(sig, {}), **rec}
    return info


HOOK_SPEC_VERSION = 4          # bump when the spec format / rules change (invalidates caches)


def hook_specs(app: App, cache: Path | None = None) -> list[dict]:
    if cache and cache.exists():
        data = json.loads(cache.read_text())
        if isinstance(data, dict) and data.get("version") == HOOK_SPEC_VERSION:
            return data["specs"]
    targets = [t for t, ps in app.paths.items() if ps]
    wanted: dict[str, set[str]] = {}
    for t in targets:
        m = SIG_RE.match(t)
        if m:
            wanted.setdefault(m.group(1), set()).add(t)
    proxy_classes = {SIG_RE.match(t).group(1) for t in targets if SIG_RE.match(t) and "-><clinit>(" in t}
    info = _dispatch_fields(app.apk, wanted, proxy_classes)
    specs = []
    for i, t in enumerate(app.paths):
        m = SIG_RE.match(t)
        spec = {"id": i, "target": t, "cls": None, "name": None, "params": [], "static": False, "clinit": False, "proxy": None,
                "id_field": None, "case_ids": None, "with_paths": bool(app.paths[t]), "hookable": False, "why": None}
        if not m:
            spec["why"] = "unparsable signature"
            specs.append(spec)
            continue
        cls, name, params, _ret = m.groups()
        spec.update(cls=dotted(cls), name="$init" if name == "<init>" else name,
                    params=[java_type(p) for p in split_params(params)])
        inf = info.get(t)
        if name == "<clinit>":
            # proxy: first call of any constructor / static method of the class (agent)
            px = (info.get(t) or {}).get("proxy") or []
            spec.update(clinit=True, proxy=px, hookable=spec["with_paths"] and bool(px),
                        why="clinit-proxy" if px else "static initializer, class has no constructor/static method to proxy")
        elif spec["with_paths"] and not inf:
            spec["why"] = "method not found in the DEX"
        elif inf:
            spec.update(static=inf["static"], id_field=inf["id_field"], hookable=True)
        # class ids of the target's switch case: every path agrees (one target = one case)
        # v8: target_case is {} when there is no class-id switch (= no filter)
        cases = {tuple((p.get("target_case") or {}).get("class_ids") or ()) for p in app.paths[t].values()}
        cases.discard(())
        if spec["id_field"] and cases:
            spec["case_ids"] = sorted({c for cs in cases for c in cs})
        specs.append(spec)
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"version": HOOK_SPEC_VERSION, "specs": specs}, indent=1))
    n = sum(s["hookable"] for s in specs if s["with_paths"])
    logger.info(f"hook spec: {n}/{sum(s['with_paths'] for s in specs)} targets with paths hookable "
                f"({sum(1 for s in specs if s['case_ids'])} on an R8 class-id case)")
    return specs


# ------------------------------------------------------------------ screens (for screen tags)
def screen_tag(route: str, screen_id: str | None = None) -> str:
    return f"cd-s-{screen_id[1:].lower()}" if screen_id and len(screen_id) > 4 else f"cd-s-{short_hash(route)}"


def screen_catalog(app: App) -> list[dict]:
    """Every screen of instr.screens with its handler lambdas (identity for the agent). df = in how
    many screens a handler occurs: a handler only one screen has decides the page. The app shell
    is included (its handlers are the tab / drawer lambdas); <entry-point> and `?` pseudo routes are not."""
    df: dict[tuple, int] = {}
    keep = {r: s for r, s in app.screens.items() if r != ENTRY and not r.startswith("?")}
    for s in keep.values():
        for k in {(h["dotted"], h["class_id"], h["id_field"]) for h in s["handlers"]}:
            df[k] = df.get(k, 0) + 1
    out = []
    for route in sorted(keep):
        s = keep[route]
        seen, ms = set(), []
        for h in s["handlers"]:
            k = (h["dotted"], h["class_id"], h["id_field"])
            if k not in seen:
                seen.add(k)
                ms.append({"dotted": k[0], "class_id": k[1], "id_field": k[2], "df": df[k]})
        out.append({"route": route, "tag": screen_tag(route, s.get("screen_id")), "matchers": ms,
                    "texts": split_text((s.get("fingerprint") or {}).get("texts"))})
    return out


# ------------------------------------------------------------------ UI scope (compose paths only)
UI_PATH_TYPES = ("screen", "app-shell")


def is_ui_path(p: dict) -> bool:
    """A path whose chain goes through a Compose component: a screen (nav destination) or the
    app shell (composed outside every destination)."""
    return p.get("path_type") in UI_PATH_TYPES and bool(p.get("_steps"))


def ui_paths(paths: dict) -> dict:
    return {k: p for k, p in paths.items() if is_ui_path(p)}


def ui_targets(app: App) -> list[int]:
    return [i for i, (t, ps) in enumerate(app.paths.items()) if ui_paths(ps)]


def trigger_kind(p: dict) -> str | None:
    t = p.get("_trigger") or {}
    if t.get("kind") == "entry-point":
        return "entry:" + str((t.get("entry") or {}).get("kind"))
    return t.get("kind")


# ------------------------------------------------------------------ widgets of an action
def alternatives(app: App, a: dict) -> list[dict]:
    """The ways to find the widget an action needs, best first:
      1. the action's own match (+ its text, + the text/ordinal of its layout component)
      2. each `candidates` component (handler known, widget not resolved by static): its match/text
    -> [{"matchers", "texts", "ordinal", "via"}]"""
    out = []
    comp = app.components.get(a.get("component_id") or "")
    texts = split_text(a.get("text")) + (split_text(comp.get("text")) if comp else [])
    if a.get("match"):
        out.append({"matchers": a["match"], "texts": list(dict.fromkeys(texts)),
                    "ordinal": comp.get("ordinal") if comp else None, "via": "match"})
    elif comp and comp.get("match"):
        out.append({"matchers": comp["match"], "texts": list(dict.fromkeys(texts)), "ordinal": comp.get("ordinal"),
                    "via": "component"})
    for cid in a.get("candidates") or []:
        c = app.components.get(cid)
        if c and c.get("match"):
            out.append({"matchers": c["match"], "texts": split_text(c.get("text")), "ordinal": c.get("ordinal"),
                        "via": f"candidate {cid}"})
    if not out and texts:
        out.append({"matchers": [], "texts": texts, "ordinal": None, "via": "text"})
    return out


def is_guard_action(a: dict) -> bool:
    return bool(a.get("blocker_set_id")) or str(a.get("purpose") or "").startswith("satisfy guard")


def is_open_action(a: dict) -> bool:
    return str(a.get("purpose") or "").startswith("open ")


# ------------------------------------------------------------------ call-chain probes
def chain_sigs(path: dict) -> list[str]:
    """call_sequence as plain method signatures (index 0 = target, last = outermost caller)."""
    return [u.split("@")[0] if re.search(r"@\d+-\d+$", u) else u for u in path.get("call_sequence") or []]


def chain_depth(path: dict, hit_sigs) -> dict | None:
    """How far along the path's static call chain execution got, from the probe hits (by signature)."""
    seq = chain_sigs(path)
    if not seq:
        return None
    hit = set(hit_sigs)
    deepest = next((k for k, s in enumerate(seq) if s in hit), None)
    return {"length": len(seq), "deepest_hit_index": deepest, "deepest_hit": seq[deepest] if deepest is not None else None,
            "first_not_hit": seq[deepest - 1] if deepest else None}


def gate_units(path: dict) -> list[str]:
    """static 13 `gates`: the first unit behind each UI gate of the chain (outermost first)."""
    return [g["unit"] for g in path.get("gates") or [] if g.get("unit")]


def _frame(sig: str) -> str | None:
    m = SIG_RE.match(sig.split("@")[0] if re.search(r"@\d+-\d+$", sig) else sig)
    return f"{dotted(m.group(1))}.{m.group(2)}" if m else None


def chain_check(paths: dict, stack: list[str]) -> dict:
    """v6: a target's static call chains against the Java stack of its first hit (frames `class.method`).
    caller_in_stack: the unit that calls the target in some static path is a real frame; best_fraction: the
    largest share of one path's units found in the stack (a chain through a coroutine / handler / callback
    only shows its last synchronous part, so a low share is not a wrong chain by itself)."""
    frames = set(stack or [])
    best, caller, by = 0.0, False, None
    for name, p in paths.items():
        seq = [f for f in (_frame(u) for u in (p.get("call_sequence") or [])[1:]) if f]
        if not seq:
            continue
        frac = sum(1 for f in seq if f in frames) / len(seq)
        caller = caller or seq[0] in frames
        if frac > best:
            best, by = frac, name
    return {"caller_in_stack": caller, "best_fraction": round(best, 2), "best_path": by, "frames": len(stack or [])}


def probe_specs(path: dict, skip: set[str], limit: int = 30, gates_first: bool = False) -> list[dict]:
    """Every method of the path's call_sequence (target first) -> hook spec. id = the method
    signature (so the probes of several paths can be installed at once, de-duplicated).
    <clinit>, the targets and duplicates are skipped. gates_first (v6): the units behind the chain's UI
    gates come first, so a small probe budget still tells which gate was passed."""
    out, seen = [], set(skip)
    order = list(enumerate(path.get("call_sequence") or []))
    if gates_first and path.get("gates"):
        gu = set(gate_units(path))
        order = [x for x in order if x[1] in gu] + [x for x in order if x[1] not in gu]
    for k, unit in order:
        sig = unit.split("@")[0] if re.search(r"@\d+-\d+$", unit) else unit
        if sig in seen or "-><clinit>(" in sig:
            continue
        seen.add(sig)
        m = SIG_RE.match(sig)
        if not m:
            continue
        cls, name, params, _ = m.groups()
        out.append({"id": sig, "k": k, "sig": sig, "cls": dotted(cls), "name": "$init" if name == "<init>" else name,
                    "params": [java_type(x) for x in split_params(params)]})
        if len(out) >= limit:
            break
    return out


# ------------------------------------------------------------------ static page graph
EDGE_COST = {"widget": 1.0, "shell": 1.0, "back": 1.5, "auto": 1.0, "deep-link": 2.5, "route": 3.0}


def _adb_shell(cmd: str) -> str:
    """'adb shell X' -> 'X'; placeholder VALUE -> 1 (best effort for deep-link extras)."""
    c = re.sub(r"^\s*adb\s+(-s\s+\S+\s+)?shell\s+", "", cmd.strip())
    c = re.sub(r"^monkey\s+-p", "monkey --pct-syskeys 0 -p", c)       # monkey aborts on AVDs without hardware keys
    return re.sub(r"\bVALUE\b", "1", c)


def static_nav_edges(app: App) -> dict[str, list[dict]]:
    """Page graph: page A -> [{to, kind, alts, gesture, texts, n, adb, assumed}]
      widget     from every path: the action that leaves page A for the next page (its match,
                 candidates, text); gesture wait = the page moves on by itself (kind auto)
      shell      instr.screens[<app-shell>].handlers[].opens: the tab / drawer lambda that opens B
      back       summary.page_graph back edges (press back)
      deep-link  summary.page_graph / launch_chain deep-link edges with an adb command ('*' = any page)
      route      summary.page_graph widget edges without a matcher + navigation.graph (explore)"""
    edges: dict[str, dict[str, dict]] = {}

    def add(frm, to, kind, alts=None, gesture=None, texts=None, adb=None, assumed=False):
        if not frm or not to or frm == to:
            return
        key = f"{to}|{kind}|" + json.dumps([x["matchers"] for x in alts or []] or adb or "", sort_keys=True)
        e = edges.setdefault(frm, {}).setdefault(key, {"to": to, "kind": kind, "alts": alts or [], "gesture": gesture,
                                                       "texts": texts or [], "adb": adb, "assumed": assumed, "n": 0})
        e["n"] += 1

    for ps in app.paths.values():
        for p in ps.values():
            steps = p.get("_steps") or []
            for k in range(len(steps) - 1):
                acts = steps[k]["actions"]
                a = next((x for x in reversed(acts) if is_open_action(x)), acts[-1])
                alts = alternatives(app, a)
                kind = "auto" if a.get("gesture") == "wait" else "widget"
                add(steps[k]["screen"], steps[k + 1]["screen"], kind, alts, a.get("gesture"),
                    [t for x in alts for t in x["texts"]])
    # v9: every transition is a hop with its own component(s) (also those of paths not run)
    for tid, tr in (app.instr.get("transitions") or {}).items():
        acts = expand_transitions(app.instr, [{"step": 0, "screen": tr.get("from"), "transition_id": tid}])
        acts = [dict(x, match=norm_matches(x.get("match"))) for x in acts]
        a = next((x for x in reversed(acts) if is_open_action(x)), acts[-1]) if acts else None
        if a is None:
            continue
        alts = alternatives(app, a)
        kind = "auto" if a.get("gesture") == "wait" else "widget"
        add(tr.get("from"), tr.get("to"), kind, alts, a.get("gesture"), [t for x in alts for t in x["texts"]])
    for h in (app.screens.get(SHELL) or {}).get("handlers") or []:
        for to in h.get("opens") or []:
            m = {k: h[k] for k in ("class", "dotted", "class_id", "id_field")}
            add(SHELL, to, "shell", [{"matchers": [m], "texts": [], "ordinal": None, "via": "shell handler"}], "click")
    pg = app.summary.get("page_graph") or {}
    chains = [e for s in app.screens.values() for e in (s.get("launch_chain") or [])]
    for e in list(pg.get("edges") or []) + chains:
        t, frm, to = e.get("type"), e.get("from"), e.get("to")
        if t == "back":
            add(frm, to, "back", gesture="back")
        elif t == "deep-link" and e.get("adb"):
            cmds = [_adb_shell(c) for c in (e["adb"] if isinstance(e["adb"], list) else [e["adb"]])]
            add("*", to, "deep-link", adb=cmds)
        elif t == "widget":
            add(frm, to, "route")
    for e in (app.summary.get("navigation") or {}).get("graph") or []:
        a, b = e.get("from"), e.get("to")
        if a and not a.startswith("?"):
            add(a, b, "route")
    return {a: sorted(v.values(), key=lambda e: (EDGE_COST.get(e["kind"], 3), -e["n"])) for a, v in edges.items()}


def shell_visible_pages(app: App) -> set[str]:
    """Pages from which compass assumes the app shell (bottom bar / drawer) is visible."""
    out = set()
    pg = app.summary.get("page_graph") or {}
    for e in list(pg.get("edges") or []) + [e for s in app.screens.values() for e in (s.get("launch_chain") or [])]:
        if e.get("type") == "shell-visible" and e.get("to") == SHELL and e.get("from"):
            out.add(e["from"])
    return out


def open_texts(app: App) -> dict[str, list[str]]:
    """route -> texts of the widgets that open it (goal words for exploration)."""
    out: dict[str, list[str]] = {}
    for frm, es in static_nav_edges(app).items():
        for e in es:
            if e["texts"]:
                out.setdefault(e["to"], []).extend(e["texts"])
    return {k: list(dict.fromkeys(v)) for k, v in out.items()}
