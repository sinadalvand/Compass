"""compass-static 9.0 / 10.0: the normalised instr file `<stem>-instr.json`.

Everything that repeats across paths is stored once at the top level and referred to by id:

  {
    "tool_version": "9.0", "package": "...",
    "counts":      {...},
    "screens":     {"<route>": {"screen_id", "component", "class_id", "id_field" (| "id_param"), "handlers",
                                "fingerprint", "layout": [component ids], "root_layout", "inbound", "launch_chain"}},
    "components":  {"C…": {"screen", "type", "widget", "app_widget", "role", "event", "gesture", "action",
                           "label", "label_source", "string_ids", "string_names", "labels", "literals",
                           "widget_smali", "call_site", "app_widget_smali", "handler" {class, class_id, id_field,
                           method, created_at}, "match", "test_tags", "content_descriptions", "container",
                           "scrollable_container", "layouts", "ordinal", "same_handler", ...}},
    "transitions": {"N…": {"from", "to", "from_screen_id", "to_screen_id", "kind", "resolved_by", "touch": [ordered
                           actions, each with component_id], "components": [ids to touch], "alternatives",
                           "candidates", "handler", "navigation_sink", "call_chain", "param_flow", "blockers",
                           "blocker_set_id", "verdict", "auto"}},
    "strings":     {"0x7f…": {"name", "value", "labels": {locale: value}}},     (only the referenced ones)
    "triggers":    {"T…": {...}},  "trigger_index": {"<route>": {"T…": [targets]}},
    "targets":     {"<target>": {"paths": [{"rank", "dyn_cost", "screen", "trigger_id", "transitions": [N…],
                                            "actions", "blockers", "blocker_set_id", "call_sequence", ...}]}}
  }

A path's `actions` are its recipe in order: step 0 (launch_app / start_component), then one `{"step", "screen",
"transition_id"}` per navigation screen (what to touch is in `transitions[N].touch`), then the target screen's own
actions. `blockers` are the target screen's blocking guards (each transition has its own); `blocker_set_id`
covers all screens of the path. Ids: screen S…, component C…, transition N…, trigger T…, blocker set B….
"""
from __future__ import annotations

import collections
import json

from .guide import component_type, hid

ENTRY = "<entry-point>"
PATH_EXTRA = ("path_type", "origin", "length", "target_case", "cost", "registrations", "dyn_cost_parts",
              "skip_reason", "guide_summary", "gates", "texts")
COMP_SKIP = ("component_id", "kind", "runs_when", "in_layout", "widget_path")
TOUCH_KEYS = ("action", "gesture", "component_id", "container", "purpose", "blocker_set_id", "why", "note", "candidates")


def _key(*parts) -> str:
    return json.dumps(parts, sort_keys=True, default=str)


def _cid(pkg, route, widget_path, call, event, param=None, instance=None) -> str:
    parts = [route, "/".join(widget_path or []), call or "", event or "", "" if param is None else f"p{param}"]
    if instance:
        parts.append(f"i{instance}")
    return hid("C", pkg, *parts)


def enrich(rec: dict, a: dict) -> None:
    """Fill a component record from its v5 action: smali + label of the widget row, type, locator labels."""
    for k, v in {**(a.get("smali") or {}), **(a.get("label_info") or {})}.items():
        rec.setdefault(k, v)
    if a.get("clickable") and not rec.get("clickable"):          # v10
        rec["clickable"] = a["clickable"]
    if a.get("type") and (not rec.get("type") or rec["type"] in ("app-composable", "callback", "unknown")):
        rec["type"] = a["type"]
    if a.get("match") and not any((m or {}).get("detect") for m in rec.get("match") or []):
        rec["match"] = a["match"]                                  # v10 matchers (click lambda first)
    if "type" not in rec:
        rec["type"] = component_type(rec.get("widget"), rec.get("app_widget"), rec.get("event"))
    if "label" not in rec:
        for k, src in (("content_descriptions", "content-description"), ("test_tags", "test-tag")):
            if rec.get(k):
                rec["label"], rec["label_source"] = rec[k][0], src
                break
    if "label" not in rec and "label_source" not in rec and rec.get("type") == "lazy-list-item":
        rec["label_source"] = "dynamic"
        rec["label_note"] = "list item content (app data): tap an item of this list"


def normalize(instr: dict, page_graph: dict | None, pkg: str, version: str, strings: dict | None = None) -> dict:
    nodes = {n["route"]: n for n in (page_graph or {}).get("nodes", [])}
    screens, components, transitions, triggers, targets = {}, {}, {}, {}, {}
    index = collections.defaultdict(lambda: collections.defaultdict(set))

    def add_layout(route, step):
        ids = []
        for c in (step or {}).get("layout") or []:
            cid = c["component_id"]
            if cid not in components:
                components[cid] = {"screen": route, **{k: v for k, v in c.items() if k not in ("component_id", "screen")}}
            ids.append(cid)
        return ids

    def screen(route, comp, handlers, step):
        if route not in screens:
            comp = comp or {}
            sc = {"screen_id": hid("S", pkg, route), "component": comp,
                  "class_id": comp.get("destination_class_id"), "id_field": comp.get("id_field"),
                  "handlers": handlers or [], "fingerprint": (step or {}).get("fingerprint"),
                  "layout": add_layout(route, step), "root_layout": (step or {}).get("root_layout"),
                  "inbound": (nodes.get(route) or {}).get("inbound"),
                  "launch_chain": (nodes.get(route) or {}).get("launch_chain")}
            if comp.get("id_param") is not None:
                sc["id_param"] = comp["id_param"]
            if comp.get("destination_case"):
                sc["case"] = comp["destination_case"]
            screens[route] = sc
        elif step and not screens[route]["layout"] and step.get("layout"):
            sc = screens[route]
            sc["layout"], sc["fingerprint"], sc["root_layout"] = add_layout(route, step), step.get("fingerprint"), step.get("root_layout")

    def step_component(route, st):
        """The step's moving component (plan `component`) as a components record (merged into the layout one)."""
        c = (st or {}).get("component") or {}
        cid = c.get("component_id")
        if not cid:
            return None
        rec = components.setdefault(cid, {"screen": route})
        for k, v in c.items():
            if k not in COMP_SKIP and v not in (None, [], "") and k not in rec:
                rec[k] = v
        return cid

    def transition(route, st, hop):
        nxt = st.get("navigates_to_route")
        a = (hop or {}).get("action") or {}
        tid = hid("N", pkg, route, nxt)
        if tid in transitions:
            return tid
        main = step_component(route, st)
        if main:                                             # the v5 action's smali view of the component
            rec = components[main]
            for k, src in (("widget_smali", "widget_composable"), ("app_widget_smali", "app_widget_composable"),
                           ("call_site", "call")):
                if a.get(src) and k not in rec:
                    rec[k] = a[src]
            enrich(rec, a)
            if a.get("inner_widgets"):
                rec["inner_widgets"] = a["inner_widgets"]
                if "label" not in rec:
                    lab = next((w for w in a["inner_widgets"] if w.get("labels") or w.get("literals")), None)
                    if lab:
                        rec["label"] = (lab.get("literals") or lab.get("labels"))[0]
                        rec["label_source"] = "inner-widget " + ("literal" if lab.get("literals") else "string-resource")
                        for k in ("string_ids", "string_names", "labels"):
                            if lab.get(k):
                                rec[k] = lab[k]
            if a.get("text") and "label" not in rec:
                t = a["text"]
                rec["label"] = " | ".join(t) if isinstance(t, list) else t
                rec["label_source"] = "text"
        touch = [{k: x[k] for k in TOUCH_KEYS + (() if x.get("component_id") else ("match", "text", "widget"))
                  if x.get(k) is not None} for x in st.get("actions") or []]
        # v10: one touch per (action, component): v9 could list `scroll_to C` twice (enabler + main action)
        dedup = []
        for x in touch:
            same = next((y for y in dedup if y.get("component_id") and y.get("component_id") == x.get("component_id")
                         and y.get("action") == x.get("action")), None)
            if same is None:
                dedup.append(x)
            elif x.get("purpose", "").startswith("open "):
                same["purpose"] = x["purpose"]
        touch = dedup
        if a.get("item_of_list") and a.get("match"):          # v10: the hop's own matcher on the navigating touch
            nav_t = next((x for x in reversed(touch) if str(x.get("purpose", "")).startswith("open ")), None)
            if nav_t is not None:
                nav_t["match"] = a["match"]
        alts = [_cid(pkg, route, w.get("widget_path"), w.get("call"), w.get("event"), w.get("handler_param"), w.get("instance"))
                for w in a.get("alternatives") or []]
        bl = [b for b in st.get("blockers") or [] if b.get("blocking", True)]
        rec = {"from": route, "to": nxt, "from_screen_id": hid("S", pkg, route), "to_screen_id": st.get("navigates_to"),
               "kind": a.get("kind"), "resolved_by": a.get("resolved_by"),
               "touch": touch, "components": list(dict.fromkeys(t["component_id"] for t in touch if t.get("component_id"))),
               "alternatives": [x for x in alts if x != main and x in components] or None,
               "alternatives_unlisted": sum(1 for x in alts if x != main and x not in components) or None,
               "candidates": (st.get("component") or {}).get("candidates"),
               "handler": a.get("handler"), "navigation_sink": a.get("navigation_sink"),
               "call_chain": a.get("call_chain"), "param_flow": a.get("param_flow"),
               "blockers": bl, "blocker_set_id": hid("B", pkg, *sorted({b.get("blocker_set_id", "") for b in bl})) if bl else None,
               "verdict": st.get("verdict")}
        rec["auto"] = not rec["components"]
        if rec["auto"]:
            rec["why"] = next((t.get("why") or t.get("note") for t in touch if t.get("why") or t.get("note")),
                              "no component found: the hop runs on composition / an effect, or its widget is not resolved")
        transitions[tid] = {k: v for k, v in rec.items() if v not in (None, [])}
        return tid

    for t, paths in instr.items():
        out = []
        for pid in sorted(paths, key=lambda k: int(k.split("_")[1])):
            p = paths[pid]
            plan = p.get("plan") or []
            tids = []
            if p.get("path_type") == "entry-point":
                e = p.get("entry") or {}
                route = ENTRY
                last_act = plan[0]["actions"][-1] if plan and plan[0].get("actions") else {}
                tid = hid("T", pkg, _key(ENTRY, e))
                triggers.setdefault(tid, {"screen": ENTRY, "kind": "entry-point", "gesture": last_act.get("gesture", "launch"),
                                          "runs_when": None, "match": None, "text": None, "candidates": None,
                                          "component_id": None, "entry": e})
                acts = [dict(a, screen=ENTRY, step=0) for a in (plan[0].get("actions") if plan else [])]
                bl, all_bl = [], []
            else:
                route = p["screen"]
                last = plan[-1] if plan else {}
                screen(route, p.get("screen_component"), p.get("screen_handlers"), last)
                hops = {h["screen"]: h for h in p.get("nav_steps") or []}
                for st in plan[:-1]:
                    h = hops.get(st["route"]) or {}
                    screen(st["route"], h.get("screen_component"), h.get("screen_handlers"), st)
                trig = p.get("trigger") or {}
                main = (last.get("actions") or [{}])[-1]
                comp = last.get("component") or {}
                tc = step_component(route, last)
                if tc:
                    enrich(components[tc], trig)
                tid = hid("T", pkg, _key(route, trig.get("kind"), trig.get("event"), trig.get("widget_path"), trig.get("call"),
                                         (trig.get("handler") or {}).get("class"), (trig.get("handler") or {}).get("class_id"),
                                         (trig.get("hop") or {}).get("from"), (trig.get("hop") or {}).get("to")))
                triggers.setdefault(tid, {"screen": route, "kind": trig.get("kind"), "gesture": main.get("gesture"),
                                          "runs_when": trig.get("runs_when"), "match": main.get("match"),
                                          "text": main.get("text"), "candidates": comp.get("candidates"),
                                          "component_id": main.get("component_id"),
                                          "resolved_by": trig.get("resolved_by")})
                sp = p.get("screen_path") or []
                acts = []
                if sp:
                    s0 = sp[0]
                    acts.append({k: v for k, v in {"step": 0, "screen": s0.get("activity"), "action": s0.get("action"),
                                                   "gesture": s0.get("gesture", "launch"), "adb": s0.get("adb"),
                                                   "opens": s0.get("opens"), "then": s0.get("then"),
                                                   "assisted": s0.get("assisted"), "exported": s0.get("exported")}.items()
                                 if v is not None})
                for st in plan[:-1]:
                    n = transition(st["route"], st, hops.get(st["route"]))
                    tids.append(n)
                    acts.append({"step": st["step"], "screen": st["route"], "transition_id": n})
                acts += [dict(a, screen=last.get("route"), step=last.get("step")) for a in last.get("actions") or []]
                bl = [b for b in last.get("blockers") or [] if b.get("blocking", True)]
                all_bl = [b for st in plan for b in st.get("blockers") or [] if b.get("blocking", True)]
            sid = hid("B", pkg, *sorted({b.get("blocker_set_id", "") for b in all_bl})) if all_bl else None
            q = {"rank": p.get("rank"), "dyn_cost": p.get("dyn_cost"), "screen": route, "trigger_id": tid,
                 "transitions": tids, "actions": acts, "blockers": bl, "blocker_set_id": sid,
                 "call_sequence": p.get("call_sequence")}
            ts = p.get("target_screen") or {}
            for k in ("attribution", "screen_candidates"):
                if k in ts:
                    q[k] = ts[k]
            if route != ENTRY and screens.get(route, {}).get("component") != p.get("screen_component"):
                q["component"] = p.get("screen_component")       # this path's own view of the screen component
            q.update({k: p[k] for k in PATH_EXTRA if k in p})
            out.append(q)
            index[route][tid].add(t)
        targets[t] = {"paths": out}
    strs = {k: v for k, v in sorted((strings or {}).items()) if v}
    return {"tool_version": version, "package": pkg,
            "counts": {"screens": len(screens), "components": len(components), "transitions": len(transitions),
                       "strings": len(strs), "triggers": len(triggers), "targets": len(targets),
                       "paths": sum(len(v["paths"]) for v in targets.values())},
            "screens": screens, "components": components, "transitions": transitions, "strings": strs,
            "triggers": triggers,
            "trigger_index": {r: {tid: sorted(ts) for tid, ts in sorted(d.items())} for r, d in sorted(index.items())},
            "targets": targets}


def path_recipe(doc: dict, target: str, i: int) -> list[dict]:
    """The flat action list of one path with every transition expanded (each touch action gets its component
    record as `component`): what an executor runs in order."""
    q = doc["targets"][target]["paths"][i]
    out = []
    for a in q["actions"]:
        if "transition_id" in a:
            tr = doc["transitions"][a["transition_id"]]
            if tr.get("auto"):
                out.append({"step": a["step"], "screen": a["screen"], "action": "wait", "gesture": "wait",
                            "transition_id": a["transition_id"], "why": tr.get("why")})
            for t in tr["touch"]:
                if not t.get("component_id") and tr.get("auto"):
                    continue
                out.append({**t, "step": a["step"], "screen": a["screen"], "transition_id": a["transition_id"],
                            "component": doc["components"].get(t.get("component_id"))})
        else:
            out.append({**a, "component": doc["components"].get(a.get("component_id"))})
    return out


def denormalize_path(doc: dict, target: str, i: int) -> dict:
    """The guide view of one path rebuilt from the normalised file (for checks / readers)."""
    q = doc["targets"][target]["paths"][i]
    sc = doc["screens"].get(q["screen"]) or {}
    return {"screen": q["screen"], "screen_component": q.get("component", sc.get("component")),
            "handlers": sc.get("handlers"), "trigger": doc["triggers"][q["trigger_id"]],
            "actions": path_recipe(doc, target, i), "transitions": [doc["transitions"][n] for n in q["transitions"]],
            "blockers": q["blockers"], "call_sequence": q["call_sequence"]}
