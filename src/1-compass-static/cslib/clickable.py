"""v10: the actionable component of a handler: the node Frida can find on the screen.

Runtime fact (probe of GoodTime / Habitized R8full on API 37, report #185): compass-dynamic finds a widget by a BFS
from the clickable node's SemanticsConfiguration. The lambda handed to the library clickable (`Button(onClick = L)`,
`Modifier.clickable(onClick = L)`) is the ClickableNode's `onClick` and sits at depth 6 of that walk; whatever L
captures (a callback `onOpen` it forwards to) is at depth 7; a lambda captured by a captured lambda is at depth 8, past
the agent's limit (7). So the component of a handler is the LIBRARY call that receives it (directly or wrapped), not
the app composable that takes it as a parameter, and its first matcher is the lambda at that call.

Clickables.of(r) follows a screen-tree row's handler from the call it is passed to:
  library widget call (Button / IconButton / ListItem ...)   -> kind "widget"
  Modifier factory call (clickable / combinedClickable ...)   -> kind "modifier" (the composable it decorates)
  app composable call                                         -> into that composable, same parameter (depth <= 5)
  `new W(.., param, ..)` wrapper lambda                       -> follow the wrapper instance to its use
and returns the clickable's smali (widget_smali, call_site, enclosing composable), the click lambda, the lambdas
behind it (chain, outermost last), a type and the label INSIDE the clickable (the widget's content lambda, or for a
modifier the first Text / Icon emitted after it in the same composable), never a sibling's text."""
from __future__ import annotations

import re

from .dex import params_of, track

LIB_WIDGETS = ("Button", "IconButton", "TextButton", "OutlinedButton", "ElevatedButton", "FilledTonalButton",
               "FilledIconButton", "OutlinedIconButton", "IconToggleButton", "FloatingActionButton",
               "ExtendedFloatingActionButton", "SmallFloatingActionButton", "LargeFloatingActionButton", "Card",
               "ElevatedCard", "OutlinedCard", "Surface", "ListItem", "NavigationBarItem", "NavigationRailItem",
               "NavigationDrawerItem", "BottomNavigationItem", "Tab", "LeadingIconTab", "FilterChip", "AssistChip",
               "SuggestionChip", "InputChip", "ElevatedFilterChip", "ElevatedAssistChip", "DropdownMenuItem",
               "Checkbox", "TriStateCheckbox", "Switch", "RadioButton", "Slider", "RangeSlider", "SegmentedButton",
               "TextField", "OutlinedTextField", "BasicTextField", "SearchBar", "DockedSearchBar")
MODIFIERS = ("clickable", "combinedClickable", "selectable", "toggleable", "triStateToggleable", "onClick")
LABEL_EMITS = ("Text", "BasicText", "ClickableText", "Icon", "Image", "AsyncImage")
NON_LAMBDA = ("Landroidx/compose/runtime/", "Lkotlin/")
# v12: R8 inlines Modifier.clickable / toggleable / selectable into `new <X>Element(.., onClick, ..)`; the element
# classes keep their names (androidx.compose.foundation[.selection].*Element)
CLICK_ELEMENTS = {"ClickableElement": "clickable", "CombinedClickableElement": "combinedClickable",
                  "ToggleableElement": "toggleable", "TriStateToggleableElement": "triStateToggleable",
                  "SelectableElement": "selectable"}


def click_element(ctor: str) -> str | None:
    """`Landroidx/compose/foundation/ClickableElement;-><init>(...)` -> "clickable"."""
    cls = ctor.split("->")[0]
    if not cls.startswith("Landroidx/compose/foundation/"):
        return None
    return CLICK_ELEMENTS.get(cls.rstrip(";").rsplit("/", 1)[-1])


def _arg_index(op: str, callee: str, reg_pos: int) -> int | None:
    from .route import _arg_index as ai
    return ai(op, callee, reg_pos)


def ctor_class_id(ctor: str, vs: list):
    """R8 class id of `new X(..)`: the value of its only int parameter (first or last, depending on R8), when it is a
    constant. vs = tracked values of the invoke-direct registers (vs[0] = the new instance)."""
    try:
        ps = params_of(ctor[ctor.index("("):ctor.rindex(")") + 1])
    except ValueError:
        return None
    ints, slot = [], 1
    for p in ps:
        if p == "I":
            ints.append(slot)
        slot += 2 if p in ("J", "D") else 1
    if len(ints) != 1 or ints[0] >= len(vs):
        return None
    v = vs[ints[0]]
    return v[1] if v and v[0] == "const" and isinstance(v[1], int) else None


ACT_ROLES = ("button", "toggle", "chip", "slider", "text_input", "picker")
CLICK_CONTAINERS = ("Card", "ElevatedCard", "OutlinedCard", "ListItem", "Surface", "SwipeToDismissBox")


def actionable(name: str, role: str | None) -> bool:
    return role in ACT_ROLES or name in LIB_WIDGETS or name in CLICK_CONTAINERS or \
        (role == "navigation" and (name.endswith("Item") or name.endswith("Tab")))


def _name(widget: str | None) -> str:
    return (widget or "").split("-")[0].split(";->")[-1]


class Clickables:
    def __init__(self, nav, strings: dict, string_res=None, compose=None):
        self.nav, self.dex, self.nodes = nav, nav.dex, nav.tree["nodes"]
        self.composer = nav.tree.get("composer")
        self.strings, self.string_res, self.compose = strings, string_res, compose
        self._emits: dict = {}
        self._cache: dict = {}
        self._body: dict | None = None
        self.cwdb = nav.tree.get("cwdb_methods") or {}       # library composable sig -> [name, role]
        self.helpers = set(nav.tree.get("helpers") or [])
        self.modifier_cls = self._modifier_class()

    # ------------------------------------------------------------------ tree facts
    def _modifier_class(self) -> str | None:
        """The (R8-renamed) Modifier interface: the parameter / return type of `materializeModifier`."""
        for n in self.nodes.values():
            for e in n.get("emits") or []:
                if e.get("name") == "materializeModifier" and e.get("callee"):
                    return e["callee"].rsplit(")", 1)[1]
        return None

    def emits(self, sig: str) -> dict:
        if sig not in self._emits:
            self._emits[sig] = {e["idx"]: e for e in (self.nodes.get(sig) or {}).get("emits") or [] if "idx" in e}
        return self._emits[sig]

    def bodies(self, cls: str) -> list[str]:
        """Tree LAMBDA_BODY / composable units of a lambda class (its invoke methods)."""
        if self._body is None:
            self._body = {}
            for s in self.nodes:
                self._body.setdefault(s.split("->")[0], []).append(s)
        return self._body.get(cls, [])

    def is_modifier(self, op: str, callee: str) -> bool:
        if not op.startswith("invoke-static") or "(" not in callee:
            return False
        desc = callee[callee.index("("):]
        ps, ret = params_of(desc), desc.rsplit(")", 1)[1]
        if self.modifier_cls and ret == self.modifier_cls and callee.startswith("Landroidx/compose/foundation/"):
            return True                    # v12: kept foundation builder (`selection/a.a(ZZLFunction1;)Modifier`: toggleable)
        if not ps or ps[0] != ret:
            return False
        return ret == self.modifier_cls if self.modifier_cls else ret.startswith("L") and len(ret) < 12

    # ------------------------------------------------------------------ labels
    def call_texts(self, m, k: int) -> dict:
        """String literals / R.string ids / Res.string keys among the arguments of call `m#k`."""
        if m is None or k >= len(m.ins):
            return {}
        val, i = track(m), m.ins[k]
        lits, ids = [], []

        def walk(v, d=0):
            if not v or d > 2:
                return
            if v[0] == "str" and v[1]:
                lits.append(v[1])
            elif v[0] == "const" and isinstance(v[1], int) and v[1] in self.strings:
                ids.append(hex(v[1]))
            elif v[0] == "result":
                key = self.compose.key_of(v) if self.compose else None
                if key:
                    ids.append(f"Res.string.{key}")
                else:
                    for a in v[2] or []:
                        walk(a, d + 1)
        for r in i.regs:
            walk(val(i.k, r))
        out = {}
        if lits:
            out["literals"] = lits[:4]
        if ids:
            out["string_ids"] = ids[:4]
        return out

    def label_of_emit(self, sig: str, e: dict) -> dict:
        t = self.call_texts(self.dex.get(sig), e["idx"])
        return {**t, "from": f"{e.get('name')} {sig}#{e['idx']}"} if t else {}

    def content_label(self, cls: str | None, depth: int = 0, cid=None) -> dict:
        """First Text / Icon label inside a content lambda (its tree body units, two levels deep). For an R8-merged
        lambda class only its own class-id case counts (an unknown case of a merged class gives no label)."""
        from .dex import class_id_dispatch
        if not cls or depth > 2:
            return {}
        for body in self.bodies(cls):
            m = self.dex.get(body)
            disp = class_id_dispatch(m) if m is not None else None
            region = None
            if disp:
                if cid is None or cid not in disp[1]:
                    self._amb = True
                    continue
                region = disp[1][cid]
            elif m is not None and self.merged_by_if(m):
                self._amb = True
                continue                                  # merged, no case regions known: no guess
            for k in sorted(self.emits(body)):
                if region and m is not None and k < len(m.ins) and not (region[0] <= m.ins[k].pc < region[1]):
                    continue
                e = self.emits(body)[k]
                if _name(e.get("name")) in LABEL_EMITS:
                    lab = self.label_of_emit(body, e)
                    if lab:
                        return lab
                for c in e.get("content") or []:
                    lab = self.content_label(c.split("->")[0], depth + 1)
                    if lab:
                        return lab
        return {}

    def after_label(self, m, k: int) -> dict:
        """Modifier.clickable decorates the composable emitted next: its own text, or the first Text / Icon after
        the modifier call, before the next interactive emit."""
        em = self.emits(m.sig)
        for idx in sorted(x for x in em if x > k):
            e = em[idx]
            if _name(e.get("name")) in LABEL_EMITS:
                lab = self.label_of_emit(m.sig, e)
                if lab:
                    return lab
            for c in e.get("content") or []:
                lab = self.content_label(c.split("->")[0])
                if lab:
                    return lab
            if e.get("handlers") and _name(e.get("name")) not in LABEL_EMITS:
                break                                    # the next interactive widget: not ours
        return {}

    def lambdas_in(self, v, d: int = 0) -> list[tuple]:
        """Lambda classes (with their class id when known) inside a tracked value: `new L(..)`, a singleton
        `sget L->INSTANCE`, or the argument of a helper (rememberComposableLambda(key, L, composer))."""
        if not v or d > 2:
            return []
        if v[0] == "new":
            ctor = next((m.sig for m in self.dex.methods(v[1]) if m.name == "<init>"), None)
            return [(v[1], ctor_class_id(ctor, [None] + list(v[2] or [])) if ctor else None)]
        if v[0] == "sget":
            c = self._sget_class(v)
            return [(c, None)] if c else []
        if v[0] == "result" and v[1] and (v[1] in self.helpers or v[1] not in self.cwdb):
            return [x for a in v[2] or [] for x in self.lambdas_in(a, d + 1)]
        return []

    def widget_label(self, m, i, emit: dict | None) -> dict:
        self._amb = False                                 # set when a merged content lambda had to be skipped
        own = self.call_texts(m, i.k)
        if own:
            return {**own, "from": f"{_name((emit or {}).get('name'))} {m.sig}#{i.k}"}
        val = track(m)
        for r in i.regs:                                 # content lambdas handed to the widget call
            for cls, cid in self.lambdas_in(val(i.k, r)):
                lab = self.content_label(cls, 0, cid)
                if lab:
                    return lab
        for c in (emit or {}).get("content") or []:
            lab = self.content_label(c.split("->")[0])
            if lab:
                return lab
        return {}

    def label_at(self, site: str | None) -> dict:
        """widget_label of a call site `M#k`."""
        if not site or "#" not in site:
            return {}
        sig, k = site.rsplit("#", 1)
        m = self.dex.get(sig)
        if m is None or not k.isdigit() or int(k) >= len(m.ins):
            return {}
        return self.widget_label(m, m.ins[int(k)], self.emits(sig).get(int(k)))

    def _sget_class(self, v) -> str | None:
        """A singleton content lambda (`sget LX;->INSTANCE / ->a`): its class."""
        f = (v[1] or "").split(" ")[0]
        t = (v[1] or "").split(" ")[-1] if " " in (v[1] or "") else None
        return t if t and t.startswith("L") else f.split("->")[0] if "->" in f else None

    # ------------------------------------------------------------------ resolution
    def _element(self, m, i) -> dict:
        """v12: an inlined clickable / toggleable / selectable modifier (`new ClickableElement(.., onClick)`)."""
        return {"kind": "modifier", "widget": click_element(i.arg), "widget_smali": i.arg, "call_site": f"{m.sig}#{i.k}",
                "in": m.sig, "label": self.after_label(m, i.k)}

    def _classify(self, m, i, rp: int, depth: int, seen: set) -> dict | None:
        """The call `i` (in m) takes the handler in register position rp."""
        callee = i.arg
        if self.composer and callee.startswith(self.composer + "->") or callee in self.helpers:
            return None                                   # Composer.changed / remember / rememberComposableLambda
        e = self.emits(m.sig).get(i.k)
        site = f"{m.sig}#{i.k}"
        cw = self.cwdb.get(callee)
        name = cw[0] if cw else _name((e or {}).get("name"))
        if self.is_modifier(i.op, callee):
            if name not in MODIFIERS and "/selection/" in callee:
                name = "toggleable"
            return {"kind": "modifier", "widget": name if name in MODIFIERS else "clickable", "widget_smali": callee,
                    "call_site": site, "in": m.sig, "label": self.after_label(m, i.k)}
        if cw:                                            # a library composable (compose-widget-db)
            role = cw[1]
            if actionable(name, role):
                return {"kind": "widget", "widget": name, "widget_smali": callee, "call_site": site, "in": m.sig,
                        "role": role, "label": self.widget_label(m, i, e)}
            if role == "dialog":                          # onDismissRequest of a dialog / sheet: not a tap target
                return {"kind": "dialog", "widget": name, "widget_smali": callee, "call_site": site, "in": m.sig,
                        "role": role, "label": self.widget_label(m, i, e)}
            if name in ("BackHandler", "PredictiveBackHandler", "NavigationEventHandler"):
                return {"kind": "back", "widget": name, "widget_smali": callee, "call_site": site, "in": m.sig,
                        "role": role, "label": {}}
            return None                                   # layout / animation / state: content, not a click
        if name in LIB_WIDGETS and callee not in self.nodes:
            return {"kind": "widget", "widget": name, "widget_smali": callee, "call_site": site, "in": m.sig,
                    "label": self.widget_label(m, i, e)}
        if callee in self.nodes and depth < 5:
            k = _arg_index(i.op, callee, rp)
            if k is not None:
                c = self.consumer(callee, k, depth + 1, seen)
                if c:
                    c.setdefault("through", []).insert(0, {"composable": callee, "param": k, "call_site": site})
                return c
        return None

    def _use_of_new(self, m, k: int, cls: str, val, depth: int, seen: set, region=None) -> dict | None:
        for j in m.ins[k + 1:k + 80]:
            if region and not (region[0] <= j.pc < region[1]):
                break                                     # v10: never into the next case of a merged method
            if not j.op.startswith("invoke"):
                continue
            if "-><init>(" in j.arg:
                if j.op.startswith("invoke-direct") and click_element(j.arg) and \
                        any((val(j.k, r) or (None,))[0] == "new" and (val(j.k, r) or (None, None))[1] == cls for r in j.regs[1:]):
                    return self._element(m, j)
                continue
            for rp, r in enumerate(j.regs):
                v = val(j.k, r)
                if v and v[0] == "new" and v[1] == cls:
                    c = self._classify(m, j, rp, depth, seen)
                    if c:
                        return c
        return None

    def consumer(self, sig: str, pos: int, depth: int = 0, seen: set | None = None) -> dict | None:
        """Parameter `pos` of composable `sig` -> the clickable that runs it."""
        seen = seen if seen is not None else set()
        if (sig, pos) in seen or depth > 5:
            return None
        seen.add((sig, pos))
        m = self.dex.get(sig)
        if m is None:
            return None
        val = track(m, params=True)
        for i in m.ins:
            if not i.op.startswith("invoke") or not i.regs:
                continue
            vs = [val(i.k, r) for r in i.regs]
            if ("param", pos) not in vs:
                continue
            if "-><init>(" in i.arg and i.op.startswith("invoke-direct") and click_element(i.arg):
                return self._element(m, i)
            if "-><init>(" in i.arg and i.op.startswith("invoke-direct"):
                cls = i.arg.split("->")[0]
                if cls.startswith(NON_LAMBDA) and "Lambda" not in cls:
                    continue
                cid = self.class_id_of_new(i.arg, vs)
                vt = track(m)
                c = self._use_of_new(m, i.k, cls, vt, depth, seen)
                if c:
                    c.setdefault("wrappers", []).append({"class": cls, "class_id": cid, "at": f"{sig}#{i.k}"})
                    return c
                # not a click lambda: a content lambda (`Scaffold(bottomBar = { BottomBar(onOpen) })`) keeps the
                # handler in a field; follow that field inside the lambda's own code
                c = self._via_field(i, vs, ("param", pos), cls, cid, depth, seen)
                if c:
                    return c
                continue
            c = self._classify(m, i, vs.index(("param", pos)), depth, seen)
            if c:
                return c
        return None

    def class_id_of_new(self, ctor: str, vs: list):
        """ctor_class_id, and for a constructor with several int parameters the one stored in the field the class's
        dispatch switches on (R8 merged lambda: `this.<id field> = classId`)."""
        cid = ctor_class_id(ctor, vs)
        if cid is not None:
            return cid
        from .dex import class_id_dispatch
        from .route import _ctor_field
        cls = ctor.split("->")[0]
        idf = next((d[0] for m in self.dex.methods(cls) if (d := class_id_dispatch(m))), None)
        if not idf:
            return None
        cm = self.dex.get(ctor)                         # one constructor per merged class: `this.f = <const>` inside it
        if cm is not None:
            vt = track(cm)
            for i in cm.ins:
                if i.op.startswith("iput") and i.arg.split(" ")[0] == idf and i.regs:
                    v = vt(i.k, i.regs[0])
                    if v and v[0] == "const" and isinstance(v[1], int):
                        return v[1]
        try:
            ps = params_of(ctor[ctor.index("("):ctor.rindex(")") + 1])
        except ValueError:
            return None
        slot = 1
        for k, p in enumerate(ps):
            if p == "I" and _ctor_field(self.dex, ctor, k) == idf and slot < len(vs):
                v = vs[slot]
                return v[1] if v and v[0] == "const" and isinstance(v[1], int) else None
            slot += 2 if p in ("J", "D") else 1
        return None

    @staticmethod
    def merged_by_if(m) -> bool:
        """An R8-merged lambda that branches on its own int id field with if-tests (no switch)."""
        for i in m.ins[:12]:
            if i.op.startswith("iget") and i.arg.startswith(m.cls + "->") and i.arg.endswith((" I", " B", " S")):
                return True
        return False

    def merged(self, cls: str) -> bool:
        from .dex import class_id_dispatch
        return any(class_id_dispatch(m) for m in self.dex.methods(cls) if m.name != "<init>")

    def _via_field(self, i, vs, want, cls: str, cid, depth: int, seen: set) -> dict | None:
        from .route import _ctor_field
        for rp, v in enumerate(vs):
            if v != want:
                continue
            k = _arg_index(i.op, i.arg, rp)
            fld = _ctor_field(self.dex, i.arg, k) if k is not None else None
            if fld:
                c = self.field_consumer(cls, fld, cid, depth + 1, seen)
                if c:
                    c.setdefault("through", []).insert(0, {"content_lambda": cls, "class_id": cid, "field": fld})
                    return c
        return None

    def field_consumer(self, cls: str, fld: str, cid, depth: int, seen: set) -> dict | None:
        """Inside the methods of lambda `cls` (its class-id case when merged): the clickable that receives the value
        read from field `fld`."""
        from .dex import class_id_dispatch
        if depth > 5 or (cls, fld, cid) in seen:
            return None
        seen.add((cls, fld, cid))
        if cid is None and self.merged(cls):
            return None                                   # merged class, case unknown: no guess (v10)
        for m in self.dex.methods(cls):
            if m.name == "<init>":
                continue
            disp = class_id_dispatch(m) if cid is not None else None
            region = (disp[1].get(cid) or disp[1].get(-1)) if disp else None   # unknown id: the default case
            lo = min(r[0] for r in disp[1].values()) if disp else None
            held: set = set()
            vt = None
            for i in m.ins:
                if region and not (region[0] <= i.pc < region[1]) and i.pc >= lo:
                    continue
                if i.op.startswith("iget-object") and i.arg.split(" ")[0] == fld and i.regs:
                    held.add(i.regs[0])
                    continue
                if i.op.startswith("move-object") and len(i.regs) == 2:
                    (held.add if i.regs[1] in held else held.discard)(i.regs[0])
                    continue
                if i.op.startswith("invoke") and set(i.regs) & held:
                    rp = next(n for n, r in enumerate(i.regs) if r in held)
                    if "-><init>(" in i.arg and i.op.startswith("invoke-direct"):
                        c2 = i.arg.split("->")[0]
                        if c2.startswith(NON_LAMBDA) and "Lambda" not in c2:
                            continue
                        vt = vt or track(m)
                        vs = [vt(i.k, r) for r in i.regs]
                        id2 = self.class_id_of_new(i.arg, vs)
                        c = self._use_of_new(m, i.k, c2, vt, depth, seen, region)
                        if c:
                            c.setdefault("wrappers", []).append({"class": c2, "class_id": id2, "at": f"{m.sig}#{i.k}"})
                            return c
                        k = _arg_index(i.op, i.arg, rp)
                        from .route import _ctor_field
                        f2 = _ctor_field(self.dex, i.arg, k) if k is not None else None
                        c = self.field_consumer(c2, f2, id2, depth + 1, seen) if f2 else None
                        if c:
                            c.setdefault("through", []).insert(0, {"content_lambda": c2, "class_id": id2, "field": f2})
                            return c
                        continue
                    c = self._classify(m, i, rp, depth, seen)
                    if c:
                        return c
                    continue
                if i.regs and not i.op.startswith(("invoke", "if-", "check-cast")):
                    held.discard(i.regs[0])
        return None

    def of(self, r: dict) -> dict | None:
        """The clickable of a screen-tree row (cached by widget call site + handler parameter)."""
        w = r.get("widget") or {}
        lam = r.get("lambda") or {}
        hp = (r.get("handler_param") or {}).get("position")
        key = (w.get("node_id"), r.get("call"), hp, lam.get("class"), lam.get("class_id"),
               tuple((f.get("class"), f.get("class_id")) for f in lam.get("forwarded_by") or []))
        if key in self._cache:
            return self._cache[key]
        out = None
        label = w.get("label") or ""
        if ";->" not in label and not r.get("consumed_inside"):          # the row's widget is a library call
            cw = self.cwdb.get(r.get("call") or "") or [_name(label), None]
            kind = "widget" if actionable(_name(label), cw[1]) or cw[1] is None else \
                "dialog" if cw[1] == "dialog" else "back" if _name(label) == "BackHandler" else "widget"
            out = {"kind": kind, "widget": _name(label), "widget_smali": r.get("call"), "role": cw[1],
                   "call_site": w.get("node_id"), "how": "direct", "label": self.label_at(w.get("node_id")),
                   "label_ambiguous": getattr(self, "_amb", False)}
        elif r.get("call") and hp is not None:
            c = self.consumer(r["call"], hp)
            if c:
                out = {**c, "how": "wrapper" if c.get("wrappers") else "param"}
        if out is not None and not out.get("label") and out["kind"] in ("widget", "modifier"):
            # the item's text is often an argument of the app composable call that passes the handler on
            # (`PreferenceItem(title = stringResource(R.string.licenses), onClick = onLicenses)`): innermost first
            sites = [t["call_site"] for t in reversed(out.get("through") or []) if t.get("call_site")]
            sites += [w.get("node_id")] if out.get("how") != "direct" else []
            for site in sites:
                sig, _, k = (site or "").rpartition("#")
                m = self.dex.get(sig) if sig else None
                t = self.call_texts(m, int(k)) if m is not None and k.isdigit() else {}
                if t:
                    out["label"] = {**t, "from": f"call-site args {site}"}
                    break
        if out is not None:
            chain = []                                                     # click lambda first, row lambda last
            for x in reversed(out.get("wrappers") or []):
                chain.append({"class": x["class"], "class_id": x["class_id"]})
            if lam.get("class"):
                chain.append({"class": lam["class"], "class_id": lam.get("class_id")})
            for f in lam.get("forwarded_by") or []:                         # lambdas the row lambda forwards to
                if out["how"] == "direct" and f.get("class"):
                    chain.append({"class": f["class"], "class_id": f.get("class_id"), "forwarded": True})
            out["chain"] = chain
        self._cache[key] = out
        return out


def matchers(click: dict | None, id_field, fallback: list | None = None) -> list[dict]:
    """Runtime matchers in the order the agent reaches them from the clickable node's semantics: the click lambda
    (`onClick`: the lambda the clickable node holds, BFS depth 5 with foundation clickable, 6 with Material3
    wrappers), then the lambda it captures (`captured`, one level deeper). A forwarded-to lambda of a direct widget
    handler is `captured` too. Lambdas two captures deep are past the agent's depth limit (7): not matchers (they stay
    in `handler`)."""
    out = []
    if click and click.get("chain"):
        ch = click["chain"]
        for n, x in enumerate(ch):
            level = 1 if x.get("forwarded") else n
            if level > 1:
                continue
            f = id_field(x["class"]) if x.get("class_id") is not None else None
            m = {"class": x["class"], "dotted": x["class"][1:-1].replace("/", "."),
                 "class_id": x["class_id"] if f else None, "id_field": f,
                 "detect": "onClick" if level == 0 else "captured"}
            if not any(y["class"] == m["class"] and y["class_id"] == m["class_id"] for y in out):
                out.append(m)
    for m in fallback or []:
        if m and not any(y["class"] == m.get("class") and y.get("class_id") == m.get("class_id") for y in out):
            out.append({**m, "detect": m.get("detect") or "unknown"})
    return out


def click_type(click: dict | None) -> str | None:
    from .guide import component_type
    if not click:
        return None
    if click["kind"] == "modifier":
        return "clickable"
    return component_type(click.get("widget"), None, None)


def click_label(click: dict | None, string_res) -> dict:
    """label_info-shaped label of a clickable (`label_from: clickable ...`)."""
    lab = (click or {}).get("label") or {}
    if not lab:
        return {}
    out = {"label_from": "clickable " + lab.get("from", "")}
    if lab.get("literals"):
        out.update(label=lab["literals"][0], label_source="literal")
        if len(lab["literals"]) > 1:
            out["literals"] = lab["literals"]
    if lab.get("string_ids"):
        recs = [string_res(x) if string_res else None for x in lab["string_ids"]]
        out["string_ids"] = lab["string_ids"]
        out["string_names"] = [(x or {}).get("name") for x in recs]
        out["labels"] = [(x or {}).get("value") for x in recs]
        out.setdefault("label_source", "string-resource")
        out.setdefault("label", out["labels"][0])
    return out if out.get("label") is not None or out.get("string_ids") else {}


SINK_SERIALIZER = re.compile(r"-><init>\(Ljava/lang/String;Ljava/lang/Object;\[Ljava/lang/annotation/Annotation;\)V$")
