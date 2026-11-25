"""compass-static 7.0: navigation guide per path, for a dynamic phase that drives the app to the target.

For every screen / app-shell path this adds three keys (the v5 keys stay unchanged):

  target_screen   1. the screen the target belongs to (screen id, route, destination, screen composable,
                     host activity) and how the target runs there
  screen_path     2. the screens from the entry point (launcher activity) to the target screen, one id each
  plan            3-7. one entry per screen on screen_path:
                     component   the component that moves on (to the next screen, or runs the target)
                     blockers    guards that must hold before that component works (GAPS-C engine, cslib/guards.py):
                                 placement (shown only if ...), data gate (enabled = ...), on-path (if inside
                                 the handler / target); each with the enabling component(s) on the same screen
                     actions     ordered steps with one of the 16 ACTIONS (resolve blockers, scroll, act)
                     root_layout the screen's root layout with its id (for detecting the screen)
                     layout      table of the screen's interactive components (id, widget, text, event, container,
                                 relation to the step's component: component / enabler / same-handler / other)
                     fingerprint texts and widget names that identify the screen at runtime

v7.1 also models the entries that open a first screen without a widget on a previous screen (the methods of
navigation.entry; `screen_path[0].then`, `entry`):
  entry.caller_kind  widget-handler (a lambda created outside every screen, e.g. bottom-bar tabs), auto (coroutine /
                     effect: a start resolver), intent (deep link), graph-start (NavGraph builder), unknown
  then.match / host  for a widget-handler: the lambda class (+ class id / id field) and where it is created
                     (`<app-shell>` when no screen composes the creator); the same lambda is added to the
                     app-shell screen_handlers
  then.capture       when one lambda opens several routes: {field, value} = the class id whose case holds the
                     navigate call, or capture null + candidates (number of creation sites to try)
  entry.siblings     every route the same method opens, with the pc and the guards (stage `entry`) on the
                     branch that reaches it (GAPS-C pass anchored at that pc)
and builds one app-level page_graph (summary): nodes = screens + <app-shell>; edges = widget, entry (shell /
auto / graph-start), deep-link and back edges; per screen the launch_chain from the first-run start route
(with {gap: true} hops where no edge exists) and `inbound` (auto-only when only auto entries open it);
page_graph.unconnected lists the screens whose chain needs a gap.

Ids are stable hashes of static facts (package, route, widget path, call site, event), so the same screen /
component gets the same id in every path and every run of the same APK:
  S<10 hex> screen, L<10 hex> root layout, C<10 hex> component.
"""
from __future__ import annotations

import collections
import hashlib
import re

from . import guards as G
from .dex import class_id_dispatch
from .route import is_shell, shell_activity

ACTIONS = {                      # the 16 action types a plan step can use
    "launch_app": "start the app from the launcher (adb shell am start -n <pkg>/<launcher activity>)",
    "start_component": "start a manifest component directly (adb command in `adb`)",
    "click": "tap the component",
    "long_click": "long-press the component",
    "double_click": "double-tap the component",
    "input_text": "type text into the text field (non-empty, valid for its checks)",
    "check": "set the checkbox / toggle to checked",
    "uncheck": "set the checkbox / toggle to unchecked",
    "toggle": "flip the switch",
    "select_option": "select an option (radio button, segmented button, dropdown / menu item, tab)",
    "set_slider": "move the slider to a value that satisfies the guard",
    "scroll_to": "scroll the container until the component is visible",
    "swipe": "swipe the component / pager",
    "drag": "drag the component",
    "press_back": "press the system back button (dismiss dialog / sheet, go back)",
    "wait": "no input: the target runs while the screen is shown (composition / effect); wait for it",
}

LAYOUTS = ("Scaffold", "Column", "Row", "Box", "LazyColumn", "LazyRow", "LazyVerticalGrid", "LazyHorizontalGrid",
           "LazyVerticalStaggeredGrid", "Surface", "Card", "ConstraintLayout", "ModalBottomSheet", "BottomSheetScaffold",
           "AlertDialog", "Dialog", "BasicAlertDialog", "ModalNavigationDrawer", "HorizontalPager", "VerticalPager",
           "FlowRow", "FlowColumn", "BoxWithConstraints", "NavigationSuiteScaffold", "ListDetailPaneScaffold")
SCROLLERS = ("LazyColumn", "LazyRow", "LazyVerticalGrid", "LazyHorizontalGrid", "LazyVerticalStaggeredGrid",
             "LazyHorizontalStaggeredGrid", "HorizontalPager", "VerticalPager")
SCROLL_MODS = ("ScrollKt;->verticalScroll", "ScrollKt;->horizontalScroll", "ScrollableKt;->scrollable")
SWIPE_HINTS = ("SwipeToDismiss", "swipeable", "anchoredDraggable", "SwipeToDismissBox", "Pager")
DRAG_HINTS = ("draggable", "detectDragGestures", "Reorderable", "dragAndDrop")
INTERACTIVE = ("click", "text-input", "toggle", "action")
EFFECTS = ("SideEffect", "DisposableEffect", "LaunchedEffect", "LifecycleResumeEffect", "LifecycleStartEffect",
           "LifecycleEventEffect")     # BackHandler / PredictiveBackHandler are user gestures (back), not effects
LIB_PREFIX = ("Landroidx/", "Landroid/", "Lkotlin/", "Lkotlinx/", "Ljava/", "Lorg/koin/", "Lcom/google/", "Ldagger/",
              "Lcoil/", "Lio/coil", "Lcom/ramcosta/composedestinations/scope/", "Lcom/ramcosta/composedestinations/result/")
TRANSIENT = ("loading", "sending", "generating", "regenerating", "submitting", "saving", "inprogress", "busy",
             "refreshing", "fetching", "processing", "pending", "deleting", "uploading")
LAYOUT_ALIASES = {"columnMeasurePolicy": "Column", "rowMeasurePolicy": "Row", "maybeCachedBoxMeasurePolicy": "Box",
                  "rememberBoxMeasurePolicy": "Box", "boxMeasurePolicy": "Box"}
BOOKKEEPING = ("Landroidx/compose/runtime/", "Landroidx/compose/ui/platform/", "Landroidx/lifecycle/")
GATED_KINDS = ("composition", "effect", "lambda", "ui-event-unresolved")     # v13: triggers without a resolved widget
VISIBILITY = ("DropdownMenu", "ExposedDropdownMenu", "AnimatedVisibility", "DropdownMenuPopup", "Popup",
              "ModalBottomSheet", "AnimatedContent", "Crossfade")           # receivers whose boolean / state gates content


class _Pk:
    """Package test: an exact package of the app's UI code, or anything under an activity's root package."""
    def __init__(self, exact: set, roots: set):
        self.exact, self.roots = exact, tuple(roots)

    def __contains__(self, p: str) -> bool:
        return p in self.exact or (bool(self.roots) and p.startswith(self.roots))

    def __bool__(self) -> bool:
        return bool(self.exact or self.roots)


def hid(prefix: str, *parts) -> str:
    return prefix + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:10]


def txt(x) -> str | None:
    """ui-tree / handler texts are a string or a list of strings (resolved resources)."""
    if isinstance(x, (list, tuple)):
        x = " | ".join(str(v) for v in x if v not in (None, ""))
    return x or None


def short(sig: str | None) -> str:
    return (sig or "").split("(")[0]


class Guide:
    """Built once per APK (after phase 2, in the parent). Everything is cached per route / component."""

    def __init__(self, nav, screens, pkg: str, main_activity: str | None, comps: dict, shell: str, entry: str):
        self.nav, self.screens, self.pkg, self.main = nav, screens, pkg, main_activity
        self.comps, self.SHELL, self.ENTRY = comps, shell, entry
        self.tree = nav.tree
        self.nodes = nav.tree["nodes"]
        self.node_idx = G.build_node_index(nav.tree)
        self.edges_graph = G.build_edges_graph(nav.tree)
        self._layout: dict = {}
        self._guards: dict = {}
        self._closure: dict = {}
        self._wpath: dict = {}                                    # component id -> widget path (not written)
        self._entry: dict = {}                                    # entry method -> entry model
        self._graph = None
        self.strtab = None
        self.clickables = None                       # v10: cslib.clickable.Clickables (set by the driver)
        self.used_strings: dict = {}

    # ------------------------------------------------------------------ ids
    def screen_id(self, route: str) -> str:
        return hid("S", self.pkg, route)

    def component_id(self, route: str, widget_path, call, event, param=None, instance=None) -> str:
        """v9: the handler parameter position is part of the id (one app widget can take several handlers:
        onOpen / onEdit / onDelete are different components to touch). v10: so is the instance (the lambdas the
        row's handler forwards to): one app composable called once per item (GoodTime's sheet `IconTextButton`
        for Labels / Stats / About ...) has the same widget path for every item; v9 merged them into one."""
        parts = [route, "/".join(widget_path or []), call or "", event or "", "" if param is None else f"p{param}"]
        if instance:
            parts.append(f"i{instance}")
        return hid("C", self.pkg, *parts)

    # ------------------------------------------------------------------ 1 + 6: screen identity, root layout
    def _first_layout(self, sig: str | None, depth=0, seen=None):
        """First layout emitted by the screen composable (or by the app composables it calls first)."""
        seen = seen or set()
        if not sig or sig in seen or depth > 4 or sig not in self.nodes:
            return None
        seen.add(sig)
        app_calls = []
        for e in sorted(self.nodes[sig].get("emits", []), key=lambda e: e.get("idx", 0)):
            nm, role = e.get("name") or "", e.get("role") or ""
            if nm in LAYOUTS or nm in LAYOUT_ALIASES or role.startswith("layout"):
                return {"layout": LAYOUT_ALIASES.get(nm, nm) or role, "in": short(sig), "at": f"{sig}#{e.get('idx')}",
                        "callee": short(e.get("callee"))}
            c = e.get("callee")
            if c in self.nodes and not e.get("named_by") and not c.startswith(LIB_PREFIX):
                app_calls.append(c)
        for c in app_calls[:4]:
            r = self._first_layout(c, depth + 1, seen)
            if r:
                return r
        return None

    def layout(self, route: str) -> dict:
        """The screen's root layout, interactive components (with ids) and text fingerprint."""
        if route in self._layout:
            return self._layout[route]
        sid = self.screen_id(route)
        d = self.nav.by_route.get(route)
        sc = self.nav.screen_of.get(route)
        root = self._first_layout(sc) or self._first_layout(d.content.get("method") if d else None)
        rows = [r for r in (self.screens.rows(route) if route != self.ENTRY else [])       # v13: the shell has rows
                if isinstance(r, dict) and "widget" in r]
        comps, seen, effects = [], set(), collections.Counter()
        for r in rows:
            w = r["widget"]
            if (w.get("label") or "").split("-")[0] in EFFECTS or (r.get("kind") not in INTERACTIVE and
                                                                   not (r.get("lambda") or {}).get("class")):
                effects[w.get("label") or r.get("kind")] += 1
                continue
            cid = self.component_id(route, w.get("path"), r.get("call"), r.get("kind"),
                                    (r.get("handler_param") or {}).get("position"), instance_of(r.get("lambda")))
            if cid in seen:
                continue
            seen.add(cid)
            self._wpath[cid] = w.get("path") or []
            pn = r.get("_path_nodes") or []
            text = txt(w.get("text")) or next((txt(x.get("text")) for x in reversed(pn) if txt(x.get("text"))), None)
            app = next((x.get("label") for x in reversed(pn[:-1]) if x.get("kind") == "composable"), None)
            lam = r.get("lambda") or {}
            act_t = action_type(r.get("kind"), w.get("label"), app, r, self)
            loc = self.locators(w.get("path"))
            click = self.clickables.of(r) if self.clickables is not None else None       # v10
            lab = self.label_v10(w, pn, loc, click)
            ctype = self.type_v10(w.get("label"), app, r.get("kind"), click)
            if lab.get("label") and ctype == "lazy-list-item" and str(lab.get("label_from", "")).startswith("content"):
                # v12: a list container's "label" is the first item's text, not the item to tap (Seal: download
                # format hop labelled "Look & feel")
                lab = {"context_text": lab["label"]}
            if not lab.get("label") and ctype == "lazy-list-item":
                lab = {**lab, "label_source": "dynamic", "label_note": "list item content (app data): tap an item of this list"}
            old_match = [{"class": lam.get("class"), "class_id": lam.get("class_id"),
                          "id_field": self._id_field(lam["class"]) if lam.get("class_id") is not None else None}] \
                if lam.get("class") else None
            comps.append({k: v for k, v in {
                "component_id": cid, "screen": route, "event": r.get("kind"), "interactive": r.get("kind") in INTERACTIVE,
                "widget": w.get("label"), "app_widget": app, "role": role_of(w.get("label"), app),
                "type": ctype,
                **lab, **self.smali_of(r, w, pn, lam),
                "clickable": clickable_record(click),
                "gesture": gesture_of(r.get("kind"), w.get("label"), path=w.get("path"), action=act_t)[0],
                "test_tags": loc["test_tags"], "content_descriptions": loc["content_descriptions"],
                "container": self.container_of(route, w.get("path")),
                "match": click_matchers(click, self._id_field, old_match),
                "text": text, "action": act_t,
                "layouts": self.containers(w.get("path")),
                "scrollable_container": self.scroll_container(w.get("path")),
                "handler_class": lam.get("class"), "handler_class_id": lam.get("class_id"),
                "handler_param": (r.get("handler_param") or {}).get("position"),
                "instance": instance_of(r.get("lambda")),
                "call": short(r.get("call"))}.items() if v not in (None, [], "")})
        # v10: matchers that pick THIS component on the screen. A click lambda shared by sibling items (one app
        # composable called per item: GoodTime's sheet IconTextButton `t4#24`) is on every item's node; when a
        # component also has a matcher no other component of the screen has (its forwarded `ns2#k`), only the unique
        # ones are kept (the shared ones move to `shared_match`), so the agent tags one node, not all items.
        # (v12 note: counting per clickable call site instead made a click lambda inside a shared row composable look
        # unshared - Jotter / Seal settings rows were tagged on the first row of the screen; per component it stays)
        cnt = collections.Counter((m["class"], m.get("class_id")) for c in comps for m in c.get("match") or []
                                  if m.get("detect") in ("onClick", "captured"))
        for c in comps:
            ms = c.get("match") or []
            if len(ms) < 2:
                continue
            low = min(cnt.get((m["class"], m.get("class_id")), 0) for m in ms)
            keep = [m for m in ms if cnt.get((m["class"], m.get("class_id")), 0) == low]
            if len(keep) < len(ms):                   # the least shared matchers pick this component's node
                c["shared_match"] = [m for m in ms if m not in keep]
                c["match"] = keep
        # ordinal among the components that share one handler (same lambda class + class id)
        groups = collections.defaultdict(list)
        for c in comps:
            groups[(c.get("handler_class"), c.get("handler_class_id"))].append(c)
        for (hc, _), gl in groups.items():
            for i, c in enumerate(gl):
                c["ordinal"], c["same_handler"] = i, len(gl)
        # dropdown items: the opener = the click component sharing the longest widget-path prefix, outside it
        for c in comps:
            if (c.get("container") or {}).get("type") == "dropdown":
                best = max((x for x in comps if x is not c and x.get("event") == "click"
                            and (x.get("container") or {}).get("type") != "dropdown"),
                           key=lambda x: common_prefix(self._wpath.get(x["component_id"]), self._wpath.get(c["component_id"])),
                           default=None)
                c["container"]["opener_component_id"] = best["component_id"] if best else None
        texts = sorted({c["text"] for c in comps if c.get("text")} |
                       {txt(x.get("text")) for r in rows for x in (r.get("_path_nodes") or []) if txt(x.get("text"))})
        out = {"screen_id": sid, "route": route,
               "root_layout": ({"layout_id": hid("L", sid, root["at"]), **root} if root else
                               {"layout_id": hid("L", sid, sc or route), "layout": None, "in": short(sc)}),
               "components": comps,
               "effects": dict(effects),
               "fingerprint": {"route": route, "destination_class": d.registration.get("class") if d else None,
                               "screen_composable": short(sc), "texts": texts[:40],
                               "widgets": sorted({c["widget"] for c in comps if c.get("widget")})}}
        self._layout[route] = out
        return out

    # ------------------------------------------------------------------ v9: labels + smali of a component
    def string_res(self, rid) -> dict | None:
        """String resource id -> {id, name, value (default locale), labels {locale: value}} (cached; collected
        into the file's top-level `strings` table)."""
        key = rid if isinstance(rid, str) else hex(rid)
        if key in self.used_strings:
            return self.used_strings[key]
        if key.startswith("Res.string."):                     # Compose Multiplatform resource
            from .compose_res import COMPOSE
            rec = COMPOSE.record(key[11:]) if COMPOSE else None
        else:
            rec = self.strtab(int(key, 16)) if self.strtab else None
        self.used_strings[key] = rec
        return rec

    # ------------------------------------------------------------------ v10: the clickable's own label / type
    def label_v10(self, w: dict, pn: list, loc: dict, click: dict | None) -> dict:
        """v10: the label INSIDE the clickable: the clickable's content (widget call args, content lambda, or for
        `Modifier.clickable` the first Text / Icon after it), then the widget's own text and content texts. A text of
        an enclosing app composable (v9 `label_from: ancestor`) is not the component's label: it is kept as
        `context_text` only (v9 labelled Habitized's Continue box "Onboarding Image", a sibling Image)."""
        from .clickable import click_label
        texts = [t for t in (w.get("text") or []) if isinstance(t, str) and t.strip()]
        if texts and ";->" in (w.get("label") or "") and click and click.get("how") in ("param", "wrapper"):
            # v12: an app composable called with its own texts (`SettingItem(title = .., description = ..)`, a list
            # item): these args are the item's label. The label found inside the composable's body can belong to
            # another R8-merged case (Seal: "appearance" item labelled with a subtitle-dialog text)
            return {"label": texts[0], "label_source": "call-site", "label_from": f"call args {w.get('node_id')}"}
        cl = click_label(click, self.string_res)
        if cl:
            return cl
        lab = self.label_info(w, pn, loc) if not (click and click.get("kind") == "modifier") else {}
        app_row = ";->" in (w.get("label") or "") or w.get("note", "").startswith("handler used inside")
        if click and click.get("label_ambiguous") and str(lab.get("label_from", "")).startswith("content"):
            lab = {"context_text": lab.get("label")} if lab.get("label") else {}    # merged content: not trusted
        if lab.get("label_from") == "ancestor" or (app_row and (click is None or click.get("how") in ("param", "wrapper"))
                                                    and lab.get("label_from", "") != "clickable"):
            ctx = lab.get("label")
            lab = {}
            if loc.get("content_descriptions"):
                lab = {"label": loc["content_descriptions"][0], "label_source": "content-description"}
            elif loc.get("test_tags"):
                lab = {"label": loc["test_tags"][0], "label_source": "test-tag"}
            if ctx:
                lab["context_text"] = ctx
        return lab

    @staticmethod
    def type_v10(widget, app, event, click: dict | None) -> str:
        if click:
            if click["kind"] == "modifier":
                return "clickable"
            if click["kind"] == "dialog":
                return "dialog"
            if click["kind"] == "back":
                return "back"
            t = component_type(click.get("widget"), None, None)
            if t not in ("unknown", "app-composable", "callback"):
                return t
        return component_type(widget, app, event)

    def label_info(self, w: dict, pn: list, loc: dict) -> dict:
        """The component's label: a hard-coded string (`label`, source `literal`) or string resources
        (`string_ids` + `labels` = default values; per-locale values in the top-level `strings` table), from
        the widget call, its content (Button { Text(..) }), or up to 3 enclosing app composables; else its
        contentDescription / testTag literals."""
        srcs = [("widget", w)] + [("content", c) for c in w.get("child_texts") or []] + \
               [("ancestor", x) for x in reversed(pn[-4:-1])]
        for where, x in srcs:
            texts = x.get("text") or []
            texts = [texts] if isinstance(texts, str) else list(texts)
            res = x.get("text_res") or []
            if not texts:
                continue
            lits = [t for t in texts[:len(texts) - len(res)] if t not in (None, "")]
            out = {"label_from": where if where != "content" else f"content {x.get('label')}"}
            if lits:
                out.update(label=lits[0], label_source="literal")
                if len(lits) > 1:
                    out["literals"] = lits[:6]
            if res:
                recs = [self.string_res(r) for r in res[:6]]
                out["string_ids"] = [r for r in res[:6]]
                out["string_names"] = [(x or {}).get("name") for x in recs]
                out["labels"] = [(x or {}).get("value") for x in recs]
                out.setdefault("label_source", "string-resource")
                out.setdefault("label", out["labels"][0])
            return out
        if loc.get("content_descriptions"):
            return {"label": loc["content_descriptions"][0], "label_source": "content-description"}
        if loc.get("test_tags"):
            return {"label": loc["test_tags"][0], "label_source": "test-tag"}
        return {}

    def smali_of(self, r: dict, w: dict, pn: list, lam: dict) -> dict:
        """Smali signatures of a component: the library widget composable it calls, the call site, the nearest
        enclosing app composable, and its handler lambda (class, R8 class id, invoke method, creation site)."""
        app_sig = next((x.get("id") for x in reversed(pn[:-1]) if x.get("kind") == "composable" and x.get("id")), None)
        h = {k: v for k, v in {"class": lam.get("class"), "class_id": lam.get("class_id"),
                               "id_field": self._id_field(lam["class"]) if lam.get("class") and lam.get("class_id") is not None else None,
                               "method": (lam.get("body") or {}).get("method"),
                               "created_at": lam.get("created_at")}.items() if v is not None}
        return {k: v for k, v in {"widget_smali": r.get("call"), "call_site": w.get("node_id"),
                                  "app_widget_smali": app_sig.split("@")[0] if app_sig else None,
                                  "handler": h or None}.items() if v}

    def locators(self, widget_path) -> dict:
        """Literal locators on the widget's own composables: Modifier.testTag strings (names kept) and the
        contentDescription literals of Icon / Image calls."""
        tags, descs = [], []
        for sh in (widget_path or [])[-3:]:
            for full in self.node_idx.get(sh, [])[:1]:
                for e in self.nodes.get(full, {}).get("emits", []):
                    if (e.get("name") or "").split("-")[0] in ("Icon", "Image", "AsyncImage"):
                        for a in e.get("args", []):
                            src = str(a.get("src") or "")
                            if a.get("type") == "Ljava/lang/String;" and src.startswith('str "') and len(src) > 6:
                                descs.append(src[5:-1])
                tags += self._test_tags(full)
        return {"test_tags": sorted(set(tags)) or None, "content_descriptions": sorted(set(descs)) or None}

    def _test_tags(self, sig: str) -> list[str]:
        if not hasattr(self, "_tt"):
            self._tt = {}
        if sig in self._tt:
            return self._tt[sig]
        out, m = [], self.nav.dex.get(sig)
        if m is not None:
            from .dex import track
            val = None
            for i in m.ins:
                if i.op.startswith("invoke") and ("testTag" in (i.arg or "") or "TestTag" in (i.arg or "")) and len(i.regs) > 1:
                    val = val or track(m)
                    v = val(i.k, i.regs[1])
                    if v and v[0] == "str":
                        out.append(v[1])
        self._tt[sig] = out
        return out

    def container_of(self, route: str, widget_path) -> dict | None:
        """The innermost special container on the widget path (dialog, bottom-sheet, dropdown, lazy-list), from the
        library layouts the path's app composables emit; else the destination itself when it is a dialog / sheet."""
        found = None
        wp = list(widget_path or [])
        for i, sh in enumerate(wp):
            nxt = wp[i + 1] if i + 1 < len(wp) else None
            for full in self.node_idx.get(sh, [])[:1]:
                for e in self.nodes.get(full, {}).get("emits", []):
                    nm = (e.get("name") or "").split("-")[0]
                    t = CONTAINERS.get(nm)
                    if not t or nxt is None:
                        continue
                    # only a container the widget sits in: the next element of the widget path is reached
                    # through this emit (its callee, or one of the content lambdas it is handed)
                    via = [e.get("callee")] + list(e.get("content") or []) + \
                        [str(x.get("src", "")).split(" ", 1)[-1] for x in e.get("args", []) if "new-instance" in str(x.get("src"))]
                    if any(v and (short(v) == nxt or v.split("->")[0] == nxt.split("->")[0]) for v in via):
                        found = {"type": t, "widget": nm, "in": sh}
        if found:
            if found["type"] == "lazy-list":
                found["needs"] = "scroll"
            return found
        d = self.nav.by_route.get(route)
        k = (getattr(d, "kind", "") or "").lower() if d else ""
        if "dialog" in k or "dialog" in route.lower():
            return {"type": "dialog", "widget": "destination", "in": route}
        if "sheet" in k or "sheet" in route.lower():
            return {"type": "bottom-sheet", "widget": "destination", "in": route}
        return None

    def containers(self, widget_path) -> list[str]:
        """Layouts between the screen and the widget (library layouts named in the ui-tree emits of each app
        composable on the widget path)."""
        out = []
        for sh in widget_path or []:
            for full in self.node_idx.get(sh, [])[:1]:
                for e in self.nodes.get(full, {}).get("emits", []):
                    nm = e.get("name") or ""
                    if nm in LAYOUTS and nm not in out:
                        out.append(nm)
        return out

    def scroll_container(self, widget_path) -> str | None:
        for sh in widget_path or []:
            for full in self.node_idx.get(sh, [])[:1]:
                for e in self.nodes.get(full, {}).get("emits", []):
                    nm, cal = e.get("name") or "", e.get("callee") or ""
                    if nm in SCROLLERS:
                        return nm
                    if any(m in cal for m in SCROLL_MODS):
                        return "verticalScroll" if "vertical" in cal else "horizontalScroll" if "horizontal" in cal \
                            else "scrollable"
        return None

    # ------------------------------------------------------------------ 4: blockers
    def blockers(self, route: str, step_path: dict) -> tuple[list[dict], str]:
        """GAPS-C guards of one step (placement + data gate + on-path), relabelled for the plan."""
        trig = step_path.get("trigger") or {}
        key = (route, "/".join(trig.get("widget_path") or []), trig.get("call"), trig.get("kind"),
               tuple(x.get("unit") for x in step_path.get("sequence") or []))
        if key in self._guards:
            return self._guards[key]
        try:
            rec = G.analyse_path({**step_path, "trigger": {**trig, "screen": route}}, self.nav.dex, self.tree,
                                 self.node_idx, self.edges_graph)
            gl, verdict = rec["guards"], rec["verdict"]
        except Exception as ex:                                  # never lose the path over a guard
            gl, verdict = [{"category": "error", "detail": repr(ex), "variable": "", "stage": "analysis"}], "ERROR"
        if trig.get("kind") in GATED_KINDS or not trig.get("widget_path"):
            # v13: no widget path to scan (the target runs on composition / an effect / an unresolved lambda): the
            # conditions on the chain's own composable edges are what keeps it from running
            try:
                seen_g = {(g.get("where"), g.get("pc"), g.get("category")) for g in gl}
                extra = [g for g in self.gate_guards(step_path.get("sequence") or [])
                         if (g.get("where"), g.get("pc"), g.get("category")) not in seen_g]
                gl = gl + extra
                if extra and verdict == "UNGUARDED":
                    verdict = G._verdict(gl)
            except Exception as ex:
                gl = gl + [{"category": "error", "detail": "gates: " + repr(ex), "variable": "", "stage": "analysis"}]
        out = []
        for g in gl:
            if g.get("category") == "loop":
                continue
            reads = [str(x[1]) for x in (g.get("sources") or []) if len(x) > 1 and "->" in str(x[1])]
            if reads and all(r.startswith(BOOKKEEPING) for r in reads) or "Composer" in str(g.get("variable") or ""):
                continue                                         # remember / composer bookkeeping, not app state
            obs, exp = observe_of(g)
            out.append({k: v for k, v in {
                "blocker_set_id": hid("B", self.pkg, g.get("where"), g.get("detail"), g.get("required")),
                "observe": obs, "expected": exp,
                "stage": g.get("stage"), "category": g.get("category"), "condition": g.get("detail"),
                "variable": g.get("variable"), "required": g.get("required"), "shape": g.get("shape"),
                "blocking": g.get("blocking", True), "where": g.get("where"), "where_name": g.get("where_name"),
                "controls": g.get("controls"), "pc": g.get("pc"),
                "reads": sorted({s[1] for s in (g.get("sources") or []) if len(s) > 1 and "->" in str(s[1])}),
                # v13: every field the condition depends on: fields of parameters / captured objects, and the
                # fields its getters read (`state.getShowDialog()` -> `showDialog$delegate`)
                "state_reads": self.state_reads(g), "lifted_from": g.get("lifted_from")
            }.items() if v not in (None, [], "") or k in ("observe", "expected")})
            nd = needs_of(out[-1], exp)
            if nd:
                out[-1]["needs"] = nd
        self._guards[key] = (out, verdict)
        return out, verdict

    def closure(self, cls: str | None, depth=4) -> dict:
        """What a handler can change: fields written, classes constructed, methods called (app code only,
        up to `depth` calls from the lambda class)."""
        if not cls:
            return {"writes": set(), "news": set(), "calls": set(), "state_writes": set()}
        if cls in self._closure:
            return self._closure[cls]
        dex = self.nav.dex
        writes, news, calls, swrites = set(), set(), set(), set()
        todo = [(m.sig, 0) for m in dex.methods(cls)] if hasattr(dex, "methods") else []
        seen = set()
        while todo:
            sig, d = todo.pop()
            if sig in seen:
                continue
            seen.add(sig)
            m = dex.get(sig)
            if m is None:
                continue
            held: dict[str, str] = {}                # register -> the field its object was read from
            for i in m.ins:
                if i.op.startswith(("iput", "sput")):
                    writes.add(i.arg)
                elif i.op == "new-instance":
                    news.add(i.arg)
                elif i.op.startswith("invoke") and "->" in (i.arg or ""):
                    calls.add(i.arg)
                    c = i.arg.split("->")[0]
                    if d < depth and not c.startswith(("Ljava/", "Lkotlin/", "Landroidx/", "Landroid/", "Lkotlinx/")):
                        todo.append((i.arg, d + 1))
                    # v13: a mutator call on an object read from a field changes that field's state: Compose
                    # `MutableState.setValue(v)` (`var x by mutableStateOf()`), a state list / map `add` / `put`,
                    # a StateFlow `setValue` (R8 renames them: the shape counts - a receiver from a field, at
                    # least one argument, returns void or boolean)
                    if not i.op.startswith("invoke-static") and len(i.regs) >= 2 and i.regs[0] in held \
                            and i.arg.rsplit(")", 1)[-1] in ("V", "Z"):
                        swrites.add(held[i.regs[0]])
                if i.op.startswith(("iget-object", "sget-object")) and i.regs:
                    held[i.regs[0]] = i.arg
                elif i.op.startswith("move-object") and len(i.regs) == 2:
                    if i.regs[1] in held:
                        held[i.regs[0]] = held[i.regs[1]]
                    else:
                        held.pop(i.regs[0], None)
                elif i.regs and not i.op.startswith(("invoke", "if-", "iput", "sput", "aput", "return", "throw",
                                                        "monitor", "goto", "check-cast")):
                    held.pop(i.regs[0], None)
        self._closure[cls] = {"writes": writes, "news": news, "calls": calls, "state_writes": swrites}
        return self._closure[cls]

    def app_packages(self, route: str) -> set:
        """v13: packages that hold the app's own UI code: those of the handler lambdas of the screen's components,
        of the manifest activities and of the screens' composables (no name list: under R8 library classes move
        to short packages, the app's handlers and activities stay together). Empty when that says nothing (one
        package for everything)."""
        key = ("pkgs", route)
        if key not in self._closure:
            pk = lambda c: c.rsplit("/", 1)[0] + "/" if c and "/" in c else None  # noqa: E731
            cl = {c.get("handler_class") for c in self.layout(route)["components"]} | set(self.screens.activities) | \
                {(x or "").split("->")[0] for x in self.nav.screen_of.values()}
            out = {pk(c) for c in cl if c} - {None}
            # an activity package also covers its sub-packages (`.../screen/main/` -> the app's root package)
            roots = set()
            for a in self.screens.activities:
                parts = a.strip("L;").split("/")
                if len(parts) >= 3 and not a.startswith(("Landroidx/", "Lcom/google/", "Lkotlin")):
                    roots.add("L" + "/".join(parts[:3]) + "/")
            self._closure[key] = (out, roots)
        out, roots = self._closure[key]
        return _Pk(out, roots)

    def hub_fields(self, route: str) -> set:
        """v13: fields that say nothing about which component changes a state: fields of the Compose runtime
        (the Composer's own classes; R8 renames them, so no name test), and fields that the handlers of many
        components of the screen write (snapshot / state-object internals every `state.value = x` touches)."""
        key = ("hubs", route)
        if key not in self._closure:
            comps = self.layout(route)["components"]
            cnt = collections.Counter()
            for cls in {c.get("handler_class") for c in comps if c.get("handler_class")}:
                cl = self.closure(cls)
                for f in cl["writes"] | cl["state_writes"]:
                    cnt[f] += 1
            n = len({c.get("handler_class") for c in comps if c.get("handler_class")})
            lim = max(4, int(0.15 * n))
            hubs = {f for f, k in cnt.items() if k > lim}
            comp = self.tree.get("composer")
            rt = set(self.nav.B.H.descendants(comp)) | {comp} if comp else set()
            hubs |= {f for f in cnt if f.split("->")[0] in rt}
            self._closure[key] = (hubs, rt)
        hubs, rt = self._closure[key]
        return hubs

    def getter_fields(self, sig: str, depth: int = 2) -> set:
        """Fields an app getter reads (also through the same-class helpers it calls): what a condition on its
        result depends on."""
        key = ("getter", sig)
        if key in self._closure:
            return self._closure[key]
        out, m = set(), self.nav.dex.get(sig)
        self._closure[key] = out
        if m is None or len(m.ins) > 60:
            return out
        for i in m.ins:
            if i.op.startswith(("iget", "sget")):
                out.add(i.arg)
            elif depth > 0 and i.op.startswith("invoke") and "->" in (i.arg or "") and \
                    not i.arg.startswith(("Ljava/", "Lkotlin/", "Landroidx/compose/", "Landroid/", "Lkotlinx/")):
                out |= self.getter_fields(i.arg, depth - 1)
        return out

    def state_reads(self, g: dict) -> list[str]:
        """v13: fields (`Lcls;->name TYPE`) a raw guard depends on."""
        out = set()
        for s_ in g.get("sources") or []:
            for x in list(s_)[1:]:
                x = str(x)
                if "->" not in x or x.startswith(BOOKKEEPING):
                    continue
                if "(" in x:
                    out |= {f for f in self.getter_fields(x) if not f.startswith(BOOKKEEPING)}
                elif " " in x:
                    out.add(x)
        return sorted(out)[:12]

    def gates_of(self, seq: list) -> list[dict]:
        """v13: the UI gates of a call chain, outermost first: the edges that only run in some UI state. `unit` is
        the first unit behind the gate (a call-chain probe there tells the dynamic part the gate was passed), `k`
        its index in `call_sequence` (0 = target).
          cond      a composable calls the next one under a condition
          content   a composable hands the next unit to a widget as composable content (dialog / menu / sheet /
                    list item / pager page: composed when that widget shows it)
          event     a composable hands a plain lambda to a widget / effect: it runs on that widget's event
          callback  code outside composition creates the lambda: it runs when its receiver calls it"""
        out, n = [], len(seq)
        composer = self.tree.get("composer")
        for k, e in enumerate(seq[:-1]):
            why, nxt = e.get("edge_to_next") or "", seq[k + 1]
            c_ui, v_ui = e.get("method") in self.nodes, nxt.get("method") in self.nodes
            kind = None
            if why.startswith(("creates", "captured")):
                kind = "content" if (c_ui and v_ui) else "event" if c_ui else "callback"
            elif why == "call" and c_ui and e.get("call_pc") is not None:
                key = ("scan", e.get("unit"))
                if key not in self._closure:
                    gs = G.GuardScan(self.nav.dex, e["method"], composer, tuple(e["region"]) if e.get("region") else None)
                    self._closure[key] = gs if gs.ok else None
                gs = self._closure[key]
                ins = next((i for i in gs.m.ins if i.pc == e["call_pc"]), None) if gs else None
                if ins is not None and any(g.get("category") != "loop" and
                                           not str(g.get("variable") or "").startswith("Landroidx/compose/runtime/")
                                           for g in gs.guards_of(ins.k)):
                    kind = "cond"
            if kind:
                out.append({"k": n - 2 - k, "kind": kind, "unit": nxt.get("unit")})
        return out

    def _arg_reg(self, ins, idx: int) -> str | None:
        """Register holding parameter `idx` at an invoke (wide types take two registers)."""
        try:
            p = G.params_of("(" + ins.arg.split("(", 1)[1])
        except Exception:
            return None
        regs = ins.regs[(0 if ins.op.startswith("invoke-static") else 1):]
        ri = 0
        for k, t in enumerate(p):
            if ri >= len(regs):
                return None
            if k == idx:
                return regs[ri]
            ri += 2 if t in ("J", "D") else 1
        return None

    def gate_guards(self, seq: list) -> list[dict]:
        """v13: raw guards (stage `composition`) on the composable edges of a call chain (outermost first): a
        conditional call of the next composable (`if (show) Dialog()`), and the call that receives the next content
        lambda (its own guards, and the boolean it is given: `DropdownMenu(expanded = ..)`, `AnimatedVisibility(visible
        = ..)`). A condition on a parameter is lifted to the caller's argument (state hoisting: `Sheet(show =
        state.showSheet)`), so the state it reads is known."""
        dex, composer, out = self.nav.dex, self.tree.get("composer"), []
        scans: dict = {}

        def scan(e):
            key = e.get("unit")
            if key not in scans:
                gs = G.GuardScan(dex, e["method"], composer, tuple(e["region"]) if e.get("region") else None)
                scans[key] = gs if gs.ok else None
            return scans[key]

        def lift(k: int, idx: int, depth: int) -> list:
            """Sources of parameter `idx` of chain unit k, read at the call site in unit k-1 (a boolean built by
            a branch there -> that branch's sources; a parameter of unit k-1 again -> one level further up)."""
            if k <= 0 or depth > 3:
                return []
            up = seq[k - 1]
            if (up.get("edge_to_next") or "") != "call" or up.get("call_pc") is None:
                return []
            ugs = scan(up)
            uins = next((i for i in ugs.m.ins if i.pc == up["call_pc"]), None) if ugs else None
            upos = ugs.flow.pos.get(uins.k) if uins is not None else None
            reg = self._arg_reg(uins, idx) if upos is not None else None
            if not reg:
                return []
            srcs = [tuple(x) for x in ugs.tr.sources(upos, reg)]
            if {x[0] for x in srcs} <= {"const", "unknown", "op"} and len({x[1] for x in srcs if x[0] == "const" and len(x) > 1}) > 1:
                srcs = [tuple(x) for bg in ugs._branch_boolean(upos, reg, uins.pc) for x in bg.get("sources") or []]
            out_ = []
            for x in srcs:
                if x and x[0] == "param" and len(x) > 1:
                    out_ += lift(k - 1, int(x[1]), depth + 1)
                elif x and x[0] not in ("const", "unknown", "changed-mask", "composer", "op", "this", "trace-check"):
                    out_.append(list(map(str, x)))
            return out_
        for k, e in enumerate(seq[:-1]):
            sig, pc = e.get("method"), e.get("call_pc")
            if sig not in self.nodes or pc is None:
                continue                                           # composables and content lambdas only
            gs = scan(e)
            ins = next((i for i in gs.m.ins if i.pc == pc), None) if gs else None
            if ins is None:
                continue
            nxt, why = seq[k + 1], e.get("edge_to_next") or ""
            meta = {"stage": "composition", "where": short(sig), "where_name": short(sig), "controls": short(nxt.get("method"))}
            raw = list(gs.guards_of(ins.k))
            if why.startswith(("creates", "captured")):
                cls = why.split(" ")[1] if " " in why else None
                rc = next((em for em in self.nodes[sig].get("emits", [])
                           if nxt.get("method") in (em.get("content") or []) or
                           any(h.get("src") == f"new-instance {cls}" for h in (em.get("handlers") or []) + (em.get("args") or []))),
                          None)
                if rc is not None and rc.get("idx") is not None and rc["idx"] != ins.k:
                    raw += gs.guards_of(rc["idx"])
                    if (rc.get("name") or "").split("-")[0] in VISIBILITY and rc.get("callee") and "(" in rc["callee"]:
                        raw += gs.gate_at(rc["idx"], "(" + rc["callee"].split("(", 1)[1])
            for g in raw:
                if g.get("category") == "loop":
                    continue
                g = dict(g)
                # lift `param#N` conditions to the caller's argument, up the chain (state hoisting)
                more = []
                for s_ in [x for x in g.get("sources") or [] if x and x[0] == "param" and len(x) > 1]:
                    try:
                        more += lift(k, int(s_[1]), 0)
                    except Exception:
                        pass
                if more:
                    g["sources"] = list(g.get("sources") or []) + more
                    g["lifted_from"] = short(seq[k - 1].get("method"))
                out.append({**g, **meta})
        return G._dedupe(out)

    def enablers(self, route: str, blocker: dict, comp_id: str | None) -> list[dict]:
        """Components on the same screen whose handler changes the state a blocker reads: it writes a
        field the guard reads, constructs the class that holds it (state copy), or calls the getter's
        class setter. Text guards (emptiness / length) also match the screen's text fields."""
        reads = blocker.get("reads") or []
        # v13: field refs are `Lcls;->name TYPE` (the old `":" in r` test never matched, so no enabler was ever
        # found by a field write); `state_reads` adds the fields behind getters, parameters and captured objects
        fields = {r for r in reads if " " in r and "(" not in r} | set(blocker.get("state_reads") or [])
        fields -= self.hub_fields(route)
        pk = self.app_packages(route)
        if pk:                                   # app state only: library internals are not what a widget "enables"
            fields = {f for f in fields if f.split("->")[0].rsplit("/", 1)[0] + "/" in pk or
                      f.split("->")[0].split("$")[0].rsplit("/", 1)[0] + "/" in pk}
        holders = {r.split("->")[0] for r in reads}
        out = []
        for c in self.layout(route)["components"]:
            if c["component_id"] == comp_id:
                continue
            cl = self.closure(c.get("handler_class"))
            why = None
            if fields & cl["writes"]:
                why = "writes " + ", ".join(sorted(fields & cl["writes"]))[:200]
            elif fields & cl["state_writes"]:
                why = "writes state " + ", ".join(sorted(fields & cl["state_writes"]))[:200]
            elif holders & cl["news"]:
                why = "creates the state holder " + ", ".join(sorted(holders & cl["news"]))[:200]
            elif any(x.split("->")[0] in holders for x in cl["calls"] if "-><init>" in x or "copy" in x):
                why = "copies the state holder"
            elif c.get("event") == "text-input" and blocker.get("category") in ("emptiness", "string", "length",
                                                                               "enabled-gate") \
                    and any(k in (blocker.get("condition") or "").lower() for k in ("empty", "blank", "length", "text")):
                why = "text field (guard checks text)"
            if why:
                rank = (0 if why.startswith("writes ") and not why.startswith("writes state") else
                        1 if why.startswith(("text field", "writes state")) else 2,
                        -common_prefix(self._wpath.get(c["component_id"]), self._wpath.get(comp_id)),
                        0 if c.get("event") in ("toggle", "text-input") else 1)
                out.append({"component_id": c["component_id"], "action": resolve_action(c, blocker),
                            "widget": c.get("widget"), "text": c.get("text"), "why": why, "_r": rank})
        out.sort(key=lambda x: x["_r"])
        for x in out:
            x.pop("_r")
        return out[:6]

    # ------------------------------------------------------------------ 2 + 3 + 5: plan of one path
    def screen_step(self, i: int, route: str, act: dict | None, step_path: dict | None, goal: str, nxt: str | None):
        lay = self.layout(route)
        comp = None
        if act:
            comp_id = (self.component_id(route, act.get("widget_path"), act.get("call"), act.get("event"), act.get("handler_param"),
                                         act.get("instance"))
                       if act.get("widget_path") else None)
            known = next((c for c in lay["components"] if c["component_id"] == comp_id), None) if comp_id else None
            if comp_id and not known:                 # v10: named rows drop handler_param: match call + instance + path
                cands = [c for c in lay["components"] if c.get("call") == short(act.get("call")) and
                         c.get("event") == act.get("event") and c.get("instance") == act.get("instance") and
                         self._wpath.get(c["component_id"]) == list(act.get("widget_path") or [])]
                if len(cands) == 1:
                    known, comp_id = cands[0], cands[0]["component_id"]
            g_, runs = gesture_of(act.get("event"), act.get("widget"), act.get("kind"), act.get("received_by"),
                                  act.get("widget_path"))
            act["gesture"] = g_                                   # S6: on the v5 trigger / nav action itself
            if act.get("kind") == "lambda":
                act["runs_when"] = runs
            loc = self.locators(act.get("widget_path"))
            cand = None
            if act.get("kind") == "ui-event-unresolved":
                rb = short((act.get("received_by") or {}).get("callee"))
                cand = [c["component_id"] for c in lay["components"]
                        if rb and rb in (self._wpath.get(c["component_id"]) or [])] or None
            comp = {k: v for k, v in {
                "component_id": comp_id, "kind": act.get("kind"), "event": act.get("event"),
                "gesture": g_, "runs_when": runs, "role": role_of(act.get("widget"), act.get("app_widget")),
                "ordinal": 0 if act.get("widget") else None, "same_handler": act.get("same_handler_widgets") or
                (1 if act.get("widget") else None),
                "test_tags": loc["test_tags"], "content_descriptions": loc["content_descriptions"],
                "container": self.container_of(route, act.get("widget_path")) if act.get("widget_path") else None,
                "widget": act.get("widget"), "app_widget": act.get("app_widget"), "text": txt(act.get("text")),
                "widget_composable": short(act.get("widget_composable")), "widget_path": act.get("widget_path"),
                "in_layout": bool(known),
                "match": act.get("match"), "handler": (act.get("handler") or {}).get("class")}.items()
                if v not in (None, [], "")}
            if act.get("kind") == "ui-event-unresolved":
                comp["candidates"] = cand                          # S7: layout components inside received_by
        bl, verdict = self.blockers(route, step_path) if step_path else ([], "UNGUARDED")
        for b in bl:
            if not b.get("blocking", True):
                continue
            b["user_input"] = user_input(b)
            if not b["user_input"] and b.get("stage") == "composition":
                # v13: a composable shown only in some UI state (`if (selected != null) Dialog()`): a null check
                # here is a state a user sets by acting, when a component of the screen changes what it reads
                en = self.enablers(route, b, comp and comp.get("component_id"))
                en = [x for x in en if x["why"].startswith("writes")]
                if en:
                    b["user_input"], b["enabled_by"], b["resolve"] = True, en, en[0]["action"]
                    continue
            if not b["user_input"]:
                b["resolve"] = "wait"                           # data / async state, not a user input
                continue
            en = self.enablers(route, b, comp and comp.get("component_id"))
            if en:
                b["enabled_by"] = en
            b["resolve"] = en[0]["action"] if en else "unknown"
        # 5: ordered actions
        steps, done = [], set()
        for b in bl:
            for e in b.get("enabled_by", [])[:1]:
                if e["component_id"] in done:
                    continue
                done.add(e["component_id"])
                c = next((x for x in lay["components"] if x["component_id"] == e["component_id"]), {})
                if c.get("scrollable_container"):
                    steps.append({"action": "scroll_to", "gesture": "scroll", "component_id": e["component_id"],
                                  "match": c.get("match"), "text": c.get("text"), "container": c["scrollable_container"]})
                steps.append({"action": e["action"], "gesture": gesture_of(c.get("event"), c.get("widget"),
                                                                           action=e["action"])[0],
                              "component_id": e["component_id"], "match": c.get("match"), "widget": e.get("widget"),
                              "text": e.get("text"), "purpose": f"satisfy guard: {b.get('condition')}",
                              "blocker_set_id": b.get("blocker_set_id")})
        main = self.main_action(route, act, comp, lay)
        if main.get("component_id"):
            c = next((x for x in lay["components"] if x["component_id"] == main["component_id"]), {})
            if c.get("scrollable_container"):
                steps.append({"action": "scroll_to", "gesture": "scroll", "component_id": main["component_id"],
                              "match": main.get("match"), "text": main.get("text"), "container": c["scrollable_container"]})
        steps.append({**main, "purpose": f"open {nxt}" if goal == "navigate" else "run the target"})
        return {"step": i, "screen_id": lay["screen_id"], "route": route, "goal": goal,
                **({"navigates_to": self.screen_id(nxt), "navigates_to_route": nxt} if nxt else {}),
                "component": comp, "blockers": bl, "verdict": verdict, "actions": steps,
                "root_layout": lay["root_layout"], "layout": lay["components"], "effects": lay["effects"],
                "fingerprint": lay["fingerprint"]}

    def main_action(self, route: str, act: dict | None, comp: dict | None, lay: dict) -> dict:
        """S6: the single source for dynamic: action type, gesture, match, text, component id (also written back on
        the v5 trigger / nav action as `gesture`)."""
        match = (act or {}).get("match")
        lc = next((x for x in lay.get("components") or [] if (comp or {}).get("component_id")
                   and x.get("component_id") == comp["component_id"]), None)
        if lc and lc.get("match") and lc.get("type") != "lazy-list-item" and \
                any(m.get("detect") == "onClick" for m in lc["match"]) and \
                not any(m.get("detect") == "onClick" for m in match or []):
            # v12: the action's own matchers are the handler's (no clickable resolved at the hop); the layout component
            # of the same row knows its click lambda (Pokedex Home -> Details: card a2.t1#8, not only b2.l#19)
            match = lc["match"] + [m for m in match or [] if not any(m.get("class") == y.get("class") and
                                                                      m.get("class_id") == y.get("class_id") for y in lc["match"])]
        base = {"component_id": (comp or {}).get("component_id"), "match": match,
                "text": txt((act or {}).get("text"))}
        if not act:
            return {"action": "wait", "gesture": "wait", **base}
        kind = act.get("kind")
        g_ = act.get("gesture") or gesture_of(act.get("event"), act.get("widget"), kind, act.get("received_by"),
                                              act.get("widget_path"))[0]
        if kind in ("composition", "effect") or g_ in ("wait", "resume"):
            out = {"action": "wait", "gesture": g_, **base,
                   "why": f"the target runs on {kind}" + (f" ({act.get('runs_when')})" if act.get("runs_when") else "")}
            if g_ == "resume":
                out["why"] += ": bring the screen back to the foreground (pause + resume)"
            return out
        a = action_type(act.get("event"), act.get("widget") or (act.get("received_by") or {}).get("name"),
                        act.get("app_widget"), act, self)
        if g_ == "pull_refresh":
            a = "swipe"
        elif g_ == "back":
            a = "press_back"
        elif g_ == "scroll":
            a = "scroll_to"
        out = {"action": a, "gesture": g_, **base, "widget": act.get("widget"), "app_widget": act.get("app_widget")}
        if kind == "ui-event-unresolved" and not act.get("widget"):
            out["note"] = "handler composable known (`received_by`), widget not resolved: try `candidates`"
            out["candidates"] = (comp or {}).get("candidates")
        return {k: v for k, v in out.items() if v not in ("",) and (v is not None or k in ("component_id", "match", "text"))}

    def route_activity(self, route: str) -> str | None:
        """14.0: the manifest activity that hosts the navigation graph registering `route`, when that is certain:
        the route's registration (its builder lambda) belongs to a NavHost call made in a method of an activity
        class (or a class nested in one), or the registration method itself is in such a class. None otherwise
        (the launcher activity is assumed). No backward search: the nearest activity in the call graph is often a
        library activity that shares code (an OSS-licences screen)."""
        key = ("route-activity", route)
        if key not in self._closure:
            name = None
            d = self.nav.by_route.get(route)
            acts = getattr(self.screens, "activities", None) or {}
            m = (d.registration.get("method") if d is not None else None) or ""

            def owner(cls: str):
                return cls if cls in acts else next((a for a in acts if cls.startswith(a[:-1] + "$")), None)
            if "->" in m and acts:
                reg_cls = m.split("->")[0]
                own = owner(reg_cls)
                if own is None:
                    for h in getattr(self.nav, "hosts", None) or []:
                        hm = h.get("method") or ""
                        if "->" in hm and (reg_cls in (h.get("builders") or []) or hm == m):
                            own = owner(hm.split("->")[0])
                            if own:
                                break
                name = acts.get(own) if own else None
            self._closure[key] = name
        return self._closure[key]

    def host_activity(self, method: str | None) -> dict | None:
        """The manifest activity whose class (or outer class) holds `method`: the activity that hosts the
        navigation when the first screen is opened from code inside that activity (e.g. a SettingsActivity
        setContent lambda), not from the launcher activity's start route."""
        if not method or "->" not in method:
            return None
        cls = method.split("->")[0]
        for c in (cls, cls.split("$")[0] + ";" if "$" in cls else None):
            for comp in self.comps.get(c, []) if c else []:
                if comp.get("type") == "activity":
                    return comp
        return None

    def entry_step(self, origin: str, path: dict, first: str) -> dict:
        """Step 0: the entry point that shows the first screen (launcher activity, or the activity that
        hosts the navigation entry)."""
        from .manifest import adb_trigger
        act = self.main or ""
        cmp = f"{self.pkg}/{act}" if act else self.pkg
        st = {"step": 0, "kind": "activity", "screen_id": hid("S", self.pkg, "activity", act),
              "activity": act, "action": "launch_app", "gesture": "launch", "adb": f"adb shell am start -n {cmp}",
              "opens": first, "opens_screen_id": self.screen_id(first)}
        host = self.host_activity(origin.split(":", 1)[1]) if origin.startswith("entry-point:") else None
        other = shell_activity(first)                               # v13: the first "screen" is another activity's content
        if not other and host is None:
            # 14.0: the navigation graph of the first screen is built by another activity (Breezy Weather: every
            # settings route is registered in SettingsActivity; the launcher activity never shows them)
            ra = self.route_activity(first)
            if ra and ra != act:
                other = ra
        if other and other != act:
            host = next((c for cl in self.comps.values() for c in cl if c.get("type") == "activity"
                         and (c.get("alias_of") or c["name"]) == other), None) or \
                {"type": "activity", "name": other, "exported": False, "filters": []}
        if host and (host.get("alias_of") or host["name"]) != act and not host.get("launcher"):
            name = host.get("alias_of") or host["name"]
            trg = adb_trigger(self.pkg, host)
            st.update({"screen_id": hid("S", self.pkg, "activity", name), "activity": name,
                       "action": "start_component", "adb": "adb shell " + trg["adb"],
                       "how": trg.get("how"), "launcher_activity": act,
                       "note": "the first screen is hosted by this activity, not by the launcher activity"})
            if other:
                st.update(exported=bool(host.get("exported")), assisted=True,
                          note="the target's UI belongs to this activity: reach it through the app's own UI when "
                               "possible; the adb start is an assisted entry (no user path is proven)")
        if origin.startswith("entry-point:"):
            e = path.get("entry") or {}
            st["then"] = {"how": e.get("role") or "navigation entry point", "method": e.get("method"),
                          "match": e.get("match"), "note": "the start route does not lead to the first screen: "
                          "it is opened by this navigation entry (bottom bar / tab / menu / start resolver)"}
            try:                                                 # v7.1: resolved first hop
                st["then"].update(self.first_hop(origin.split(":", 1)[1], first))
            except Exception as ex:
                st["then"]["first_hop_error"] = repr(ex)
        elif origin == "unreachable":
            st["then"] = {"note": "no navigation chain from the start route reaches the first screen"}
        return st

    # ------------------------------------------------------------------ v7.1: entries (first hop)
    def _lambda_classes(self, method: str) -> list[str]:
        """Classes whose live instance runs `method`: its own class, or (D8 static lambda body) the
        synthetic classes that bridge to it."""
        out = [c for c, *_ in self.screens.hdex.bridges().get(method, [])]
        return list(dict.fromkeys(out)) or [method.split("->")[0]]

    def caller_kind(self, method: str, entries: list) -> str:
        m = self.nav.dex.get(method)
        desc = m.desc if m else method.split("(", 1)[-1]
        name = method.split("->")[1].split("(")[0] if "->" in method else ""
        cls = method.split("->")[0]
        if "Landroid/content/Intent;" in desc or "deeplink" in method.lower() or "deep_link" in method.lower():
            return "intent"
        if entries and all(e.get("kind") == "graph" for e in entries):
            return "graph-start"
        ret = desc.rsplit(")", 1)[-1]
        if ret in ("Ljava/util/List;", "Ljava/util/Collection;", "Ljava/lang/Iterable;") or ret.startswith("["):
            return "route-data"          # builds a list of routes (tab / menu items): data, not a navigate call
        lam = self._lambda_classes(method)
        ev = self.creation_emits(lam)
        if ev & {"effect"}:
            return "auto"
        if ev & {"widget"}:
            return "widget-handler"
        if name == "invokeSuspend" or desc == "(Ljava/lang/Object;)Ljava/lang/Object;" or \
                "Effect" in method or "LaunchedEffect" in method:
            return "auto"
        if any(self.nav.B.creators.get(c) for c in lam) and (desc.startswith("()") or "$lambda$" in name
                                                              or lam != [cls]):
            return "widget-handler"
        return "unknown"

    def creation_emits(self, classes: list[str]) -> set[str]:
        """How the ui-tree passes a new instance of these lambda classes: to an effect (LaunchedEffect,
        DisposableEffect, ...: `effect`) or to a widget / modifier (`widget`)."""
        if not hasattr(self, "_emit_index"):
            idx = collections.defaultdict(set)
            for n in self.nodes.values():
                for e in n.get("emits", []):
                    role, nm = e.get("role") or "", (e.get("name") or "").split("-")[0]
                    kind = ("effect" if role == "effect" or nm in EFFECTS else
                            "widget" if role in G.WIDGET_ROLES or nm in G.WIDGET_NAMES or role.startswith("modifier")
                            or "ClickableKt;->clickable" in (e.get("callee") or "") else None)
                    if not kind:
                        continue
                    for x in e.get("args", []) + e.get("handlers", []):
                        src = x.get("src") or ""
                        if src.startswith("new-instance "):
                            idx[src.split(" ", 1)[1]].add(kind)
            self._emit_index = idx
        out = set()
        for c in classes:
            out |= self._emit_index.get(c, set())
        return out

    def screen_classes(self) -> dict:
        """class of each destination's screen composable / content -> [routes]."""
        if not hasattr(self, "_scls"):
            out = collections.defaultdict(set)
            for d in self.nav.dests:
                for sig in (self.nav.screen_of.get(d.route), d.content.get("method")):
                    if sig and "->" in sig:
                        out[sig.split("->")[0].split("$")[0].rstrip(";") + ";"].add(d.route)
            self._scls = {k: sorted(v) for k, v in out.items()}
        return self._scls

    def _id_field(self, cls: str) -> str | None:
        for m in self.nav.dex.methods(cls):
            d = class_id_dispatch(m)
            if d:
                return d[0]
        return None

    def entry_guards(self, method: str, pc: int, region) -> list[dict]:
        """GAPS-C guards on the branch that reaches the navigate call at `pc` (stage `entry`)."""
        try:
            gs = G.GuardScan(self.nav.dex, method, self.tree.get("composer"), region)
            if not gs.ok:
                return []
            k = next((i.k for i in gs.m.ins if i.pc == pc), None)
            if k is None:
                k = max((i.k for i in gs.m.ins if i.pc <= pc), default=None)
            gl = gs.guards_of(k) if k is not None else []
        except Exception as ex:
            return [{"stage": "entry", "category": "error", "condition": repr(ex)}]
        out = []
        for g in gl:
            if g.get("category") == "loop":
                continue
            reads = [str(x[1]) for x in (g.get("sources") or []) if len(x) > 1 and "->" in str(x[1])]
            if reads and all(r.startswith(BOOKKEEPING) for r in reads):
                continue
            obs, exp = observe_of(g)
            b = {k: v for k, v in {"blocker_set_id": hid("B", self.pkg, method, g.get("detail"), g.get("required")),
                                   "observe": obs, "expected": exp,
                                   "stage": "entry", "category": g.get("category"), "condition": g.get("detail"),
                                   "variable": g.get("variable"), "required": g.get("required"), "pc": g.get("pc"),
                                   "reads": sorted(set(reads))}.items()
                 if v not in (None, [], "") or k in ("observe", "expected")}
            b["user_input"] = user_input(b)
            nd = needs_of(b, exp)
            if nd:
                b["needs"] = nd
            out.append(b)
        return out

    def entry_model(self, method: str) -> dict:
        """Everything about one navigation-entry method, per route it opens (cached)."""
        if method in self._entry:
            return self._entry[method]
        dex, B = self.nav.dex, self.nav.B
        ents = [e for e in self.nav.entry if e["method"] == method and e.get("to")]
        m = dex.get(method)
        disp = class_id_dispatch(m) if m else None
        kind = self.caller_kind(method, ents)
        lam = self._lambda_classes(method)
        sib = []
        for e in ents:
            cid, region = None, None
            if disp:
                for i, (a, b) in disp[1].items():
                    if a <= e["pc"] < b:
                        cid, region = (i if i >= 0 else None), (a, b)
            x = {"route": e["to"], "screen_id": self.screen_id(e["to"]), "pc": e["pc"], "kind": e.get("kind"),
                 "via": e.get("via")}
            if cid is not None:
                x["class_id"] = cid
            x["guards"] = self.entry_guards(method, e["pc"], region)
            sib.append(x)
        sites = []
        for c in lam:
            for cs, pc, ccid in B.creators.get(c, []):
                owners = sorted(B.screens_reaching(cs, pc) or {}) if hasattr(B, "screens_reaching") else []
                if not owners:                      # created in a screen composable's own class (file): that screen
                    owners = sorted(self.screen_classes().get(cs.split("->")[0].split("$")[0].rstrip(";") + ";", []))
                sites.append({"class": c, "created_in": cs, "pc": pc, "class_id": ccid,
                              "host": owners[0] if len(owners) == 1 else self.SHELL if not owners else owners})
        out = {"method": method, "caller_kind": kind, "lambda_classes": lam,
               "id_field": (disp[0] if disp else None) or next((self._id_field(c) for c in lam if self._id_field(c)), None),
               "siblings": sib, "creation_sites": sites[:20]}
        self._entry[method] = out
        return out

    def first_hop(self, method: str, route: str) -> dict:
        """screen_path[0].then for the entry `method` opening `route`: caller kind, the handler match (class /
        class id / id field), its host, the discriminator between the routes the same lambda opens, and the
        guards on the way to this route."""
        em = self.entry_model(method)
        mine = [x for x in em["siblings"] if x["route"] == route] or em["siblings"][:1]
        out = {"caller_kind": em["caller_kind"], "method": method}
        cids = sorted({x["class_id"] for x in mine if "class_id" in x})
        if em["caller_kind"] == "widget-handler":
            ms = []
            for c in em["lambda_classes"]:
                for cid in (cids or [None]):
                    ms.append({"class": c, "dotted": c[1:-1].replace("/", "."),
                               "class_id": cid if em["id_field"] else None, "id_field": em["id_field"]})
            out["match"] = ms
            sites = [s for s in em["creation_sites"] if not cids or s["class_id"] in cids or s["class_id"] is None]
            hosts = {s["host"] if isinstance(s["host"], str) else "|".join(s["host"]) for s in sites}
            out["host"] = self.SHELL if (not hosts or hosts == {self.SHELL}) else sorted(hosts)
            out["created_in"] = sorted({s["created_in"] for s in sites})[:5]
        routes = {x["route"] for x in em["siblings"]}
        shared = {x["route"] for x in em["siblings"] if cids and x.get("class_id") in cids}
        if len(routes) > 1:
            if cids and em["id_field"] and shared == {route}:
                out["capture"] = {"field": em["id_field"], "value": cids[0] if len(cids) == 1 else cids,
                                  "how": "the class id of the live lambda instance selects the case that navigates"}
            elif cids and em["id_field"]:
                # the same class-id case opens several routes: a condition inside the case decides (resolver)
                out["capture"] = None
                out["candidates"] = len(shared)
                out["case_routes"] = sorted(shared)
                out["why"] = "one class-id case navigates to several routes; the guards of each sibling decide"
            else:
                out["capture"] = None
                out["candidates"] = max(1, len(em["creation_sites"]) or len(routes))
        if em["caller_kind"] == "intent":                            # S10
            out["launch"] = self.deep_link_launch(method, route)
        out["siblings"] = [{"route": x["route"], "pc": x["pc"], **({"class_id": x["class_id"]} if "class_id" in x else {})}
                           for x in em["siblings"]]
        out["guards"] = [g for x in mine for g in x["guards"]]
        return out

    def shell_handlers(self) -> list[dict]:
        """Handler matchers of the widget-handler entries (bottom bar, tabs): the app shell's own widgets."""
        out = []
        for meth in sorted({e["method"] for e in self.nav.entry}):
            em = self.entry_model(meth)
            if em["caller_kind"] != "widget-handler":
                continue
            for c in em["lambda_classes"]:
                cids = sorted({x["class_id"] for x in em["siblings"] if "class_id" in x}) or [None]
                for cid in cids:
                    x = {"class": c, "dotted": c[1:-1].replace("/", "."), "class_id": cid if em["id_field"] else None,
                         "id_field": em["id_field"], "opens": [s["route"] for s in em["siblings"]
                                                               if s.get("class_id") == cid or cid is None]}
                    if x not in out:
                        out.append(x)
        return out

    # ------------------------------------------------------------------ v7.1: app-level page graph
    COST = {"widget": 1, "shell": 1, "graph-start": 3, "deep-link": 2, "auto": 3, "back": 5}

    URI_API = {"getQueryParameter": "query", "getQueryParameters": "query", "getBooleanQueryParameter": "query",
               "getStringExtra": "extra", "getIntExtra": "extra", "getBooleanExtra": "extra", "getLongExtra": "extra",
               "getParcelableExtra": "extra", "getSerializableExtra": "extra", "hasExtra": "extra",
               "getFragment": "fragment", "getEncodedFragment": "fragment", "getPathSegments": "path",
               "getLastPathSegment": "path", "getPath": "path", "getHost": "host"}

    def parser_facts(self, method: str, depth: int = 2) -> dict:
        """Best effort: what the intent / deep-link parser reads (framework Uri / Intent API names survive R8):
        query parameter and extra keys (string literals passed to them), whether it needs a fragment / path, and
        the string constants it compares (equals / startsWith / contains)."""
        from .dex import track
        facts = {"query_keys": set(), "extra_keys": set(), "reads": set(), "compares": set()}
        todo, seen = [(method, 0)], set()
        while todo:
            sig, d = todo.pop()
            if sig in seen:
                continue
            seen.add(sig)
            m = self.nav.dex.get(sig)
            if m is None:
                continue
            val = None
            for i in m.ins:
                if not i.op.startswith("invoke") or "->" not in (i.arg or ""):
                    continue
                cls, nm = i.arg.split("->")[0], i.arg.split("->")[1].split("(")[0]
                if cls in ("Landroid/net/Uri;", "Landroid/content/Intent;", "Landroid/os/Bundle;") and nm in self.URI_API:
                    kind = self.URI_API[nm]
                    facts["reads"].add(kind)
                    if kind in ("query", "extra") and len(i.regs) > 1:
                        val = val or track(m)
                        v = val(i.k, i.regs[1])
                        if v and v[0] == "str":
                            facts["query_keys" if kind == "query" else "extra_keys"].add(v[1])
                elif nm in ("equals", "startsWith", "endsWith", "contains", "contentEquals") and \
                        cls in ("Ljava/lang/Object;", "Ljava/lang/String;"):
                    val = val or track(m)
                    for r in i.regs[:2]:
                        v = val(i.k, r)
                        if v and v[0] == "str" and 0 < len(v[1]) < 60:
                            facts["compares"].add(v[1])
                elif d < depth and not cls.startswith(LIB_PREFIX) and cls not in ("Ljava/lang/Object;",):
                    todo.append((i.arg, d + 1))
        return {k: sorted(v) for k, v in facts.items()}

    def deep_link_uris(self) -> list[dict]:
        """URIs the manifest's VIEW + BROWSABLE/DEFAULT filters accept. Inside one intent filter the <data>
        attributes combine: every scheme x host x path(Prefix|Pattern)."""
        out = []
        for comps in self.comps.values():
            for c in comps:
                if c.get("type") != "activity":
                    continue
                for f in c.get("filters", []):
                    if "android.intent.action.VIEW" not in f["actions"]:
                        continue
                    ds = f.get("data") or []
                    schemes = sorted({x["scheme"] for x in ds if x.get("scheme")})
                    hosts = sorted({x["host"] for x in ds if x.get("host")}) or [""]
                    paths = sorted({x.get("path") or x.get("pathPrefix") or
                                    (x.get("pathPattern") or "").replace(".*", "x").replace("\\", "") for x in ds
                                    if x.get("path") or x.get("pathPrefix") or x.get("pathPattern")}) or [""]
                    for sch in schemes:
                        for h in hosts:
                            for pth in paths:
                                out.append({"activity": c.get("alias_of") or c["name"], "scheme": sch, "host": h,
                                            "path": pth, "uri": f"{sch}://{h}{pth}",
                                            "exported": c.get("exported")})
        return out[:40]

    def deep_link_launch(self, method: str, route: str | None = None) -> dict:
        """S10: launch recipe of a deep-link entry: manifest URIs (certain) + what the parser reads (best effort),
        with adb commands, ranked by word overlap between the URI path and the route."""
        facts = self.parser_facts(method)
        uris = self.deep_link_uris()
        words = set(re.split(r"[^a-z0-9]+", (route or "").lower())) - {"", "page", "feature"}

        def score(u):
            return -len(words & set(re.split(r"[^a-z0-9]+", (u["path"] + " " + u["host"]).lower())))
        uris = sorted(uris, key=lambda u: (score(u), u["uri"]))
        q = "&".join(f"{k}=VALUE" for k in facts["query_keys"])
        frag = "#VALUE" if "fragment" in facts["reads"] else ""
        cmds = []
        for u in uris[:6]:
            full = u["uri"] + (f"?{q}" if q else "") + frag
            pre = "" if u.get("exported") is not False else "su -c "
            cmds.append(f"adb shell {pre}am start -W -a android.intent.action.VIEW -d '{full}' -n {self.pkg}/{u['activity']}")
        ex = " ".join(f"--es {k} VALUE" for k in facts["extra_keys"])
        return {"kind": "deep-link", "method": method, "uris": uris[:6], "parser": facts,
                "adb": [c + (f" {ex}" if ex else "") for c in cmds],
                "certain": "scheme / host / path come from the manifest intent filter",
                "best_effort": "query keys, extras, fragment and compared strings come from the parser code"
                               + ("; the parser reads the fragment: put the token after #" if frag else "")}

    def component_launch(self, entry: dict) -> dict:
        """S10: the same launch record for manifest-component entries (activity / service / receiver / provider)."""
        comp = entry.get("component") or {}
        trg = entry.get("trigger") or {}
        if not comp:
            return {"kind": "framework-callback", "adb": None,
                    "why": "the framework calls this callback once its object is registered; no component to start"}
        cls = "L" + (comp.get("alias_of") or comp["name"]).replace(".", "/") + ";"
        filt = [f for x in self.comps.get(cls, []) for f in x.get("filters", [])]
        facts = self.parser_facts(entry.get("method")) if entry.get("method") else {}
        ex = " ".join(f"--es {k} VALUE" for k in facts.get("extra_keys", []))
        adb = trg.get("adb")
        return {k: v for k, v in {
            "kind": comp.get("type"), "component": comp.get("name"), "exported": comp.get("exported"),
            "actions": sorted({a for f in filt for a in f["actions"]}) or None,
            "categories": sorted({c for f in filt for c in f["categories"]}) or None,
            "data": [d for f in filt for d in f.get("data") or []] or None,
            "extra_keys": facts.get("extra_keys") or None,
            "adb": ("adb shell " + adb + (f" {ex}" if ex else "")) if adb else None, "how": trg.get("how")}.items()
            if v is not None}

    def deep_link_adb(self) -> list[str]:
        """adb commands for the app's VIEW intent filters with data (the deep links the manifest declares)."""
        out = []
        for comps in self.comps.values():
            for c in comps:
                if c.get("type") != "activity":
                    continue
                for f in c.get("filters", []):
                    if "android.intent.action.VIEW" not in f["actions"]:
                        continue
                    for dd in f.get("data") or []:
                        sch, host = dd.get("scheme"), dd.get("host")
                        if not sch:
                            continue
                        uri = f"{sch}://{host or ''}{dd.get('path') or dd.get('pathPrefix') or dd.get('pathPattern') or ''}"
                        cmd = f"adb shell am start -a android.intent.action.VIEW -d '{uri}' {self.pkg}"
                        if cmd not in out:
                            out.append(cmd)
        return out[:10]

    def page_graph(self) -> dict:
        if self._graph is not None:
            return self._graph
        routes = sorted({d.route for d in self.nav.dests})
        nodes = {r: {"screen_id": self.screen_id(r), "route": r} for r in routes}
        nodes[self.SHELL] = {"screen_id": self.screen_id(self.SHELL), "route": self.SHELL}
        edges, seen = [], set()

        def add(e):
            k = (e["from"], e["to"], e["type"], e.get("method"))
            if k not in seen and e["to"] in nodes:
                seen.add(k)
                edges.append(e)
        for e in self.nav.edges:
            if e.get("to") and e["from"] in nodes:
                sink = e.get("sink") or {}
                add({"from": e["from"], "to": e["to"], "type": "widget", "kind": e.get("kind"),
                     "method": sink.get("method"), "pc": sink.get("pc")})
                add({"from": e["to"], "to": e["from"], "type": "back", "action": "press_back"})
        for meth in sorted({e["method"] for e in self.nav.entry}):
            em = self.entry_model(meth)
            typ = {"widget-handler": "shell", "auto": "auto", "intent": "deep-link", "graph-start": "graph-start"}.get(
                em["caller_kind"])
            if typ is None:                                  # route-data / unknown: not an edge
                continue
            for x in em["siblings"]:
                src = self.SHELL if typ == "shell" else "*"
                add({k: v for k, v in {"from": src, "to": x["route"], "type": typ, "method": meth, "pc": x["pc"],
                                       "class_id": x.get("class_id"),
                                       "adb": (self.deep_link_launch(meth, x["route"])["adb"] or None)
                                       if typ == "deep-link" else None,
                                       "guards": len([g for g in x["guards"] if g.get("user_input") is not False])
                                       }.items() if v is not None})
        start = sorted(self.nav.starts)[0] if self.nav.starts else None
        start_inferred = False
        if start is None:            # no static start route: the screen the launch entries open (auto / graph-start)
            launch = [e for e in edges if e["from"] == "*" and e["type"] in ("graph-start", "auto")]
            outdeg = collections.Counter(e["from"] for e in edges if e["type"] == "widget")
            cand = sorted({e["to"] for e in launch}, key=lambda r: (-outdeg[r], r)) or \
                sorted(routes, key=lambda r: (-outdeg[r], r))
            start, start_inferred = (cand[0] if cand else None), True
        # the shell frame is composed around the NavHost: reachable from every screen (visibility not modelled)
        for r in routes:
            add({"from": r, "to": self.SHELL, "type": "shell-visible", "assumed": True})
        adj = collections.defaultdict(list)
        glob = []
        for e in edges:
            (glob if e["from"] == "*" else adj[e["from"]]).append(e)
        # Dijkstra from the first-run start route; "*" edges (auto / deep link / graph-start) apply anywhere
        import heapq
        dist, prev = {}, {}
        if start:
            dist[start] = 0
            pq = [(0, start)]
            while pq:
                d0, u = heapq.heappop(pq)
                if d0 > dist.get(u, 1e9):
                    continue
                for e in adj[u] + glob:
                    if e["type"] == "back":
                        continue
                    c = d0 + self.COST.get(e["type"], 1 if e["type"] == "shell-visible" else 4) - \
                        (1 if e["type"] == "shell-visible" else 0)
                    v = e["to"]
                    if c < dist.get(v, 1e9):
                        dist[v], prev[v] = c, (u, e)
                        heapq.heappush(pq, (c, v))
        radj = collections.defaultdict(list)
        for e in edges:
            if e["from"] != "*" and e["type"] not in ("back", "shell-visible"):
                radj[e["to"]].append(e)
        unconnected = []
        for r in routes:
            inbound = [e for e in edges if e["to"] == r and e["type"] not in ("back", "shell-visible")]
            kinds = sorted({e["type"] for e in inbound})
            nodes[r]["inbound"] = ("auto-only" if kinds == ["auto"] else "none" if not kinds else
                                   "deep-link-only" if kinds == ["deep-link"] else "+".join(kinds))
            if r == start:
                nodes[r]["launch_chain"] = []
                nodes[r]["start"] = True
                continue
            if r in dist:
                chain, v = [], r
                while v != start:
                    u, e = prev[v]
                    chain.append({k: e[k] for k in ("from", "to", "type", "method", "pc", "class_id", "assumed", "adb")
                                  if k in e} | ({"from": u} if e["from"] == "*" else {}))
                    v = u
                nodes[r]["launch_chain"] = chain[::-1]
                continue
            # no chain: the shortest real chain into r from any node, preceded by an explicit gap
            q, back = collections.deque([r]), {r: None}
            while q:
                v = q.popleft()
                for e in radj[v]:
                    if e["from"] not in back:
                        back[e["from"]] = (v, e)
                        q.append(e["from"])
            depth = {}
            for n in back:                                   # length of the known real tail n -> ... -> r
                k, x = 0, n
                while back[x]:
                    k, x = k + 1, back[x][0]
                depth[n] = k
            far = max(back, key=lambda n: (depth[n], n))     # the farthest real predecessor (r itself if none)
            tail, x = [], far
            while back.get(x):
                v, e = back[x]
                tail.append({k: e[k] for k in ("from", "to", "type", "method", "pc") if k in e})
                x = v
            nodes[r]["launch_chain"] = [{"gap": True, "from": start, "to": far}] + tail
            unconnected.append({"route": r, "screen_id": nodes[r]["screen_id"], "inbound": nodes[r]["inbound"],
                                "gap_to": far})
        self._graph = {"start": start, "start_inferred": start_inferred, "nodes": list(nodes.values()), "edges": edges, "unconnected": unconnected,
                       "edge_types": dict(collections.Counter(e["type"] for e in edges)),
                       "shell_handlers": self.shell_handlers(),
                       "note": "<app-shell> is assumed visible from every screen (shell-visible edges, assumed: true); "
                               "auto / deep-link / graph-start entries apply from any state ('from': '*'); auto edges "
                               "open a screen only when the app state satisfies the entry guards"}
        return self._graph

    def node(self, route: str) -> dict:
        return next((n for n in self.page_graph()["nodes"] if n["route"] == route), {})

    def chain_role(self, k: int, unit: str) -> str:
        """Role of a unit of a navigation step's call chain (screen Content -> ... -> navigate call), as the
        guard engine expects: composables are scanned by placement, everything else on-path."""
        m = unit.split("@")[0]
        if k == 0:
            return "screen-content"
        n = self.nodes.get(m)
        return "composable" if n is not None and n.get("cls") != "LAMBDA_BODY" else "handler"

    def plan(self, path: dict, steps: list, origin: str, hops: list) -> dict:
        """Keys added to a screen / app-shell path (target_screen, screen_path, plan)."""
        route = path["screen"]
        lay = self.layout(route)
        sc = path.get("screen_component") or {}
        trig = path.get("trigger") or {}
        target_screen = {k: v for k, v in {
            "screen_id": lay["screen_id"], "route": route, "destination": sc.get("destination"),
            "destination_class": sc.get("destination_class"), "screen_composable": sc.get("screen_composable"),
            "shell_composable": sc.get("shell_composable"), "activity": shell_activity(route) or self.main,
            "root_layout_id": lay["root_layout"]["layout_id"], "runs_on": trig.get("kind"),
            "component_id": (self.component_id(route, trig.get("widget_path"), trig.get("call"), trig.get("event"), trig.get("handler_param"),
                                               trig.get("instance"))
                             if trig.get("widget_path") else None)}.items() if v not in (None, "")}
        routes = [s["screen"] for s in steps]
        first = routes[0] if routes else route
        spath = [self.entry_step(origin, path, first)]
        if path.get("entry") and spath[0].get("then"):               # v7.1: entry facts on the v5 entry too
            t = spath[0]["then"]
            path["entry"].update({k: t[k] for k in ("caller_kind", "siblings", "guards", "capture", "candidates", "host",
                                                    "launch") if k in t})
        if route == self.SHELL:                                      # v7.1: the shell is identified like a page
            sh = [x for x in self.shell_handlers() if x not in (path.get("screen_handlers") or [])]
            path["screen_handlers"] = (path.get("screen_handlers") or []) + sh
        nd = self.node(route)
        if nd:
            target_screen["inbound"] = nd.get("inbound")
            target_screen["launch_chain"] = nd.get("launch_chain")
        plan = []
        for i, r in enumerate(routes):
            last = i == len(routes) - 1
            nxt = None if last else routes[i + 1]
            if last:
                act, sp = trig, {"trigger": trig, "sequence": path.get("sequence") or [], "origin": origin}
            else:
                h = next((x for x in hops if x["screen"] == r), None)
                act = (h or {}).get("action")
                chain = (act or {}).get("call_chain") or []
                # on-path guards of a navigation step: the handler body only (the code that decides to navigate);
                # the rest of the chain is composables (placement pass) or navigation library code
                body = ((act or {}).get("hop") or {}).get("to") or ((act or {}).get("handler") or {}).get("body")
                units = [u for u in chain if u == body] or ([body] if body else [])
                sp = {"trigger": act or {}, "origin": origin,
                      "sequence": [{"i": k, "unit": u, "method": u.split("@")[0], "role": "handler",
                                    **({"region": [int(x) for x in u.split("@")[1].split("-")]} if "@" in u and
                                       "-" in u.split("@")[1] else {})} for k, u in enumerate(units)]}
            st = self.screen_step(i + 1, r, act, sp, "reach-target" if last else "navigate", nxt)
            plan.append(st)
            st["inbound"] = self.node(r).get("inbound")
            spath.append({"step": i + 1, "kind": "screen", "screen_id": st["screen_id"], "route": r,
                          "inbound": st["inbound"],
                          "root_layout_id": st["root_layout"]["layout_id"],
                          "via_component_id": (plan[-2]["component"] or {}).get("component_id") if i else None,
                          "blocked": st["verdict"] not in ("UNGUARDED",)})
        chain = target_screen.get("launch_chain") or []
        last = plan[-1]["actions"][-1] if plan and plan[-1].get("actions") else {}
        parts = {"hops": (1 if shell_activity(route) else 0) if is_shell(route) else len(chain),
                 "gaps": sum(1 for h in chain if h.get("gap")),
                 "unresolved_blockers": sum(1 for p in plan for b in p["blockers"]
                                            if b.get("blocking", True) and b.get("resolve") == "unknown"),
                 "no_widget_match": int(last.get("gesture") not in ("wait", "resume", None)
                                        and not last.get("component_id") and not last.get("match"))}
        self._last_cost = parts
        try:
            gates = self.gates_of(path.get("sequence") or [])
        except Exception:
            gates = []
        return {"dyn_cost": dyn_cost(parts), "dyn_cost_parts": parts, "gates": gates,
                "target_screen": target_screen, "screen_path": spath, "plan": plan,
                "guide_summary": {"screens": len(plan), "actions": sum(len(p["actions"]) for p in plan),
                                  "blockers": sum(1 for p in plan for b in p["blockers"] if b.get("blocking", True)),
                                  "unresolved_blockers": sum(1 for p in plan for b in p["blockers"]
                                                             if b.get("blocking", True) and b.get("resolve") == "unknown"),
                                  "verdicts": [p["verdict"] for p in plan]}}

    def plan_entry(self, path: dict) -> dict:
        """Entry-point path (no screen): one start_component / framework step."""
        e = path.get("entry") or {}
        e["launch"] = self.component_launch(e)                       # S10 (the path's own entry dict)
        comp = e.get("component") or {}
        trg = e.get("trigger") or {}
        step = {"step": 0, "kind": "component" if comp else "framework-callback",
                "screen_id": hid("S", self.pkg, "component", comp.get("name") or e.get("method")),
                "action": "start_component" if trg.get("adb") else "wait", "adb": trg.get("adb"),
                "gesture": "launch" if trg.get("adb") else "wait",
                "component": comp.get("name"), "component_type": comp.get("type"), "method": e.get("method"),
                "how": trg.get("how")}
        step = {k: v for k, v in step.items() if v not in (None, "")}
        parts = {"hops": 1, "gaps": 0 if step.get("adb") else 1, "unresolved_blockers": 0, "no_widget_match": 0}
        return {"dyn_cost": dyn_cost(parts), "dyn_cost_parts": parts, "target_screen": None, "screen_path": [step],
                "plan": [{**step, "goal": "reach-target", "blockers": [], "actions": [
                    {"action": step["action"], "gesture": step.get("gesture", "wait"), "component_id": None,
                     "match": None, "text": None, **({"adb": step["adb"]} if step.get("adb") else {}),
                     "purpose": "run the entry point that reaches the target"}]}],
                "guide_summary": {"screens": 0, "actions": 1, "blockers": 0, "unresolved_blockers": 0}}


# ---------------------------------------------------------------------- 5: action types
def action_type(event: str | None, widget: str | None, app_widget: str | None, row: dict | None, g=None) -> str:
    w = (widget or "").split("-")[0]
    path = " ".join((row or {}).get("widget_path") or ((row or {}).get("widget") or {}).get("path") or [])
    if event == "text-input" or "TextField" in w:
        return "input_text"
    if event == "toggle" or w in ("Checkbox", "TriStateCheckbox", "Switch", "RadioButton", "Slider", "RangeSlider",
                                  "SegmentedButton"):
        if w in ("Checkbox", "TriStateCheckbox"):
            return "check"
        if w == "Switch":
            return "toggle"
        if w in ("RadioButton", "SegmentedButton"):
            return "select_option"
        if w in ("Slider", "RangeSlider"):
            return "set_slider"
        return "toggle"
    if any(h in w or h in path for h in SWIPE_HINTS):
        return "swipe"
    if any(h in w or h in path for h in DRAG_HINTS):
        return "drag"
    if w in ("DropdownMenuItem", "Tab", "LeadingIconTab", "SegmentedButton", "FilterChip"):
        return "select_option"
    if w.startswith("combinedClickable"):
        pos = ((row or {}).get("handler_param") or {}).get("position") if isinstance((row or {}).get("handler_param"), dict) \
            else (row or {}).get("handler_param")
        call = (row or {}).get("call") or ""
        if isinstance(pos, int) and "(" in call:
            from .dex import params_of
            ps = params_of("(" + call.split("(", 1)[1])
            k = sum(1 for t in ps[:pos] if t == "Lkotlin/jvm/functions/Function0;")
            return {0: "long_click", 1: "double_click"}.get(k, "click")
    if event == "action" and any(x in (widget or "") + " " + (app_widget or "") for x in ("Dialog", "Sheet", "Back")):
        return "press_back"
    return "click"


GESTURES = ("click", "long_click", "toggle", "input_text", "scroll", "pull_refresh", "back", "resume", "wait",
            "launch")                                   # launch: adb start of an activity / component (no touch)
LAZY = ("LazyColumn", "LazyRow", "LazyVerticalGrid", "LazyHorizontalGrid", "LazyVerticalStaggeredGrid",
        "LazyHorizontalStaggeredGrid")
ROLES = {"Button": "Button", "IconButton": "Button", "TextButton": "Button", "OutlinedButton": "Button",
         "ElevatedButton": "Button", "FilledTonalButton": "Button", "FloatingActionButton": "Button",
         "ExtendedFloatingActionButton": "Button", "OutlinedIconButton": "Button", "FilledIconButton": "Button",
         "Switch": "Switch", "Checkbox": "Checkbox", "TriStateCheckbox": "Checkbox", "RadioButton": "RadioButton",
         "Slider": "Slider", "RangeSlider": "Slider", "TextField": "TextField", "OutlinedTextField": "TextField",
         "BasicTextField": "TextField", "SecureTextField": "TextField", "Tab": "Tab", "LeadingIconTab": "Tab",
         "NavigationBarItem": "Tab", "NavigationRailItem": "Tab", "SegmentedButton": "Tab",
         "DropdownMenuItem": "MenuItem", "FilterChip": "Chip", "AssistChip": "Chip", "SuggestionChip": "Chip",
         "InputChip": "Chip", "Card": "Card", "ElevatedCard": "Card", "OutlinedCard": "Card", "ListItem": "ListItem"}
CONTAINERS = {"AlertDialog": "dialog", "Dialog": "dialog", "BasicAlertDialog": "dialog", "DatePickerDialog": "dialog",
              "ModalBottomSheet": "bottom-sheet", "BottomSheetScaffold": "bottom-sheet", "ModalBottomSheetLayout":
              "bottom-sheet", "DropdownMenu": "dropdown", "ExposedDropdownMenu": "dropdown",
              "ExposedDropdownMenuBox": "dropdown", **{x: "lazy-list" for x in LAZY}}


def gesture_of(event: str | None, widget: str | None, kind: str | None = None, received_by: dict | None = None,
               path=None, action: str | None = None) -> tuple[str, str | None]:
    """(gesture, runs_when) for a trigger / navigation action / layout component. runs_when is set for
    `lambda` triggers: composition (the lambda is handed to an effect / helper composable), event (to a
    widget) or unknown."""
    w = (widget or "").split("-")[0]
    rb = received_by or {}
    rbn = (rb.get("name") or "").split("-")[0]
    hay = " ".join([w, rbn] + list(path or []))
    if any(x in hay for x in ("LifecycleResumeEffect", "LifecycleStartEffect", "LifecycleEventEffect")):
        return "resume", "composition" if kind == "lambda" else None      # before effect: a resume effect needs resume
    if kind in ("composition", "effect"):
        return "wait", None
    if any(x in hay for x in ("PullToRefresh", "pullToRefresh", "PullRefresh", "pullRefresh", "SwipeRefresh")):
        return "pull_refresh", "event" if kind == "lambda" else None
    if any(x in hay for x in ("BackHandler", "PredictiveBackHandler")):
        return "back", "event" if kind == "lambda" else None
    if kind == "lambda":
        rk = rb.get("kind")
        if rbn in EFFECTS or (rk == "composable" and not (rbn in G.WIDGET_NAMES or rbn in ROLES)):
            return "wait", "composition"
        if rbn in G.WIDGET_NAMES or rbn in ROLES or (rb.get("named_by") == "cwdb" and rbn):
            g, _ = gesture_of(None, rbn)
            return g, "event"
        return "wait", "unknown"
    if w in LAZY or event == "callback" and any(x in hay for x in LAZY):
        return "scroll", None
    if event == "text-input" or "TextField" in w or action == "input_text":
        return "input_text", None
    if event == "toggle" or w in ("Checkbox", "TriStateCheckbox", "Switch", "RadioButton", "Slider", "RangeSlider") \
            or action in ("check", "uncheck", "toggle", "set_slider"):
        return "toggle", None
    if action == "long_click":
        return "long_click", None
    if event == "action" and any(x in hay for x in ("Dialog", "Sheet")) or action == "press_back":
        return "back", None
    if action == "wait":
        return "wait", None
    return "click", None


def role_of(widget: str | None, app_widget: str | None = None) -> str:
    if ";->" in (widget or ""):
        return "app-composable"
    w = (widget or "").split("-")[0]
    if w in ROLES:
        return ROLES[w]
    if "TextField" in w:
        return "TextField"
    if w.endswith("Button"):
        return "Button"
    if w in ("clickable", "combinedClickable", "selectable", "toggleable", "Clickable", "Surface"):
        return "Clickable"
    return w or "unknown"


def _parse_field(f: str) -> dict | None:
    """'Lc;->name Ltype;' -> {class, field, type}."""
    if "->" not in f:
        return None
    c, rest = f.split("->", 1)
    name, _, typ = rest.partition(" ")
    if "(" in name:                                              # a getter / call
        return {"class": c, "method": name.split("(")[0], "type": rest.rsplit(")", 1)[-1] if ")" in rest else None}
    return {"class": c, "field": name, "type": typ or None}


def observe_of(g: dict) -> tuple[dict | None, dict | None]:
    """(observe, expected) of a raw GAPS-C guard: the state to read at runtime, and the value the branch needs when
    it compares against a constant / an enum / zero (null otherwise)."""
    srcs = [list(x) for x in (g.get("sources") or [])]
    obs = None
    for x in srcs:
        k = x[0] if x else None
        if k in ("field", "static", "captured") and len(x) > 1:
            obs = _parse_field(str(x[1]))
            if obs:
                obs["is_static"] = k == "static"
                obs["via"] = k
                break
        if k == "param-field" and len(x) > 2:
            obs = _parse_field(str(x[2]))
            if obs:
                obs.update({"is_static": False, "via": "param-field", "receiver": str(x[1])})
                break
    if obs is None:
        for x in srcs:
            if x and x[0] == "call" and len(x) > 1:
                obs = _parse_field(str(x[1]))
                if obs:
                    obs.update({"is_static": None, "via": "getter"})
                    break
    op, req = g.get("op") or "", g.get("required") or ""
    exp = None
    taken = {"branch-taken": True, "fall-through": False}.get(req)
    typ = (obs or {}).get("type") or ""
    if g.get("shape") == "data-gate" or op == "gate":
        exp = {"value": True, "why": "enabled / gate argument must be true"}
    elif op in ("if-eqz", "if-nez") and taken is not None:
        zero = (op == "if-eqz") == taken                          # the anchor needs the value == 0 / false / null
        det = str(g.get("detail") or "")
        if g.get("category") == "emptiness":                      # the tested value is the isEmpty / isNotEmpty result
            neg = any(x in det for x in ("isNotEmpty", "isNotBlank"))
            empty = (not zero) != neg
            exp = {"value": "empty" if empty else "non-empty"}
        elif typ.startswith(("L", "[")):
            exp = {"value": None if zero else "non-null"}
        elif typ in ("Z",) or g.get("category") in ("flag", "state-property", "enabled-gate"):
            exp = {"value": not zero}
        else:
            exp = {"value": 0 if zero else "non-zero"}
    elif op in ("if-eq", "if-ne") and taken is not None:
        equal = (op == "if-eq") == taken
        other = next((x for x in srcs if x and x[0] in ("const", "static")), None)
        if other is not None:
            v = other[1] if len(other) > 1 else None
            if other[0] == "static" and obs and obs.get("via") == "static" and len(srcs) > 1:
                v = next((s2[1] for s2 in srcs if s2 is not other and len(s2) > 1), v)
            exp = {"equals" if equal else "not_equals": v}
    return obs, exp


def needs_of(b: dict, exp: dict | None) -> str | None:
    cat, cond = b.get("category") or "", (b.get("condition") or "")
    if cat == "enum-compare":
        ref = (exp or {}).get("equals") or (exp or {}).get("not_equals") or cond.rsplit("==", 1)[-1].strip()
        cls = str(ref).split("->")[0] if "->" in str(ref) else None
        name = cls.strip("L;").rsplit("/", 1)[-1] if cls else "enum"
        return f"ui-state:{name}"
    if cat == "emptiness":
        return "empty" if (exp or {}).get("value") == "empty" else "non-empty"
    if cat == "null-check" or "!= null" in cond or "== null" in cond:
        return "null" if exp and exp.get("value") is None and "value" in exp else "non-null"
    return None


DYN_WEIGHTS = {"hops": 1, "gaps": 5, "unresolved_blockers": 1, "no_widget_match": 2}   # S9: starting point to tune


def dyn_cost(parts: dict) -> int:
    """S9: dynamic cost of a path = hops in launch_chain + 5 x gaps + unresolved blockers + 2 if no widget match."""
    return sum(DYN_WEIGHTS[k] * parts.get(k, 0) for k in DYN_WEIGHTS)


def common_prefix(a, b) -> int:
    n = 0
    for x, y in zip(a or [], b or []):
        if x != y:
            break
        n += 1
    return n


def user_input(b: dict) -> bool:
    """False for guards a user cannot satisfy by input: null checks on loaded data / parameters / captured
    values, and transient progress flags (isLoading, isSending ...): the plan waits for them instead."""
    cat = b.get("category") or ""
    v = (str(b.get("variable") or "") + " " + str(b.get("condition") or "")).lower()
    if cat in ("null-check", "captured", "call-result") or "!= null" in v or "== null" in v:
        return False
    if any(t in v.replace("_", "") for t in TRANSIENT):
        return False
    return True


def resolve_action(comp: dict, blocker: dict) -> str:
    a = comp.get("action") or "click"
    if a == "check" and blocker.get("required") == "false":
        return "uncheck"
    return a


def component_type(widget: str | None, app_widget: str | None, event: str | None) -> str:
    """v9: the kind of UI component, for a person / an executor: button, text-field, checkbox, switch, tab,
    navigation-item, menu-item, list-item, chip, icon-button, fab, slider, dialog, clickable, callback, ..."""
    w = (widget or "").split("-")[0].split(";->")[-1]
    a = (app_widget or "").split(";->")[-1].split("-")[0]
    for names, t in ((("IconButton", "IconToggleButton", "FilledIconButton", "OutlinedIconButton"), "icon-button"),
                     (("FloatingActionButton", "ExtendedFloatingActionButton", "SmallFloatingActionButton",
                       "LargeFloatingActionButton"), "fab"),
                     (("NavigationBarItem", "NavigationRailItem", "NavigationDrawerItem", "BottomNavigationItem"),
                      "navigation-item"),
                     (("Tab", "LeadingIconTab", "SegmentedButton"), "tab"),
                     (("DropdownMenuItem",), "menu-item"),
                     (("ListItem",), "list-item"),
                     (("Checkbox", "TriStateCheckbox"), "checkbox"), (("Switch",), "switch"),
                     (("RadioButton",), "radio-button"), (("Slider", "RangeSlider"), "slider"),
                     (("AlertDialog", "Dialog", "BasicAlertDialog", "ModalBottomSheet"), "dialog"),
                     (("SwipeToDismissBox", "SwipeToDismiss"), "swipe"),
                     (("PullToRefreshBox", "PullRefreshIndicator"), "pull-refresh")):
        if w in names:
            return t
    if "Chip" in w:
        return "chip"
    if "TextField" in w:
        return "text-field"
    if w.endswith("Button"):
        return "button"
    if w in ("clickable", "combinedClickable", "selectable", "toggleable", "Clickable", "Surface", "Card",
             "ElevatedCard", "OutlinedCard"):
        return "clickable" + (f" ({a})" if a else "")
    if w.startswith(("LazyColumn", "LazyRow", "LazyVerticalGrid", "LazyHorizontalGrid", "LazyVerticalStaggeredGrid",
                     "HorizontalPager", "VerticalPager")):
        return "lazy-list-item"                         # the handler runs from an item of this list / pager
    if event == "callback":
        return "callback"
    if ";->" in (widget or ""):
        return "app-composable"
    return (w or "unknown").lower()


def clickable_record(click: dict | None) -> dict | None:
    """v10: the clickable as written to the component: what to touch and its smali."""
    if not click:
        return None
    keys = ("kind", "widget", "role", "how", "widget_smali", "call_site", "in")
    out = {k: click.get(k) for k in keys if click.get(k)}
    if click.get("chain"):
        out["click_lambda"] = {k: v for k, v in click["chain"][0].items() if k != "forwarded"}
    if click.get("wrappers"):
        out["wrappers"] = click["wrappers"][:4]
    if click.get("through"):
        out["through"] = click["through"][:4]
    return out


def click_matchers(click: dict | None, id_field, fallback: list | None) -> list | None:
    """v10: matchers in the order the agent reaches them (click lambda first); the v9 matcher only when the
    clickable is not resolved."""
    from .clickable import matchers
    ms = matchers(click, id_field)
    if not ms:
        ms = [{**m, "detect": "unresolved"} for m in fallback or []]
    return ms or None


def instance_of(lam: dict | None) -> str | None:
    """v10: the instance key of a widget row: the lambdas its handler forwards to (class#id, in order)."""
    fw = [f"{f.get('class')}#{f.get('class_id')}" for f in (lam or {}).get("forwarded_by") or [] if f.get("class")]
    if (lam or {}).get("class") and lam.get("class_id") is not None:
        # v12: one call site run for several list items (Breezy's preference row): the handler's R8 case tells the
        # items apart (else all items share one component id)
        fw.insert(0, f"{lam['class']}#{lam['class_id']}")
    return "|".join(fw) or None

