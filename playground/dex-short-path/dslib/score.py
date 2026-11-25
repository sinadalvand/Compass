"""Penalties that make a UI trigger path hard (or impossible) to drive automatically.

Four families (higher = harder), inspired by ui-handlers (locators), ui-conditions (guards) and
ui-navigation-path (entries):

  entry     the path starts at an entry you cannot trigger from a test
            (system-only intent, BOOT_COMPLETED, push / FCM, widget, app shortcut)
  locator   a widget step has no usable locator (no text / contentDescription / testTag and no
            stable index: it sits in a list / loop item)
  guard     a step is behind a guard that is unsatisfiable or out of scope
            (OTP / verification code, payment / billing, camera / scan, biometric, permission,
            live server data)
  external  a step hands off to another app (share sheet, file / photo picker, browser, chooser,
            take-photo, document contracts)

All detection is name / anchor based and heuristic; it reads the APK but never the mapping (labels
only). The levels are meant for ranking, not as ground truth.
"""
from __future__ import annotations

import collections
import re

from .dex import Dex, Method, params_of, track

# ---- tokens (case-insensitive, matched against class / method / field / string names on a method)
GUARD_TOKENS = {
    "otp": (2, "OTP / verification code"),
    "verifyemail": (2, "email verification"),
    "verificationcode": (2, "verification code"),
    "verifyotp": (2, "OTP verification"),
    "payment": (2, "payment"), "billing": (2, "billing"), "purchase": (2, "purchase / IAP"),
    "subscription": (2, "subscription"), "checkout": (2, "checkout"), "stripe": (2, "payment (Stripe)"),
    "camera": (2, "camera"), "takepicture": (2, "camera"), "qrscan": (2, "QR / camera scan"),
    "biometric": (2, "biometric"), "fingerprint": (2, "biometric"),
    "captcha": (2, "captcha"), "recaptcha": (2, "captcha"),
    "permission": (1, "runtime permission"),
}
# "live server data": a guard whose value comes from a network / repository / remote call
SERVER_TOKENS = ("repository", "apiservice", "remotedatasource", "retrofit", "httpclient",
                 "networkdatasource", "graphql", "firestore", "firebasedatabase")

# ---- external-app handoff: Intent actions and ActivityResult contracts
INTENT_ACTIONS = {
    "android.intent.action.SEND": "share sheet",
    "android.intent.action.SEND_MULTIPLE": "share sheet",
    "android.intent.action.VIEW": "browser / viewer",
    "android.intent.action.GET_CONTENT": "file picker",
    "android.intent.action.OPEN_DOCUMENT": "document picker",
    "android.intent.action.CREATE_DOCUMENT": "document creator",
    "android.intent.action.PICK": "picker",
    "android.intent.action.CHOOSER": "chooser",
    "android.media.action.IMAGE_CAPTURE": "camera app",
    "android.media.action.VIDEO_CAPTURE": "camera app",
}
CONTRACT_CLASSES = {
    "GetContent": "file picker", "GetMultipleContents": "file picker",
    "OpenDocument": "document picker", "CreateDocument": "document creator",
    "OpenDocumentTree": "folder picker", "PickVisualMedia": "photo picker",
    "TakePicture": "camera app", "TakePicturePreview": "camera app", "CaptureVideo": "camera app",
    "RequestPermission": "permission dialog", "RequestMultiplePermissions": "permission dialog",
}
CHOOSER_CALLS = ("Landroid/content/Intent;->createChooser", "CustomTabsIntent", "->startActivity",
                 "->startActivityForResult", "ShareCompat")

# ---- entries that a test harness cannot fire
UNTRIGGERABLE_INTENTS = re.compile(
    r"BOOT_COMPLETED|MY_PACKAGE_REPLACED|PACKAGE_REPLACED|LOCKED_BOOT_COMPLETED|TIME_SET|"
    r"CONNECTIVITY_CHANGE|SMS_RECEIVED|PUSH|FCM|FirebaseMessaging|RemoteMessage|AppWidget|"
    r"\.shortcut\.|android\.intent\.action\.QUICKBOOT")


def _names_of(m: Method) -> tuple[list[str], list[str]]:
    """(invoke targets, const-strings) referenced by a method."""
    calls = [i.arg for i in m.ins if i.op.startswith("invoke")]
    strs = [i.arg for i in m.ins if i.op.startswith("const-string")]
    fields = [i.arg.split(" ")[0] for i in m.ins if i.op.startswith(("iget", "sget", "iput", "sput"))]
    return calls + fields, strs


def external_app(dex: Dex, sig: str) -> tuple[int, str]:
    m = dex.get(sig)
    if m is None:
        return 0, ""
    for i in m.ins:
        if i.op.startswith("const-string") and i.arg in INTENT_ACTIONS:
            return 2, INTENT_ACTIONS[i.arg]
        if i.op.startswith("invoke"):
            for c, why in CONTRACT_CLASSES.items():
                if f"ActivityResultContracts${c};" in i.arg or f"/{c};-><init>" in i.arg:
                    return 2, why
            if any(tok in i.arg for tok in CHOOSER_CALLS) and "startActivityForResult" not in i.arg:
                # startActivity to a built Intent counts only with an external action (handled above)
                if "createChooser" in i.arg or "CustomTabsIntent" in i.arg or "ShareCompat" in i.arg:
                    return 2, "chooser / custom-tab"
    return 0, ""


def guard_risk(dex: Dex, sig: str) -> tuple[int, str]:
    """Worst guard token referenced by the method (0 none, 1 permission/soft, 2 out of scope)."""
    m = dex.get(sig)
    if m is None:
        return 0, ""
    refs, strs = _names_of(m)
    blob = " ".join(refs + strs).lower()
    best, why = 0, ""
    for tok, (lvl, label) in GUARD_TOKENS.items():
        if tok in blob and lvl > best:
            best, why = lvl, label
    if best < 2 and any(t in blob for t in SERVER_TOKENS):
        # a repository / network call that gates the step: live data that a test can't synthesise
        best, why = max(best, 1), why or "live server data"
    return best, why


# ---------------------------------------------------------------- locators (per widget node)
def load_strings(apk: str) -> dict[int, str]:
    """Default-locale string resources (id -> value), for stringResource(R.string.x) locators."""
    try:
        from androguard.core.apk import APK
        res = APK(apk).get_android_resources()
    except Exception:
        return {}
    out: dict[int, str] = {}
    for locales in (res.get_resolved_strings() if res else {}).values():
        for rid, v in (locales.get("DEFAULT") or {}).items():
            out.setdefault(rid, v)
    return out


def _loops(m: Method) -> list[tuple[int, int]]:
    """Back-edge body ranges (pc): widgets emitted inside have an unstable index (list items)."""
    by_pc = {i.pc: n for n, i in enumerate(m.ins)}
    out = []
    for n, i in enumerate(m.ins):
        if i.op.startswith(("if-", "goto")) and i.raw is not None:
            tgt = i.pc + i.raw.get_ref_off()
            if tgt < i.pc and tgt in by_pc:
                out.append((tgt, i.pc))
    return out


def _testtag_strings(m: Method, strings: dict) -> set:
    """pc of const-string / string-resource reads used as testTag / contentDescription locators."""
    tags = set()
    for n, i in enumerate(m.ins):
        if i.op.startswith("const-string"):
            tags.add(i.pc)                                   # any literal is a potential text locator
        elif i.op.startswith("const") and n + 1 < len(m.ins):
            try:
                rid = int(i.arg, 0)
            except (ValueError, TypeError):
                continue
            if rid in strings:
                tags.add(i.pc)
    return tags


class Locators:
    def __init__(self, dex: Dex, strings: dict):
        self.dex, self.strings = dex, strings
        self._cache: dict[str, tuple] = {}

    def _method_info(self, sig: str):
        if sig not in self._cache:
            m = self.dex.get(sig)
            self._cache[sig] = (m, _loops(m) if m else [], _testtag_strings(m, self.strings) if m else set())
        return self._cache[sig]

    def widget(self, node: dict) -> tuple[int, str]:
        """0 = text / resource / testTag locator; 1 = type + stable index; 2 = no stable locator."""
        if node.get("text"):
            return 0, "text"
        sig = node.get("method")
        idx = node.get("idx")
        m, loops, tags = self._method_info(sig) if sig else (None, [], set())
        if m is None:
            return 1, "type+index (no DEX)"
        # the widget's own instruction and a small window after it (its Modifier chain)
        pc = next((i.pc for i in m.ins if i.k == idx), None)
        in_loop = pc is not None and any(a <= pc < b for a, b in loops)
        if pc is not None and any(pc <= t <= pc + 12 for t in tags):
            return 0, "testTag / label"
        if in_loop:
            return 2, "list / loop item (no stable index)"
        return 1, "type + index"


# ---------------------------------------------------------------- entries (optional nav)
def entry_penalty(root_sig: str, nav: dict | None, root_label: str) -> tuple[int, str]:
    """If a navigation-path JSON is given, whether the screen holding `root` is reachable only via
    an untriggerable entry. Without it, flag only when the root label itself looks system-driven."""
    blob = f"{root_sig} {root_label}"
    if UNTRIGGERABLE_INTENTS.search(blob):
        return 2, "system-only entry"
    if not nav:
        return 0, ""
    # map the root method to a route (its screen_composable), then inspect that route's entries
    route = None
    for r in nav.get("routes", []):
        if r.get("screen_composable") and root_sig.startswith(r["screen_composable"].split("(")[0]):
            route = r["route"]
            break
    if route is None:
        return 0, ""
    ins = [e for e in nav.get("entry_points", []) if e.get("to") == route]
    navigable = any(e for e in nav.get("edges", []) if e.get("to") == route)
    if ins and not navigable:
        if any(UNTRIGGERABLE_INTENTS.search(f"{e.get('via', '')} {e.get('original', '')}") for e in ins):
            return 2, "reachable only via system entry"
        if all(e.get("kind") == "graph" for e in ins):
            return 0, ""
    return 0, ""


def route_of(nav: dict | None, root_sig: str) -> str | None:
    if not nav:
        return None
    for r in nav.get("routes", []):
        sc = r.get("screen_composable")
        if sc and root_sig.startswith(sc.split("(")[0]):
            return r["route"]
    return None
