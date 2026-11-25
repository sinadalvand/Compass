"""Basic widget type of a library composable: taxonomy rule by name, else library-side evidence."""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def base_name(name: str) -> str:
    """Same normalisation as playground/ui-tree-check/check_r8.py base_name (kept identical so the
    evaluation compares like with like): Text-fLXpl1I -> Text, animateTo$animation_core -> animateTo,
    access$DialogLayout -> DialogLayout."""
    if name.startswith("access$"):
        name = name[len("access$"):]
    if not name.startswith("-"):
        name = name.split("-")[0]
    m = re.match(r"^(.+)\$[a-z0-9_]+$", name)
    return m.group(1) if m else name


@lru_cache(maxsize=1)
def _rules() -> list[tuple[str, re.Pattern, re.Pattern | None]]:
    data = yaml.safe_load((HERE / "taxonomy.yaml").read_text())
    return [(r["type"], re.compile(r["name"]), re.compile(r["cls"]) if r.get("cls") else None)
            for r in data["rules"]]


# library-side evidence: substrings of called methods ("Lcls;->name") -> flag
EVIDENCE = [
    ("text_input", re.compile(r"(BasicTextField|CoreTextField|TextFieldCoreModifier|TextFieldDecoratorModifier)")),
    ("toggle", re.compile(r"(ToggleableKt;->(toggleable|triStateToggleable)|SelectableKt;->selectable)")),
    ("dialog", re.compile(r"(AndroidDialog_androidKt;->Dialog|AndroidPopup_androidKt;->Popup)")),
    ("list", re.compile(r"(LazyLayoutKt;->LazyLayout|LazyListKt;->LazyList|LazyGridKt;->LazyGrid|PagerKt;->Pager)")),
    ("clickable", re.compile(r"ClickableKt;->(clickable|combinedClickable)")),
    ("image", re.compile(r"(ImageKt;->Image|PainterModifierKt;->paint|IconKt;->Icon)")),
    ("text", re.compile(r"(BasicTextKt;->BasicText|TextKt;->Text)")),
    ("scroll", re.compile(r"ScrollKt;->(verticalScroll|horizontalScroll)")),
    ("role", re.compile(r"SemanticsPropertiesKt;->setRole")),
    ("layout", re.compile(r"(LayoutKt;->Layout|SubcomposeLayoutKt;->SubcomposeLayout)")),
]
EVIDENCE_ORDER = [("text_input", "text_input"), ("toggle", "toggle"), ("dialog", "dialog"), ("list", "list"),
                  ("clickable", "button"), ("image", "image"), ("text", "text"), ("scroll", "scroll"),
                  ("layout", "layout")]


def evidence_of(callees: set[str]) -> set[str]:
    return {flag for flag, rx in EVIDENCE for c in callees if rx.search(c)}


def basic_type(fq_cls: str, base: str, evidence: set[str]) -> tuple[str | None, str | None]:
    """(type, source) with source 'name' or 'evidence'."""
    for t, nrx, crx in _rules():
        if crx is not None and not crx.search(fq_cls):
            continue
        if nrx.search(base):
            return t, "name"
    if "ComposableSingletons" in fq_cls or "$lambda" in fq_cls or "$lambda" in base or base.startswith("lambda"):
        return "lambda", "name"
    for flag, t in EVIDENCE_ORDER:
        if flag in evidence:
            return t, "evidence"
    return None, None
