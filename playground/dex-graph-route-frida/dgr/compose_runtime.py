"""Find the Compose runtime classes / members the Frida agent needs, from the DEX alone (R8 renames
them all). Anchors are what R8 cannot rename: the names of semantics property keys are string
literals in their `<clinit>` ("TestTag", "TestTagsAsResourceId", "OnClick", ...), and types.

  key class (SemanticsPropertyKey)   type of the static field a "TestTag" literal is stored into
  TestTag / TestTagsAsResourceId     those static fields
  SemanticsConfiguration + set()     the non-interface class with an instance method (Key, Object)V
                                     that is held in a field of a class with >= 2 own-type fields
  LayoutNode                         that class (own-type fields = parent and lookahead root)
  config field                       LayoutNode's field of type SemanticsConfiguration (the cache)
  parent field                       one of the own-type fields; the agent picks the one that is
                                     non-null for most live nodes (= the parent)

With a mapping, the result is cross-checked against the original names (reported, not used)."""
from __future__ import annotations

KEY_NAMES = ("TestTag", "TestTagsAsResourceId", "OnClick", "SetText")


def dotted(t: str) -> str:
    return t[1:-1].replace("/", ".")


def detect(dex) -> dict:
    keys: dict[str, str] = {}
    for cls in dex.by_class:
        for m in dex.methods(cls):
            if m.name != "<clinit>":
                continue
            for k, i in enumerate(m.ins):
                if i.op.startswith("const-string") and i.arg in KEY_NAMES and i.arg not in keys:
                    for j in m.ins[k + 1:k + 12]:
                        if j.op.startswith("sput-object"):
                            keys[i.arg] = j.arg                     # 'L<cls>;->A L<key type>;'
                            break
    if "TestTag" not in keys or "TestTagsAsResourceId" not in keys:
        raise SystemExit(f"Compose semantics keys not found in the DEX (found {sorted(keys)}): "
                         "not a Compose app, or Compose too old for TestTagsAsResourceId")
    key_cls = keys["TestTag"].split(" ")[1]
    setters = []
    for cls, ems in dex.by_class.items():
        for em in ems:
            if em.get_descriptor().replace(" ", "") == f"({key_cls}Ljava/lang/Object;)V" \
                    and "static" not in em.get_access_flags_string() and "abstract" not in em.get_access_flags_string():
                setters.append((cls, em.get_name()))
    best = None
    for C, setn in setters:
        for cls in dex.by_class:
            ci = dex.class_info(cls)
            if ci is None:
                continue
            fs = [(f.get_name(), f.get_descriptor()) for f in ci.get_fields() if "static" not in f.get_access_flags_string()]
            cfg = [n for n, t in fs if t == C]
            own = [n for n, t in fs if t == cls]
            if cfg and len(own) >= 2 and (best is None or len(fs) > best["n_fields"]):
                best = {"layout_node": cls, "config_field": cfg[0], "parent_fields": own,
                        "config_class": C, "set_method": setn, "n_fields": len(fs)}
    if best is None:
        raise SystemExit("LayoutNode / SemanticsConfiguration not found in the DEX")

    def key(name):
        fld, _ = keys[name].split(" ")
        c, f = fld.split("->")
        return {"class": dotted(c), "field": f}

    return {"layout_node": dotted(best["layout_node"]), "config_field": best["config_field"],
            "parent_fields": best["parent_fields"], "config_class": dotted(best["config_class"]),
            "set_method": best["set_method"], "key_class": dotted(key_cls),
            "test_tag": key("TestTag"), "res_id": key("TestTagsAsResourceId"),
            "other_keys": {k: key(k) for k in keys if k not in ("TestTag", "TestTagsAsResourceId")}}


def cross_check(rt: dict, mapping_path: str) -> dict:
    """Original names of what was detected (from mapping.txt), for the report only."""
    want = {"androidx.compose.ui.node.LayoutNode": rt["layout_node"],
            "androidx.compose.ui.semantics.SemanticsConfiguration": rt["config_class"],
            "androidx.compose.ui.semantics.SemanticsPropertyKey": rt["key_class"],
            "androidx.compose.ui.semantics.SemanticsProperties": rt["test_tag"]["class"],
            "androidx.compose.ui.semantics.SemanticsPropertiesAndroid": rt["res_id"]["class"]}
    found = {}
    for line in open(mapping_path, encoding="utf-8", errors="replace"):
        if line.startswith((" ", "#")) or "->" not in line:
            continue
        orig, obf = (x.strip() for x in line.rstrip()[:-1].split("->"))
        if orig in want:
            found[orig] = obf
            if len(found) == len(want):
                break
    return {o: {"detected": d, "mapping": found.get(o), "agree": found.get(o) == d} for o, d in want.items()}
