"""Check a ui-tree.json (from playground/ui-tree) against the build's R8 mapping.txt, usage.txt
and Compose compiler reports.

    python check_r8.py <ui-tree.json> <mapping.txt> <usage.txt> <compose_compiler dir> <out.json>

Three questions:
  1. named widgets  - for every emit that ui-tree named (keycat/yaml), is the callee really that
                      composable once retraced through mapping.txt?
  2. nodes          - is every detected boundary method really a composable (a frame of the
                      retraced method takes androidx.compose.runtime.Composer)?
  3. app composables- of the composables in the compiler reports, which survive as a method,
                      which are only inlined, which R8 removed (usage.txt), and which ui-tree found.
"""
import collections
import csv
import json
import pathlib
import re
import sys

COMPOSER = "androidx.compose.runtime.Composer"
PRIM = {"void": "V", "boolean": "Z", "byte": "B", "char": "C", "short": "S", "int": "I",
        "long": "J", "float": "F", "double": "D"}
PLATFORM = ("java.", "javax.", "android.", "dalvik.")
CLASS_RE = re.compile(r"^(\S+) -> (\S+):$")
METH_RE = re.compile(r"^(?:(\d+):(\d+):)?(\S+) (\S+?)\((.*?)\)(?::(\d+)(?::(\d+))?)? -> (\S+)$")


def base_name(name):
    """Kotlin name decorations -> source name: value-class mangling (Text-fLXpl1I, Text--4IGK_g),
    internal-visibility module suffix (animateTo$animation_core) and synthetic accessors
    (access$DialogLayout)."""
    if name.startswith("access$"):
        name = name[len("access$"):]
    if not name.startswith("-"):
        name = name.split("-")[0]
    m = re.match(r"^(.+)\$[a-z0-9_]+$", name)
    return m.group(1) if m else name


class Mapping:
    def __init__(self, path):
        self.o2n = {}                           # original class -> obfuscated class
        self.n2o = collections.defaultdict(set) # obfuscated class -> original classes (merging)
        # (obf class, obf method) -> list of frame stacks; a stack is a list of frames, outer last
        self.methods = collections.defaultdict(list)
        self.outer_names = collections.defaultdict(set)   # "pkg.Cls.name" -> count of outer frames
        self.inlined_names = set()
        cls = None
        stack, stack_key = [], None
        last = None

        def flush():
            nonlocal stack, stack_key
            if stack:
                self.methods[(stack_key[0], stack_key[1])].append(stack)
            stack, stack_key = [], None

        for raw in open(path, encoding="utf-8", errors="replace"):
            line = raw.rstrip("\n")
            s = line.strip()
            if s.startswith("#"):
                if last is not None and "residualsignature" in s:
                    try:
                        last["residual"] = json.loads(s[1:].strip())["signature"]
                    except Exception:
                        pass
                continue
            if not line.startswith(" "):
                flush()
                m = CLASS_RE.match(line)
                cls = None
                # "ComposeStackTrace -> $$compose:" is not code: it maps Compose group keys
                # (m$<key>) to source frames for Compose stack traces, removed functions included
                if m and m.group(2) == "$$compose":
                    m = None
                if m:
                    cls = (m.group(1), m.group(2))
                    self.o2n[m.group(1)] = m.group(2)
                    self.n2o[m.group(2)].add(m.group(1))
                continue
            m = METH_RE.match(s)
            if not m or cls is None:
                continue
            a, b, ret, qname, params, _, _, obf = m.groups()
            ocls = qname.rsplit(".", 1)[0] if "." in qname else cls[0]
            name = qname.rsplit(".", 1)[-1]
            frame = {"cls": ocls, "name": name, "ret": ret,
                     "params": [p for p in params.split(",") if p], "residual": None,
                     "range": (a, b)}
            key = (cls[1], obf, (a, b))
            if a is None or stack_key != key:
                flush()
                stack_key = key
            stack.append(frame)
            last = frame
            if a is None:
                flush()
        flush()
        # R8 9.4 appends an artificial outer frame with package-less names and original line 0
        # (e.g. "void ChangeList.<Name>(...,GapComposer,int,int):0"): drop it
        for stacks in self.methods.values():
            for st in stacks:
                # (synthetic classes such as Foo$$ExternalSyntheticLambda3 are package-less too,
                # so the frame must also repeat the name of the real method right before it)
                if len(st) > 1 and "." not in st[-1]["cls"] and st[-2]["name"] == st[-1]["name"]:
                    art = st.pop()      # its residualsignature belongs to the real outer frame
                    st[-1]["residual"] = st[-1]["residual"] or art["residual"]
        # the residualsignature record is written once, after the first range of a method:
        # give it to every range of the same original method
        for stacks in self.methods.values():
            res = {}
            for st in stacks:
                o = st[-1]
                if o["residual"]:
                    res[(o["cls"], o["name"], tuple(o["params"]))] = o["residual"]
            for st in stacks:
                o = st[-1]
                o["residual"] = o["residual"] or res.get((o["cls"], o["name"], tuple(o["params"])))
        for stacks in self.methods.values():
            for st in stacks:
                o = st[-1]
                self.outer_names[f"{o['cls']}.{o['name']}"] = True
                for f in st[:-1]:
                    self.inlined_names.add(f"{f['cls']}.{f['name']}")

    def desc(self, t):
        dims = 0
        while t.endswith("[]"):
            t, dims = t[:-2], dims + 1
        d = PRIM.get(t) or "L" + self.o2n.get(t, t).replace(".", "/") + ";"
        return "[" * dims + d

    def frame_desc(self, f):
        if f["residual"]:
            return f["residual"]
        return "(" + "".join(self.desc(p) for p in f["params"]) + ")" + self.desc(f["ret"])

    def frame_pattern(self, f):
        """Descriptor regex where original classes without a class line (vertically merged away
        without a mergedClasses record, e.g. the Composer interface into GapComposer) match any
        class type."""
        def one(t):
            dims = 0
            while t.endswith("[]"):
                t, dims = t[:-2], dims + 1
            if t in PRIM:
                d = re.escape(PRIM[t])
            elif t in self.o2n or t.startswith(PLATFORM):
                d = re.escape("L" + self.o2n.get(t, t).replace(".", "/") + ";")
            else:
                d = r"L[^;]+;"
            return re.escape("[") * dims + d
        return re.compile(r"\(" + "".join(one(p) for p in f["params"]) + r"\)" + one(f["ret"]) + "$")

    def retrace(self, dex_method):
        """'Lcls;->name(proto)' -> list of stacks of the matching original method(s)."""
        m = re.match(r"^L(.+?);->(.+?)(\(.*)$", dex_method)
        if not m:
            return []
        ocls = m.group(1).replace("/", ".")
        name, proto = m.group(2), m.group(3)
        stacks = self.methods.get((ocls, name), [])
        if not stacks:
            return []
        # horizontally merged classes put several original methods behind one DEX method, and
        # only some of them carry a residualsignature record: take every stack that matches
        hit = [st for st in stacks if self.frame_desc(st[-1]) == proto or
               (not st[-1]["residual"] and self.frame_pattern(st[-1]).match(proto))]
        if hit:
            return hit
        # descriptor did not match (e.g. parameter removed without residual record): use the
        # stacks only if all of them share one outer method
        outers = {(st[-1]["cls"], st[-1]["name"]) for st in stacks}
        return stacks if len(outers) == 1 else []


def frames_of(stacks):
    return [f for st in stacks for f in st]


def load_usage(path):
    removed_classes, removed_members = set(), collections.defaultdict(set)
    cls = None
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.rstrip("\n")
        if not line.startswith(" "):
            if line.endswith(":"):
                cls = line[:-1]
            else:
                removed_classes.add(line.strip())
                cls = None
            continue
        if cls:
            m = re.search(r"(\S+)\(", line)
            if m:
                removed_members[cls].add(m.group(1))
    return removed_classes, removed_members


def load_reports(cc_dir):
    """App composables from <module>-composables.csv (functions only, no lambdas)."""
    out = []
    for f in sorted(pathlib.Path(cc_dir).rglob("*-composables.csv")):
        module = str(f.parent.relative_to(cc_dir))
        for row in csv.DictReader(open(f)):
            if row.get("isLambda") == "1":
                continue
            fq = row["package"]                      # pkg.Name
            out.append({"module": module, "fq": fq, "pkg": fq.rsplit(".", 1)[0],
                        "name": row["name"], "inline": row.get("inline") == "1",
                        "restartable": row.get("restartable") == "1"})
    return out


def main(tree_p, map_p, usage_p, cc_dir, out_p):
    tree = json.load(open(tree_p))
    mp = Mapping(map_p)
    removed_classes, removed_members = load_usage(usage_p)
    pkg = tree["package"]

    # 1. named widgets
    named = []
    for nk, node in tree["nodes"].items():
        for e in node["emits"]:
            if not e.get("name"):
                continue
            stacks = mp.retrace(e["callee"])
            frames = frames_of(stacks)
            outer = {base_name(st[-1]["name"]) for st in stacks}
            inner = {base_name(f["name"]) for f in frames}
            if not stacks:
                verdict = "unresolved"
            elif e["name"] in outer:
                verdict = ("correct_via_accessor"
                           if any(st[-1]["name"].startswith("access$") for st in stacks)
                           else "correct")
            elif e["name"] in inner:
                verdict = "inlined"       # callee is another method that has the widget inlined
            else:
                verdict = "wrong"
            named.append({"node": nk, "callee": e["callee"], "claimed": e["name"],
                          "by": e.get("named_by"), "verdict": verdict,
                          "actual": sorted({f"{st[-1]['cls']}.{st[-1]['name']}" for st in stacks})})

    # 2. nodes
    reports = load_reports(cc_dir)
    report_owners = {r["pkg"] for r in reports} | {r["pkg"].rsplit(".", 1)[0] for r in reports}
    nodes = []
    for nk, node in tree["nodes"].items():
        stacks = mp.retrace(nk)
        frames = frames_of(stacks)
        if not stacks:
            verdict = "unresolved"
        elif any(COMPOSER in p for f in frames for p in f["params"]):
            verdict = "composable"
        else:
            verdict = "not_composable"
        outer = sorted({f"{st[-1]['cls']}.{st[-1]['name']}" for st in stacks})
        nodes.append({"node": nk, "cls": node["cls"], "verdict": verdict, "actual": outer,
                      "app": any(o.split(".")[0:2] == pkg.split(".")[0:2] or
                                 o.rsplit(".", 1)[0] in report_owners or
                                 o.rsplit(".", 2)[0] in report_owners for o in outer)})

    # 3. app composables from the compiler reports
    node_outer = collections.Counter(o for n in nodes for o in n["actual"])
    gt = []
    for c in reports:
        def owner_ok(cls_name):
            # top-level fun: <pkg>.<File>Kt ; member fun: the report "package" is <pkg>.<Class>
            return cls_name == c["pkg"] or (cls_name.rsplit(".", 1)[0] == c["pkg"]
                                            and cls_name.endswith("Kt"))

        def hit(k):
            cls_name, meth = k.rsplit(".", 1)
            return base_name(meth) == c["name"] and owner_ok(cls_name)

        cands = [k for k in mp.outer_names if hit(k)]
        inl = [k for k in mp.inlined_names if hit(k)]
        rem = [rc for rc, ms in removed_members.items()
               if owner_ok(rc) and any(base_name(m) == c["name"] for m in ms)]
        rem += [rc for rc in removed_classes if rc == c["pkg"]]
        found = [k for k in cands if node_outer.get(k)]
        if cands:
            state = "method"
        elif inl:
            state = "inlined_only"
        elif rem:
            state = "removed"
        else:
            state = "absent"
        gt.append({**c, "state": state, "detected": bool(found), "where": cands or inl or rem})

    def cnt(xs, key):
        return dict(collections.Counter(x[key] for x in xs))

    summary = {
        "apk": tree["apk"], "package": pkg,
        "named_widgets": {"total": len(named), **cnt(named, "verdict")},
        "nodes": {"total": len(nodes), **cnt(nodes, "verdict"),
                  "app_nodes": sum(n["app"] for n in nodes)},
        "app_composables": {"total": len(gt), **cnt(gt, "state"),
                            "detected": sum(g["detected"] for g in gt),
                            "method_detected": sum(g["detected"] for g in gt
                                                   if g["state"] == "method")},
    }
    json.dump({"summary": summary, "named_widgets": named, "nodes": nodes,
               "app_composables": gt}, open(out_p, "w"), indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:6])
