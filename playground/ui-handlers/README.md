# ui-handlers

Finds the **event lambdas** of a Compose screen, starting from [`ui-screen-tree`](../ui-screen-tree)
output:
- **click**: `onClick` of buttons, icon buttons, cards, clickable composables;
- **text input**: `onValueChange` of text fields;
- toggle and other actions.

For each lambda it reports:
- the widget that receives it;
- the chain of composables / lambdas it was passed through;
- the place where the lambda object is created;
- what its body calls.

**Standalone:** it uses only androguard; nothing outside this folder is imported.

```
pip install -r requirements.txt        # androguard 4.1.4, loguru (Python 3.11+)
python ui_handlers.py <screen-tree.json> --apk <app.apk> [--mapping mapping.txt]
                      [--app-prefix PKG ...] [--out-dir output]
```

| output | content |
|---|---|
| `output/<stem>.handlers.json` | **without mapping.** Obfuscated names only. The mapping is not read, and `original` labels in the screen tree are stripped before analysis. |
| `output/<stem>.handlers.mapped.json` | **with `--mapping`.** The same rows, plus original names for the widget call, every composable / lambda hop, the lambda's creating method, its body frames, the calls it makes, and captured fields. |

The APK must be the build the screen tree was made from. The script checks this: if fewer than
half of the tree's call sites exist in the APK, it stops with "the screen tree was built from a
different build of the app".

## How it works

| step | what |
|---|---|
| receivers | every widget node, and every unboundaried app call (an R8 class-merged widget, e.g. an app button wrapper) |
| handler args | the call instruction at the node's `method#idx`. An argument counts as a handler if its declared type is a **functional interface** (one abstract method), looked up in the DEX, so obfuscated `kotlin.jvm.functions.FunctionN` work: arity 0 = action, 1 = value callback. Arity ≥ 2 (content lambdas) is skipped. |
| role | `onClick` = the first `Function0` of a Button / IconButton / Card / Chip / app button with a label. `onValueChange` (**text-input**) = the `Function1` right after the `String` value of a TextField / BasicTextField. Checkbox / Switch / Slider = toggle. Other `Function0` of a named widget = action. Everything else goes to `other_lambdas` (e.g. `VisualTransformation`, scope lambdas, Compose internals). |
| **origin** | reaching definitions over the CFG (a real value beats a `null` default). The value is followed through `param:N` hops (to the enclosing composable's caller, via the tree) and through **captured fields** (to the constructor call that filled them; content lambdas are looked up in the unit that *contains* the call they are passed to). It ends at the `new-instance` (class + R8 class id) or at a singleton lambda (`<clinit>`). |
| class id | the constructor argument stored into the class's **dispatch field**. The "first int" is not enough: a function reference's first int is its arity. |
| **forwarding** | a lambda whose body only invokes a captured handler (`IconButton(onClick = { onTrailingIconClick() })`) is followed to the real handler. A forward to `null` is marked `forwards_to: null`. |
| **function references** | `vm::onEmailChanged` keeps its target's name and signature as strings in the constructor call, so `reference_strings` names the handler even **without** a mapping |
| handlers used inside a composable | a function-typed parameter of an app composable that is not passed to any child call in the tree (and not captured by a tree lambda) ends inside it, typically in `Modifier.clickable { … }`. Reported with `consumed_inside: true`. Processed deepest first, so each is reported once. |
| body | the lambda class's implementation of the interface method, limited to its class-id case: calls and fields read |

## Limits

- **Handlers bound only through a Modifier inside a library widget** are not seen. `Text(Modifier.clickable{…})` inside *app* composables is reported at that composable (`consumed_inside`), not at the `Text`.
- **Hop labels can pick an inlined frame.** When R8 inlines heavily, the mapped name of a hop may be an inlined callee (e.g. `fillMaxSize$default` instead of the app composable). The unmapped output is unaffected.
- **Loop items:** a handler taken from list data inside a loop can stay unresolved.
- **Parameter names are not recovered** (R8): handlers are named by function-reference strings or the mapping.

## Same composable called twice
Handler rows are de-duplicated per screen-tree path. An app composable called twice in one screen (e.g. two checkbox calls) expands into two subtrees with the same node ids, so the path key also includes each node's `call_id`. Before this, the second checkbox's `onCheckedChange` was dropped.
