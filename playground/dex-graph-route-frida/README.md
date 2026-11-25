# dex-graph-route-frida

Same static search as [`../dex-graph-route`](../dex-graph-route): from a target smali method to every UI route (app start → screens → widget → handler → target). This tool then **drives the route on the emulator**. Frida gives every route step a random unique id and puts it on the live screen and widget, so that `uiautomator dump` shows them as `resource-id`. The runner then moves through the route by those ids, and verifies each screen before acting.

**Standalone.** Everything from `dex-graph-route` is copied in (`dgr/`, `dex_graph_route.py`). The Frida agent's approach (mutating live semantics objects instead of hooking) comes from [`../ui-tag-frida`](../ui-tag-frida), rewritten for R8 builds. No other tool's output is read.

```bash
npm install                     # frida-java-bridge (Frida 17 no longer bundles it); route_frida.sh does it if missing
./route_frida.sh <app.apk> '<smali signature>' [mapping.txt] [options]
./route_frida.sh $A/<app>.apk '<smali signature>' $A/<app>-mapping.txt --name <function name>
./route_frida.sh $A/<app>.apk '<smali signature>' --case <class id>      # no mapping
```

Options:
- **Device run:** `--path path_N` (default `path_0`), `--avd NAME` (default `Resizable_Device`), `--wait SEC` (2), `--step-timeout SEC` (40), `--repeat-ms MS` (400), `--no-fresh`, `--input-text TXT`.
- **Anything else** goes to the static search (`--name`, `--case`, `--max-paths`, …). `mapping.txt` is optional and only adds names.

Needs: `adb` and `emulator` from the Android SDK, a rooted AVD with `/data/local/tmp/frida-server` (17.x), node/npm, and uv. Python packages (`androguard`, `loguru`, `frida==17.24.3`) are installed by `uv run`.

| output | content |
|---|---|
| `output[/no-mapping]/<apk>.<target>[.<filter>].route-instr.json` | static routes (as in dex-graph-route), plus `action.match` and `screen_handlers` per route step (the runtime identities, below) |
| `….summary.json` | as in dex-graph-route, plus `package_name`, `frida_runtime` (the Compose classes found in the DEX) and, with a mapping, `frida_runtime_mapping_check` |
| `runs/<stamp>_<target>_<path>/frida-instr.json` | the route-instr with the **ids written into each route object**: `id`, `screen_tag`, `action.button_tag`, `verified`, `action.performed` |
| `runs/…/run.json` | per step: ids, screen verified, widget found, dumps, seconds, guards ticked, tap position, effect of the last action, result |
| `runs/…/plan.json`, `step*_dump*.xml`, `final.xml` | the agent's plan (with ids) and every uiautomator dump |

## What it does

| # | step | how |
|---|---|---|
| 0 | emulator | start the AVD if no device is attached and wait for `sys.boot_completed`; start frida-server (`adb root`); install the APK unless the device already has the same file (md5); launch with `pm clear` (fresh data, so the route starts at the app start) |
| 1.0 | ids | `agent.init()` makes a random id per route step (`java.util.UUID`, 8 hex, unique in the run) |
| 1.1 | screen tag | `<id>-screen` on the screen of step `id` |
| 1.2 | widget tag | `<id>-button-<x>` on the step's widget; `x` = 0, 1, … when the same handler is on several widgets |
| 2 | dump | `uiautomator dump` |
| 3 | wait | `--wait` seconds (2) |
| 4 | act | tap the centre of the node whose resource-id is `<id>-button-0`; text-input = tap + `input text` |
| 5 | loop | next step: dump until its `<id>-screen` is present (**verification that we moved**), wait, act … until the end of the route |

### How the agent finds the screen and widget on an R8 build (no names, no hooks)

Hooking the Compose accessibility path crashes the app on this ART (see ui-tag-frida, report #29). The agent therefore **mutates live objects** every `--repeat-ms` (Compose rebuilds semantics on recomposition):

1. `Java.choose(LayoutNode)` finds the live layout nodes. Each node's cached `SemanticsConfiguration` field is what the accessibility delegate turns into node info.
2. **Widget = by its handler lambda.** The static route knows the handler of each step: the lambda the trigger hop creates (class + R8 class id), plus any forwarding wrappers ui-handlers found (`action.match`). For each node with a click / text / toggle action, the agent searches the semantics object graph, using reflection and a bounded search (depth 7, at most 400 objects), for a live object of that class whose class-id field holds that id. This is exact, and it works when static widget resolution failed (`ui-event-unresolved`).
3. **Screen = above its own handlers.** `screen_handlers` lists every handler ui-handlers found on that screen. The agent takes the nodes holding them, finds their lowest common ancestor through the parent field, then climbs to the nearest semantics node that is not an action node.
4. It tags with `config.set(TestTag, tag)` and `config.set(TestTagsAsResourceId, true)`.

The Compose classes are renamed by R8, so they are found **in the DEX** (`dgr/compose_runtime.py`), anchored on strings R8 keeps:

| what | anchor |
|---|---|
| `SemanticsPropertyKey`, `TestTag`, `TestTagsAsResourceId` | the `"TestTag"` / `"TestTagsAsResourceId"` literals in a `<clinit>`, then the static field written next |
| `SemanticsConfiguration` + `set` | non-abstract instance method `(Key, Object)V`, held by a class with ≥ 2 own-type fields |
| `LayoutNode`, its config field, parent candidates | that class; field of the config type; own-type fields |
| parent field | chosen at runtime: the own-type field that is non-null for most nodes (`_foldedParent`) |

With a mapping, the classes found are cross-checked against it (`frida_runtime_mapping_check`).

### Things the static route does not know (handled at run time)
- **Disabled widget (UI guard).** For example, a 'create account' button can stay disabled until an "I agree…" checkbox is ticked. When the tagged widget is `enabled=false`, the runner ticks every unchecked checkbox / switch on the screen, then re-checks. If the widget is still disabled, the step fails.
- **Widget off-screen.** If the screen is verified but the widget isn't in the dump, the runner swipes the screen up (at most 4 times).
- **Effect of the last action.** It reports `left the screen` / `UI changed on the same screen` / `no visible change`. If the effect is `no visible change`, the result says so instead of `completed`.

## Limits
- **Routes must start at the app start** (`origin: app-start`). For `entry-point:*` origins (bottom bar after login, start-destination resolver, deep link) the steps before the first screen are unknown. The run warns and fails at step 0 unless the app is already there (use `--no-fresh`).
- **Guard handling is a heuristic.** It only ticks checkboxes and switches. Logins, OTPs, permissions and server data are not handled.
- **The effect is observed, not traced.** The tool checks that the last action changed the UI or left the screen; it does not prove the target method ran (method hooks are impossible on this ART).
- **Widgets must expose a semantics action** (click / text / toggle) whose objects reach the handler within the search bound. A handler used only through a custom gesture modifier would not be found.
- Only the first widget (`-button-0`) is acted on. Further copies (e.g. responsive variants) are tagged but not used.
- One `uiautomator dump` at a time (concurrent dumps crash the dumper, per ui-tag-frida).
