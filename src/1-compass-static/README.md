# 1-compass-static — static UI path finder for Compose APKs (Compass)

For every target (smali signature) of a `.seed` file, this finds the routes from the outermost UI down
to the target, and writes **one JSON per APK**. The JSON is keyed by target like GAPS'
`<app>-instr.json`, and each target's paths are **sorted shortest → longest**.

```
{ "<target smali>": { "path_0": {...}, "path_1": {...} }, "<target without path>": {}, ... }
```

The search logic comes from `playground/dex-graph-route(-frida)` (backward DEX slice → screen → widget
handler → navigation from the app start). It is vendored in `cslib/`, and the ui-tree builder from
`playground/ui-tree` in `uitree/` + `data/`, and the APK-side naming of `playground/compose-widget-db` in
`cwdblib/`. Its SQLite DB is a copy in `data/compose_widgets.sqlite` (`--cwdb-path`; rebuild it with
`playground/compose-widget-db` and copy it here again). The code is **standalone**: it imports nothing
outside itself, reads no other tool's output and no file from `playground/`.

```bash
./run.sh --seed ../../evaluation_data/compass_noR8_seeds/dev.sina.toyapp.seed     # APK: temp/apks/<pkg>/release-noR8/*.apk
./run.sh --seed-dir ../../evaluation_data/compass_noR8_seeds -P 3 -j 12           # every seed, 3 APKs at a time
./run.sh --seed my.seed --apk app.apk -o /some/dir
```

`run.sh` runs `uv run --no-project --python 3.12 --with-requirements requirements.txt` (androguard
4.1.4, loguru, PyYAML) and unsets `VIRTUAL_ENV`.

**Output.** The default location is `<repo>/out/1-compass-static/<OUT_VERSION>/<variant>/<package>/<apk-stem>/`
(`OUT_VERSION = "v8"` in `compass_static.py`; one folder per version, see `out/1-compass-static/README.md`). It mirrors
the script's place under `src/`, like `0-sampling`.

| file | content |
|---|---|
| `<apk-stem>-instr.json` | **the result**: target → `path_N` (sorted) |
| `<apk-stem>-summary.json` | run info: per-target counts, errors, non-UI entry points of unreached targets, navigation graph (routes, edges, entry points), Frida runtime classes, timings |
| `<apk-stem>.ui-tree.json` | ui-tree cache (rebuilt with `--rebuild-tree`) |

## A path

| key | meaning |
|---|---|
| `rank`, `length` | position after sorting; `{screens, calls}` = screens to pass + DEX call-chain units |
| `origin` | `app-start`, or `entry-point:<method>` (the first screen is opened from outside any screen: a bottom-bar tab handler, the start-destination resolver, …). `unreachable` = no known way to the screen |
| `entry` | for `entry-point` origins: `method`, `opens`, sink `pc` / `via`, and `match` (the D8 synthetic lambda class whose live instance is the tab / button handler) |
| **`screen`** (1) | the route the target is triggered on (`<app-shell>`: UI outside every destination, see below) |
| **`screen_component`** (2) | `destination` label, `destination_class`, `content` (the destination's `Content` smali signature, which NavHost composes for the route), `screen_composable` (the first app composable it enters) |
| **`nav`** (4) | route sequence app start → … → `screen` |
| **`nav_steps`** (3) | one entry per earlier screen in `nav`: its `screen_component`, plus the `action` that moves on to the next screen. The action has `kind` / `event`, `widget` (library widget) and `widget_composable` (its smali signature), `app_widget` (enclosing app composable) and `app_widget_composable`, `text`, and the `handler` lambda (`class`, `created_in`, `body`). It also has `match` (the runtime identity: lambda class, plus the R8 class id and id field when merged), `navigates_to`, and `navigation_sink` (where `navigate` happens). `screen_handlers` lists every handler lambda on that screen (to recognise the screen at runtime) |
| `trigger` | the same `action` shape for the target's own screen, with `runs: "target"` |
| `screen_handlers` | handler lambdas of the target's screen |
| `target_case` | for an R8-merged lambda: the class-id case (`region`, `class_ids`) |
| `call_sequence` | target → … → screen `Content` (units, `sig@pc-pc` for a merged case) |
| `sequence` | the same chain outermost first, with `role`, `call_pc`, `edge_to_next` |

`path_type` (v5): `screen`, `app-shell` or `entry-point` (see "Version 5" below for the entry-point fields).

**Sorting** (per target): screen paths first, then v5 entry-point paths from a manifest component, then
`<app-shell>` paths, then entry-point paths rooted at a framework callback. Within UI paths: fewer screens, then fewer calls, then
`app-start` before `entry-point`, then `ui-event` < `ui-event-unresolved` < `effect` < `composition` < `lambda`.
`--max-paths` (default 20, 0 = all) keeps the first N.

**Trigger kinds** (`action.kind`):
- `ui-event`: a widget's handler was resolved (click / text-input / toggle / callback);
- `ui-event-unresolved`: the lambda goes to an app composable, but the widget was not resolved;
- `effect`: LaunchedEffect / DisposableEffect…, runs when the screen is shown;
- `composition`: runs while the screen composes;
- `lambda`: any other lambda.

## Parallelism

- One androguard load per APK, shared by ui-tree, navigation and the handler analysis.
- **Phase 1:** a forked pool searches the targets backward.
- **Phase 2:** a forked pool runs the widget handler analysis of every screen any path touches.
- **Phase 3:** assembly and sorting in the parent.
- `-P` runs several APKs at the same time (default 3; each holds a full analysis, a few GB). `-j` (default: the CPU count) is split between them.

The fork start method is used on purpose: workers inherit the loaded analysis copy-on-write.

## Changes against the playground code (needed for non-minified `release-noR8` builds)

`dex-graph-route` was only validated on R8-full builds. On noR8 builds it found **0 routes**. Fixes, all in `cslib/`:

| problem on noR8 | fix |
|---|---|
| `getRoute()` returns a static field (`<clinit>`: `baseRoute = "x/y"`, `route = getBaseRoute()`); R8 had inlined it into a literal | `detect._string_returns_dex` / `_static_string`: resolve the field through `<clinit>` |
| Compose Destinations registry code (`NavArgsGettersKt.destinationWithArgsType`, `*NavGraphs.<clinit>`, destination `$$ExternalSyntheticLambda`s) became bogus entry points that shadowed the real routes | `reach.drop_definition_sinks`: no sinks in `<clinit>`, in synthetic / nested classes of destination or graph classes, in lookups that return a destination-spec supertype, or in boolean predicates |
| `MainNavTabsKt` (bottom-bar tab list) was taken for a navigation graph, so its tabs were ignored | `graphs.find_graphs`: Kotlin `…Kt` file facades are never graphs |
| D8 lambdas: `X$$ExternalSyntheticLambdaN.invoke()` → `$r8$lambda$…` trampoline → static `X.foo$lambda$N(captures…)` (the ui-tree node); the handler tracer only knew R8's single-method shape | `handlers.Dex.bridges` / `Analyzer.bridge_field`: map a static body's params back to the synthetic class's captured fields (through trampolines); `forwards()` sees `p.invoke()` in such bodies; a wrapper invoking several captures picks the one of its own arity |
| `Composer.changedInstance(onX)` counted as a use, so unused callback params became fake "consumed inside" widgets | `inner_handlers` ignores calls on the Composer |
| `stringResource(R.string.x)` with a non-final library R field (`sget`), so no widget texts | `dex.track` keeps int `sget` of `R$…` fields; `ScreenTree.r_field` reads the field's static value |
| a tie between a tab click lambda and the composable that only lists the tab | `Nav.nav_path` prefers `$lambda$` entries |
| plain Navigation-Compose apps (`NavHost { composable("route") { } }`): **0 routes** on every noR8 app. The content parameter is a `Function4` (R8 retypes it to `ComposableLambda`), the content lambda comes from a `rememberComposableLambda` / `composableLambdaInstance` call or a `ComposableSingletons` getter, and the route comes from a getter, an enum entry or a sealed-class object | *(replaced by the name-free `nav_shape.py` in version 2, see below)* new `cslib/nav_named.py`: keys on the kept AndroidX names (`NavGraphBuilder.composable/dialog/bottomSheet`, `navigation(start, route)`, `NavHost(…, startDestination)`) and resolves the route through constants, getters and constructor fields (`StringValues`). App wrappers that forward their route parameter (`composableWithCompositionLocal(route) { }`) are followed to their call sites. `dex.track` keeps call arguments on `result` values; `detect._content_lambda` resolves these calls; typed `composable<T>` also accepts `Function` content types. `transitions` also matches `navigate(<getter / constant>)`, `"base/" + arg` and nested-graph routes |
| `compose_runtime.detect` raised `SystemExit` on apps without the expected runtime classes, which killed the whole pool | caught; the summary records `frida_runtime.error` |
| targets in UI outside every destination (app frame, bottom bar) had no path | `<app-shell>` fallback: the non-UI chain cut at its outermost ui-tree composable (`--no-shell` turns it off) |

These changes were tested on the 53 compass noR8 apps.

## Version 2: no dependency on names (same code for noR8 and R8full)

The noR8 fixes above keyed partly on kept AndroidX / Compose names, and some R8 detectors assumed one bytecode
shape. On R8full builds this lost routes (30 of 53 apps had none) and, in a few apps, all paths. Version 2
removes every name dependency from the path search:

| part | before | version 2 |
|---|---|---|
| library widget names in the ui-tree | `data/keycat.json` (keys of 11 sample apps) | **compose-widget-db** (`cwdblib/`): every boundary's compiler group key, which R8 keeps, is looked up among all official androidx composables, ranked by the APK's own androidx versions. The tree also records `cwdb_methods` (DB name of each recognised boundary). The keycat catalogue and `--keycat` were removed (report #124) |
| navigation hosts and registrations | `nav_named.py`: kept names `NavGraphBuilder.composable/dialog/navigation`, `NavHost` | **`cslib/nav_shape.py`** (`nav_named.py` removed): every DEX call into a method compose-widget-db names `NavHost` / `NavDisplay` is a host. Its builder lambda is followed; inside, every call that receives the builder object plus a route value (string, KClass from `const-class`, singleton) and a composable-content value is a registration; nested graphs and helper functions taking the builder are followed (depth 4); calls with content but no constant route become `?…` placeholder routes. The start destination is resolved through moves, captured fields and caller arguments |
| ComposableLambda type | runtime names `ComposableLambda(Impl)` + ui-tree wrapper emits | **by shape**: a class with a constructor over (int, boolean[, Object]) and at least 2 methods taking the Composer (its `invoke` arities), plus its ComposableLambda interface (the one extending several Function interfaces) |
| composable content in a registration | declared parameter type (`ComposableLambda`, `FunctionN`) | the **argument value** (R8 retypes the parameter to an obfuscated supertype) |
| `ComposableSingletons` content | class name `ComposableSingletons…` | a no-arg getter / static field whose stored value is composable content |
| type-safe `composable<T>` KClass | `const-class` + `invoke-static (Class)` | `const-class` + any single-`Class` call (R8 turns the factory into an `invoke-virtual`) |
| navigate calls with a getter / `"base/" + arg` route | callee name `navigate…` | a callee that receives at least 2 different known routes; the base-literal fallback only for concatenated string arguments |
| backward search | a method whose only caller is itself never ended the search (no entry point, no `<app-shell>` path) | self-calls are ignored: such a method is an entry point |
| nested graphs | `navigation(start, route) { }` matched by name | the inline expansion creates a new builder object of the builder's own type (declared parameter type, or the type it is cast to): it is tracked as a builder and its constructor's (start, route) gives the nested graph |
| wrapper hosts (e.g. Accompanist `AnimatedNavHost`, not in the DB) | `AnimatedNavHost` matched by name | the wrapper's own call to `NavHost` is a host; its builder / start arguments are resolved through moves, captured fields and the callers' arguments back to the app's lambda |
| per-APK caches | caches keyed by class name were kept across the APKs of one pool worker; R8full names (`Lk6/i;`) repeat across apps | `reset_caches()` before every APK |

Names left in the code are not used to find paths: Java platform types (`java.lang.String`, `Class`), string
literals that survive R8 (navigation error strings, `NavKey` serial name), and the Frida runtime class names in
`compose_runtime.py` (for the dynamic part only).

Results (compass vs compass, same seeds; `evaluation_data/compass_R8Full_results/compass_v2/`,
report [`docs/analysis/compass_v2/`](../../docs/analysis/compass_v2/README.md)): see the report.

Outputs are kept per version: `out/1-compass-static/v1/`, `v2/` and `v3/`, each with `<variant>/` and its logs.
Version 2 (`v2/<variant>/`) is the one the cross-tool comparison reads; new runs go to `v3/<variant>/`.

## Navigation 3

Navigation 3 (`androidx.navigation3`) has no route graph and no `navigate(route)`. The app owns a back stack
(a list of `NavKey` objects); `NavDisplay(backStack, entryProvider = entryProvider { entry<Home> { … } })`
shows the entry of its last key, and navigating means `backStack.add(Detail(id))` /
`removeLastOrNull()`. The start screen is whatever key the stack is created with
(`rememberNavBackStack(Home)`, `mutableStateListOf(Home)`, `NavBackStack(Home)`, or an app wrapper such as
`rememberNavigationState(Home, topLevelKeys)`). Nested `NavDisplay`s (a tab with its own sub-stack) each
have their own stack.

How Compass maps this onto its route model (route = key class):

| part | how | where |
|---|---|---|
| entries | `entry<K> { }` compiles to `addEntryProvider(KClass(K), …, content)`: a call with a `const-class` KClass and composable content, made for several key classes (kind `nav3-entry` when the NavKey serial name is in the DEX) | `detect.typed_destinations` |
| entries written by hand | `entryProvider = { key -> when (key) { Route.Feeds -> NavEntry(key) { … }; is Route.Reading -> NavEntry(key) { … } } }` (no `entry<K>` call; Read You builds 23 NavEntries this way). A branch is a key test - `key.equals(K.INSTANCE)` / `areEqual` / `if-eq` against a singleton read, or `instance-of K` - and the branch's entry is the object it returns: a constructor call that receives composable content. A method with ≥ 2 such branches is an entry provider; route = K, screen = the content lambda | `detect.when_destinations` |
| ComposableLambda shape | newer Compose runtimes construct `ComposableLambdaImpl(int, boolean, kotlin.Function)`: the shape now accepts (int, boolean, any one reference type) besides (int, boolean, Object) | `nav_shape.composable_lambda_types` |
| hosts | calls into the method compose-widget-db names `NavDisplay`. The app calls the Kotlin **multi-file facade** (`NavDisplayKt`), the DB names the part class (`NavDisplayKt__NavDisplayKt`): a short method with the same name and descriptor that forwards to a host is a host too. Library callers are dropped: classes that hold a composable the DB names (and their nested classes), and classes the host method itself instantiates (R8 moves NavDisplay internals into obfuscated lambdas that forward the app's arguments) | `nav_shape.detect` |
| navigation | creating a key (`new-instance K`) or reading its singleton outside the key class (`backStack.add(K)`, `navigator.navigate(K)`) | `detect.transitions` |
| **start key** | every argument of the host call, in order (R8 reorders parameters; the back stack is the first parameter in source), is followed backwards to the first key **instance** (a singleton read or `new K`; never a `const-class`, which is an `entry<K>` registration). Through: call results (keys given directly first; a short getter's field; the other arguments before the receiver, then the receiver; then the callee's return value with its parameters bound to the call), vararg arrays (`dex.track` tracks `new-array` / `aput` / `filled-new-array`), objects filled after creation (R8 inlines `mutableStateListOf(Home)` into `new SnapshotStateList(); addAll(toList([Home]))`), moves, other definitions of the register (tracking is linear, a branch can overwrite the value), fields (receiver-sensitive: the store in the constructor of the receiver's creation; else every store, the owner's constructors first) and parameters (the caller's argument). Library composables the DB names and the Java / Kotlin runtime are not entered | `nav_shape._Scan.back_stack_keys` → `hosts[].start_key` |
| nested hosts | the backward search from the host call finds the destinations whose content composes it (`hosts[].enclosing`), not counting routes this host registers itself (R8 merges entry content lambdas with the host's lambda). An enclosed host gets edges enclosing → its start key (kind `nested-host`; the enclosing route may be the start key itself: Tomato's `entry<Settings.Main> { SettingsScreenRoot() }` shows a NavDisplay starting at Settings.Main again). A host no destination composes starts the app, unless the launcher activity composes (forward over ui-tree edges) some other host but not this one (`hosts[].launcher`): a library's NavDisplay in another activity (oss-licenses in ExpenseManager) is not an app start | `navigation.build` |
| callbacks into entry helpers | `fun EntryProviderScope.homeEntry(onOpen: (Id) -> Unit) { entry<Home> { HomeScreen(onOpen) } }`: the navigating lambda is created in the builder scope, not on a screen. A lambda passed to the constructor of a destination's content lambda (directly, or through an app helper's parameter, depth 2) is reached from that destination (`captured …` edges). Also applies to Navigation-Compose `composable(route) { Screen(onX) }` helpers | `reach.Backward.captured_by_content` |

Checked against the sources: `evaluation_data/nav3_ground_truth.json` (the 7 apps that navigate with
Navigation 3, plus ExpenseManager as a negative control), `python3 scripts/nav3_check.py [OUT_ROOT]`
(R8full names de-obfuscated with the build's mapping, for scoring only).

Not modelled: start keys chosen at runtime (`NavBackStack(route.await())`, a saved-state branch); the first
key class reached wins (`if (locked) Auth() else Home` gives one of them); the `else ->` branch of a
hand-written provider has no key class (it stays an unresolved `?…` placeholder).

## Constructors and injected objects

The backward search (`reach.Backward`) now treats `new X(…)` as a call into `X.<init>` (before, only small
lambda classes were linked through their creation, so a target inside a constructor - e.g. a ViewModel's
init - had no predecessor). A class created only by a factory or an injection provider (Hilt / Dagger:
a method creating >= 3 classes that are requested by class literal elsewhere, or a provider `get()` with
no parameters returning Object) is reached from the code that **requests it by class literal**
(`hiltViewModel<X>()` → `const-class X`), not from the shared factory (which every screen reaches).

Navigation-Compose routes given as a **route object** (`composable(Screen.Home) { }` in an app helper that
reads `screen.route`): the route string is the String field the helper reads, as stored by the object's
constructor chain (R8 may drop the subclass constructor: the superclass constructors are followed); reads of
the singleton elsewhere are navigation to that route. `startDestination = Screen.Home.route` is resolved
the same way, and when R8 propagated the start literal into the single-use NavHost method (the caller
passes null), the one known route literal in that method is the start.

## Version 5: paths from every Android entry point

Versions ≤ 4 only find paths that start in Compose UI. Version 5 also finds, for every target, paths
that start where **Android** runs app code (`--entry-paths N`, default 5 per target case; `0` = off,
which gives exactly the version 2–4 UI paths). Code: `cslib/entrypoints.py`, `cslib/manifest.py`,
`data/framework_api.json.gz` (built by `tools/build_framework_model.py` from the SDK `android.jar`).

**Entry points.** An Android app has no `main`; the framework calls into it through:
1. *lifecycle methods of manifest components*: Activity, Service (JobService, IntentService,
   WallpaperService, AccessibilityService, …), BroadcastReceiver, ContentProvider, Application;
2. *framework callbacks*: any app method that overrides a method of a **platform** type
   (`View.OnClickListener.onClick`, `Runnable.run`, `Handler.Callback`, `ServiceConnection`,
   `TextWatcher`, `View.onDraw`, …);
3. *library-mediated callbacks* (androidx Fragment, WorkManager `Worker`, ViewModel, RecyclerView
   adapters, coroutines): the library is in the DEX, so these are calls that lead back to 1. or 2.;
4. *static initialisers* (`<clinit>`), run at the first use of their class.

**Detection, same code for noR8 and R8full (no app-side names):** a method is an entry point when its
name + descriptor is an overridable method of a platform ancestor of its class. The ancestor chain is
walked through the DEX (obfuscated androidx classes in between are fine, including method-less
classes R8 leaves after vertical merging). R8 must keep those overrides' names and the manifest's
class names. Lifecycle = the method is declared by a component base (or a platform subclass of it) and
its class is (a superclass of) a manifest component.

**Extra reverse edges** (on top of the UI search's graph):
- callback → creation / registration of its object (`new C`, a merged lambda's class-id case, a
  subclass's creation; a `const-class C` when nothing creates it);
- override → call sites of the base method it overrides (`invoke-virtual Base.m`), also when the base
  has many implementations (fragments, adapters, workers); interfaces with > 60 implementing classes
  (lambda interfaces) and base methods with > 40 call sites (hubs) are not followed;
- `<clinit>` → the first uses of its class.

**Search.** Backward shortest path (Dijkstra) from the target. Calls and creations cost 1; edges the
class hierarchy infers (`dispatch`, `class-init`, `class-literal`) cost 3. It stops at lifecycle methods
of manifest components. Roots are ranked: launcher activity, exported, component type (activity,
application, service, receiver, provider), app before library component, set-up method (`onCreate`,
`onStartCommand`, `onReceive`, …) before teardown (`onPause`, `onDestroy`, …), then cost. A framework
callback whose registration leads to no component is kept as a fallback root.

**Entry-point path fields** (`path_type: "entry-point"`, `screen: "<entry-point>"`):

| key | meaning |
|---|---|
| `entry.kind` | `component-lifecycle` or `framework-callback` |
| `entry.method`, `entry.framework` | the root method and the platform method it overrides |
| `entry.component` | `type`, `name`, `exported`, `launcher`, `permission`, `authorities`, `actions`, `library` |
| `entry.trigger` | `how` and an `adb` command that starts the component (`am start -n`, `am start-foreground-service`, `am broadcast -a`, `content query --uri`; `su -c` for non-exported components) |
| `registrations` | each hop where a callback object is created: `created_in`, `callback`, `framework`, `handed_to` (the platform API or field it is passed to) |
| `cost`, `sequence`, `call_sequence` | as for UI paths; `sequence[i].framework` marks entry / callback units |

`summary.entry_points` lists the manifest components per type, the framework model version, the targets with an entry-point path and the root kinds.

**Not covered:** classes created only from resource XML (custom Views in layouts, fragments in navigation graphs, `android:onClick`): they are reached only through code paths. Neither are reflection-only entries (kotlinx-serialization `serializer()`), JNI or intents' extras. Paths are static over-approximations, with CHA dispatch: no device check.

## Version 7: navigation guide per path

Version 7.0 (`VERSION = "7.0"`, module `cslib/guide.py`, guard engine `cslib/guards.py` vendored from
`playground/ui-conditions`) adds four keys to every path. **The v5 keys are unchanged**: once the new keys are removed,
the paths are byte-identical to v5. Turn the guide off with `--no-guide`.

| key | content |
|---|---|
| `target_screen` | 1. the screen the target belongs to: `screen_id`, `route`, `destination`, `destination_class`, `screen_composable` (or `shell_composable`), host `activity`, `root_layout_id`, `runs_on` (trigger kind), `component_id` of the widget that runs the target |
| `screen_path` | 2. step 0 is the launcher activity, with action `launch_app` and its `adb` command. It has a `then` when the first screen is opened by a navigation entry (bottom bar, tab, menu, start resolver) rather than by the start route. Then one entry per screen: `screen_id`, `route`, `root_layout_id`, `via_component_id` (the component of the previous screen that opens it) and `blocked` |
| `plan` | 3-7. one entry per screen of `screen_path`; see the next table |
| `guide_summary` | per path: screens, actions, blocking guards, guards with no enabling component (`unresolved_blockers`), one verdict per screen |

`plan[i]`:

| key | content |
|---|---|
| `goal`, `navigates_to` | `navigate` (to the screen id / route that follows) or `reach-target` |
| `component` | 3. the component that moves on: `component_id`, `kind` (ui-event / ui-event-unresolved / effect / composition / lambda), `event`, `widget`, `app_widget`, `text`, `widget_composable`, `widget_path`, `match` (the runtime identity of the handler lambda, as in v5) |
| `blockers` | 4. the GAPS-C guards of this step: `placement` (the component is shown only if ...), `data-gate` (`enabled = ...`) and `on-path` (an `if` inside the handler or target). Each blocker has `category`, `condition`, `variable`, `required`, `where`, `reads` (the fields / getters it reads), `blocking` (`false` for either/or layout switches) and `user_input`. `user_input` is `false` for null checks on loaded data and for progress flags such as `isLoading`; those resolve to `wait`. Other blockers have `enabled_by`: the components on the same screen whose handler changes the state the guard reads. A component counts when its handler writes the field, creates or copies the state holder, or is a text field and the guard checks text. Each blocker also has `resolve`, the action that satisfies it |
| `verdict` | `UNGUARDED`, `GUARDED`, `OPAQUE_GUARD` or `ALWAYS_DISABLED` (GAPS-C) |
| `actions` | 5. ordered steps: first the enablers of each blocker, then the component; `scroll_to` is added when the component sits in a scrollable container. Each step has `action` (one of the 16 below), `component_id`, `widget`, `text` and `purpose` |
| `root_layout` | 6. `layout_id`, the first layout (`Box` / `Column` / `Scaffold` / ...), the composable it is in, and its call site |
| `layout` | 7. table of the screen's interactive components: `component_id`, `event`, `widget`, `app_widget`, `text`, `action`, `container` (the layouts on its widget path), `scrollable_container`, `handler_class`, `call` |
| `effects`, `fingerprint` | the effect handlers on the screen; texts, widget names, destination class and screen composable that identify the screen at runtime |

**Ids** are stable hashes of static facts, so the same screen or component gets the same id in every path and every run of the same APK:
- `S<10 hex>`: screen (package + route);
- `L<10 hex>`: root layout (screen id + call site);
- `C<10 hex>`: component (package + route + widget path + call site + event).

**The 16 action types** (`summary.guide.action_types`): `launch_app`, `start_component`, `click`, `long_click`, `double_click`, `input_text`, `check`, `uncheck`, `toggle`, `select_option`, `set_slider`, `scroll_to`, `swipe`, `drag`, `press_back`, `wait`. They are chosen from the event kind and the widget:

| event / widget | action |
|---|---|
| text field | `input_text` |
| Checkbox | `check` (`uncheck` when the guard needs `false`) |
| Switch | `toggle` |
| RadioButton, SegmentedButton, Tab, DropdownMenuItem, FilterChip | `select_option` |
| Slider | `set_slider` |
| `combinedClickable` | `long_click` / `double_click` / `click`, by its `Function0` slot |
| swipe or drag modifiers / widgets | `swipe` / `drag` |
| dialog or sheet `action` (onDismiss, back) | `press_back` |
| composition or effect | `wait` |

Entry-point paths get one `start_component` step with the v5 `adb` command.

**Fixes found by the sanity check** (`scripts/compass_v7_sanity.py`, report #153):
- **Region-exact screen attribution** (`cslib/route.py`, `Slice`). A Content method shared by several destinations (Navigation 3 entry provider, R8-merged lambda) is split into class-id regions. A destination whose region matches the chain start exactly now wins over destinations registered with the whole method. Before, those whole-method destinations also claimed every other region's code: 38 wrong screen paths in real/fair and 10 in R8Full/fair.
- **`target_screen.attribution`.** `unique`, or `ambiguous` with `screen_candidates` and `why`, when the same chain still maps to several screens: all of them register the shared method without regions, so statically the target is on one of them.
- **Host activity in step 0.** When the first screen is opened from code of a non-launcher activity (e.g. `SettingsActivity`), step 0 is `start_component` with that activity's `adb` command (`launcher_activity` is kept).
- **Navigating components** with a non-interactive event kind (a `callback` handed through `LazyColumn` items) are now in the layout table, with `interactive: false`.

`summary.guide` counts paths with a plan, screens, components, actions per type, blockers (with enabler), blocker categories and verdicts.

**Limits of the guide:**
- **Static.** Guard truth values are not solved: `required` is the branch outcome that reaches the component (`fall-through` / `branch-taken`, `true` for a data gate). Compound gates (`canGenerate && !isGenerating`) are split into parts.
- **Enabler matching** works on state: written fields, state-holder copies, text fields. When several components copy the same state holder, the ranking prefers the same layout branch and toggles / text fields. All candidates are listed in `enabled_by` (at most 6).
- **R8full.** Names are obfuscated, so blocker `variable`s are obfuscated too; ids are still stable per APK.
- **Thin layout tables.** When the handler analysis finds few rows (some Navigation 3 R8full builds, e.g. pomodoro), the `layout` table is thin and the main action has no `component_id`.

## Version 7.1: first-hop entries and the app page graph

`VERSION = "7.1"` (`cslib/guide.py`). It adds facts for the navigation entries, the methods in `summary.navigation.entry_points` that open a screen without a widget on a previous screen.

**First hop** (`screen_path[0].then`, mirrored on the v5 `entry`):
- **`caller_kind`:**
  - `widget-handler`: a lambda handed to a widget, e.g. the bottom-bar tabs;
  - `auto`: a coroutine or effect, e.g. a start resolver;
  - `intent`: a deep link (an `Intent` parameter);
  - `graph-start`: the NavGraph start;
  - `route-data`: the method builds a list of routes, so it is not a navigate call and gives no edge;
  - `unknown`.

  The ui-tree decides first: a lambda instance passed to an effect is `auto`, one passed to a widget or modifier is `widget-handler`. Otherwise the method shape decides.
- **widget-handler:**
  - `match` = `[{class, dotted, class_id, id_field}]`;
  - `created_in`: the creation sites (`B.creators`, with the class id);
  - `host`: the screen that composes the creator, or `<app-shell>` when none does.

  These lambdas are also added to the `screen_handlers` of `<app-shell>` paths and to `page_graph.shell_handlers`, with the routes each instance opens.
- **Discriminator.** When one method opens several routes:
  - `capture = {field, value}` holds the class-id field and the id of the case that holds the navigate call at that pc;
  - when one case opens several routes (a resolver, e.g. Home / Onboarding), or there is no class-id dispatch, `capture` is `null`, with `candidates` and `case_routes`.
- **`siblings`:** every `(route, pc, class_id)` the same method opens.
- **`guards`:** the GAPS-C guards on the branch that reaches this route's navigate pc (stage `entry`; `user_input` as for blockers).

**`summary.page_graph`:**
- **Nodes:** the screens plus `<app-shell>`.
- **Edges:**
  - `widget` (navigation graph), each with its `back` edge;
  - `shell` (`<app-shell>` → route, a widget-handler entry);
  - `auto`, `graph-start` and `deep-link` (`from: "*"`, usable in any state; `deep-link` edges carry the manifest's VIEW `adb` commands);
  - `shell-visible` (every screen → `<app-shell>`, `assumed: true`: the shell's visibility is not modelled).
- **Per node:**
  - `inbound`: the inbound edge kinds, or `auto-only` / `deep-link-only` / `none`;
  - `launch_chain`: the cheapest chain from the first-run start route. Costs: widget / shell 1, deep link 2, auto / graph-start 3. When no chain exists, it is `{gap: true, from: start, to: X}` followed by the longest real chain from X.
- **`unconnected`:** the screens whose chain needs a gap.
- **`start_inferred`:** when the app has no static start route, the start is inferred from the screen the launch entries open (auto / graph-start).

Each path's `target_screen` carries its node's `inbound` and `launch_chain`, and each plan step carries `inbound`.

**Checks.** `scripts/compass_v71_sanity.py ROOT` (E1-E8, G1-G5), plus `scripts/compass_v7_sanity.py --root ROOT`.

## Version 7.2: normalised instr file, trigger index, hookable merged destinations

`VERSION = "7.2"`. **`<stem>-instr-v7.json`** (format `compass-instr/7.2`, module `cslib/instr_norm.py`) is written next to the legacy `<stem>-instr.json`. The legacy file is unchanged, so compass-dynamic keeps working until it switches. `--instr-format both|legacy|v7` (default `both`) chooses which to write.

| key | content |
|---|---|
| `screens{route}` | `screen_id`, `screen_component`, `screen_handlers`, `fingerprint`, `root_layout`, `layout`, `effects`, `inbound`, `launch_chain`: once per screen |
| `triggers{T…}` | one record per distinct (screen, trigger): `screen`, `kind`, `component`, `trigger` (the v5 trigger, or the entry of an entry-point path), the blockers of the `placement` / `data-gate` / `entry` stages, `verdict`, `actions` |
| `nav_steps{N…}` | one per distinct (screen, next screen, widget, sink): the v5 navigation `action` (with `navigation_sink`), `component`, `blockers`, `verdict`, `actions` |
| `first_hops{F…}` | `screen_path[0]` (activity / component, `then`) |
| `targets{target}{path_N}` | ids only: `screen`, `trigger_id`, `nav_step_ids`, `first_hop_id`, `blockers` (on-path, which depend on the target's chain), `call_sequence`, plus `rank`, `path_type`, `origin`, `length`, `target_case`, `attribution` / `screen_candidates`, `cost`, `registrations`, `guide_summary`. `screen_component` / `screen_handlers` appear only when this path's view differs from the screen record (the screen composable is derived from the path's own chain) |
| `trigger_index{screen}{T…}` | the targets one visit of that screen can test with that trigger |

`cslib.instr_norm.denormalize_path(doc, target, path_id)` rebuilds a path's guide view.

**Size.** The normalised file is 10–30 % of the legacy file: expensemanager 22.6 → 2.4 MB, blazify 14.3 → 4.3 MB.

**Hookable merged destinations** (`cslib/dex.py` `case_dispatch` / `case_of`). When the Content unit is a pc region of an R8-merged method, `screen_component` gets:
- `destination_class_id`;
- `id_field` (the switch on an int field of the own class) or `id_param` (a static merge that switches on an int parameter);
- `merged_cases`;
- for the switch's default branch: `destination_case: "default"` and `excluded_class_ids`.

`navigation_sink` gets the same fields (`class_id`, `id_field` / `id_param`, `case`, `merged_cases`) when the sink sits in a merged class.

**Checks.** `scripts/compass_v72_sanity.py ROOT` (N1–N6).

## Version 7.3: gestures, more locators, observable guards

`VERSION = "7.3"`.

**S6 gestures.** Every v5 `trigger`, every navigation `action`, every plan action and every layout component carries `gesture`, one of:
`click`, `long_click`, `toggle`, `input_text`, `scroll`, `pull_refresh`, `back`, `resume`, `wait`, plus `launch` for adb starts.

The gesture comes from a mapping of event + widget:

| event / widget | gesture | action |
|---|---|---|
| `LifecycleResumeEffect` (or Start / Event effect) | `resume` | `wait`, plus pause and resume of the screen |
| `PullToRefreshBox` (or pullToRefresh / SwipeRefresh) | `pull_refresh` | `swipe` |
| `BackHandler`, or a dialog / sheet `action` | `back` | `press_back` |
| `LazyColumn` / `LazyRow` callback | `scroll` | `scroll_to` |
| text input | `input_text` | `input_text` |
| toggle widget (Switch, Checkbox, Slider ...) | `toggle` | `check` / `toggle` / `set_slider` |
| composition / effect | `wait` | `wait` |

`lambda` triggers also get `runs_when`:
- `composition`: the lambda is handed to an effect or helper composable (`received_by.kind = composable`); gesture `wait`;
- `event`: it is handed to a widget, and gets that widget's gesture;
- `unknown`: no receiver is known.

`plan[-1].actions` is the **single source**. Each action carries `gesture`, `match`, `text` and `component_id`, and the trigger's `gesture` equals the last action's.

**S7 locators.** Per layout component and step component:
- `role`: Button / Switch / Checkbox / TextField / Tab / MenuItem / Chip / Card / ListItem / Clickable;
- `ordinal` and `same_handler`: the components that share one handler class and class id;
- `test_tags`: `Modifier.testTag` string literals, found only where the name survives R8;
- `content_descriptions`: the string literals given to Icon / Image;
- `container`: `{type: dialog | bottom-sheet | dropdown | lazy-list, widget, in}`. It counts only when the widget's own path enters the container: the container's call or content lambda leads to the next widget-path element. Otherwise it is the destination itself when that is a dialog or sheet. A dropdown also gets `opener_component_id`; a lazy list gets `needs: scroll`.
- `candidates` (`ui-event-unresolved` steps): the layout component ids inside the `received_by` composable, or `null`.

The old list of layouts on the widget path is now called `layouts`.

**S8 observable guards.** Every blocker and entry guard has:
- `observe = {class, field | method, type, is_static, via}`, from the guard's sources;
- `expected`:
  - `{value: true}` for a data gate;
  - `{value: true | false | null | "non-null" | 0 | "non-zero"}` for a zero / null test (from the branch op and `required`);
  - `{value: "empty" | "non-empty"}` for emptiness;
  - `{equals | not_equals: <const or enum field>}` for compares;
  - `null` otherwise;
- `needs`: `ui-state:<EnumName>` (enum compares), `non-empty` / `empty`, or `non-null` / `null`;
- `blocker_set_id`: a hash of (where, condition, required). Paths that share an id fail for the same reason.

**Checks.** `scripts/compass_v73_sanity.py ROOT` (A1–A3, L1–L4, B1–B4).

## Version 7.4: ranking by dynamic cost, launch recipes

`VERSION = "7.4"`.

**S9 `dyn_cost`.** Every path gets `dyn_cost` and `dyn_cost_parts` (`cslib/guide.py`, `DYN_WEIGHTS`; the weights are a starting point to tune):

    dyn_cost = hops + 5 x gaps + unresolved_blockers + 2 x no_widget_match

- `hops`: the hops in the target screen's `launch_chain`; 0 for `<app-shell>`; 1 for an entry-point path (one adb start).
- `gaps`: gap hops in `launch_chain`; an entry-point path without an adb command counts 1.
- `unresolved_blockers`: blocking guards with `resolve: unknown` on any screen of the plan.
- `no_widget_match`: 1 when the last action needs a touch but has neither `component_id` nor `match`.

A target's paths are sorted by (`origin == unreachable`, `dyn_cost`); the v5 order breaks ties, and the `--max-paths` cap is applied after this sort. `origin: unreachable` paths come last with a `skip_reason`.

**S10 `entry.launch`.**
- **Deep-link entries** (`caller_kind: intent`, on the path's `entry`, `screen_path[0].then` and the page-graph deep-link edges):
  - `uris`: every scheme × host × path(Prefix|Pattern) of the manifest's VIEW filters (one intent filter's `<data>` attributes combine), ranked by word overlap with the route;
  - `parser`: best effort, from framework Uri / Intent / Bundle calls, whose names survive R8. It gives `query_keys` (literals passed to `getQueryParameter`), `extra_keys` (`get*Extra`), `reads` (fragment / path / host) and `compares` (string literals given to equals / startsWith / contains);
  - `adb`: `am start -W -a android.intent.action.VIEW -d '<uri>?k=VALUE#VALUE' -n <pkg>/<activity>`, with `#VALUE` when the parser reads the fragment.
- **Manifest-component entries** (every entry-point path):
  - `entry.launch = {kind (activity / service / receiver / provider / application / framework-callback), component, exported, actions, categories, data, extra_keys, adb, how}`.

**Fix.** `BackHandler` / `PredictiveBackHandler` are user gestures (`back`), not effects: they are now in the layout table, and their lambdas are no longer counted as `auto`. This also fixed the long-standing expensemanager S6 step.

**Checks.** `scripts/compass_v74_sanity.py ROOT [--before ROOT_7.3]` (D1–D5, plus the change of each target's first path).

## Version 7.5 / 8.0: minimal normalised file

**Version 7.5** gives `<stem>-instr-v7.json` its minimal shape (`cslib/instr_norm.py`). The legacy `<stem>-instr.json` is still written:

```json
{
  "tool_version": "8.0", "package": "...",
  "screens":  { "<route>": { "component": {}, "class_id": 3, "id_field": "Lca4;->a", "handlers": [], "fingerprint": {},
                             "layout": [], "root_layout": {}, "inbound": "shell", "launch_chain": [], "screen_id": "S…" } },
  "triggers": { "T…": { "screen": "<route>", "kind": "ui-event", "gesture": "click", "runs_when": null, "match": [],
                        "text": null, "candidates": null, "component_id": "C…" } },
  "trigger_index": { "<route>": { "T…": ["<target>", "..."] } },
  "targets":  { "<target>": { "paths": [ { "rank": 0, "dyn_cost": 3, "screen": "<route>", "trigger_id": "T…",
                "actions": [], "blockers": [], "blocker_set_id": "B…", "call_sequence": [] } ] } }
}
```

- `actions` is the path's whole recipe: step 0 (launch / start_component with its `adb` command and the first hop), then the actions of every plan step. Each action names its `screen` and `step`.
- `blockers` are the blocking guards of all its screens. `blocker_set_id` hashes their `blocker_set_id`s, so paths that share it fail for the same reasons.
- A path keeps its own `component` only when it differs from the screen's record.
- Paths also carry `path_type`, `origin`, `length`, `target_case`, `dyn_cost_parts`, `skip_reason` and `guide_summary`; entry-point paths use screen `<entry-point>`.

Checks: `scripts/compass_v75_sanity.py ROOT` (M1–M7). This replaces the 7.2 checker for the new shape.

**Version 8.0** writes the normalised file as **`<stem>-instr.json`**, with no `version` key: the tool version is in `tool_version`. The per-path layout of v5..7.x is written as `<stem>-instr-legacy.json` only with `--instr-format legacy|both`, or when `--no-guide` is set. In `out/1-compass-static/v8` the legacy files were deleted, and `-instr-v7.json` was renamed to `-instr.json` (report #160). Otherwise 8.0 is 7.5 released under its own output folder (`OUT_VERSION = "v8"`). Driver: `scripts/compass_v8_run.sh` (default group `groundtruth/R8Full/fair`; it reuses the v7 ui-tree caches).

## Version 9.0: components and transitions for every screen hop

v8 wrote, per path and per navigation screen, the action that opens the next screen, copied into every path and often
without a component (56 % of the hop actions in real/fair had no `component_id`). 9.0 stores what repeats once and
resolves more hops:

- **`transitions` (`N…`)**: one record per screen hop `from -> to` used by any path: `touch` (the ordered actions:
  guard enablers, `scroll_to`, then the click / select / swipe that navigates, each with a `component_id`),
  `components`, `alternatives` (other widgets with the same handler), `candidates`, `handler` (lambda class, R8 class
  id, body), `navigation_sink`, `call_chain`, `param_flow`, its own `blockers` + `blocker_set_id`, `verdict`,
  `resolved_by` and `auto` (no component: the hop runs on composition / an effect; `why` says so).
- **`components` (`C…`)**: every component of every screen layout and every hop / target component, once: `screen`,
  `type` (button, icon-button, fab, tab, navigation-item, menu-item, list-item, chip, checkbox, switch, slider,
  text-field, dialog, clickable, app-composable, callback ...), `widget`, `app_widget`, `role`, `event`, `gesture`,
  `action`, the **label** (`label` + `label_source`: `literal` for a hard-coded string, `string-resource` with
  `string_ids` / `string_names` / `labels`, `content-description`, `test-tag`, `inner-widget ...`; `label_from`:
  widget / its content / an enclosing composable), **smali** (`widget_smali` = the widget composable it calls,
  `call_site`, `app_widget_smali`, `handler` {class, class_id, id_field, method, created_at}, `handler_param`),
  `match`, locators, container, ordinal, and for an app composable whose inner widget is outside the screen tree
  `inner_widgets` (the widget calls the handler reaches, with their label arguments).
- **`strings`**: the referenced string resources once: `0x7f…` for Android `R.string` and `Res.string.<key>` for
  Compose Multiplatform resources (read from `assets/composeResources/**/*.cvr`), each with `name`, default `value`
  and `labels` per locale.
- **Paths** refer to them: `transitions: [N…]`, and in `actions` one `{"step", "screen", "transition_id"}` per
  navigation screen (the target screen keeps its own actions). `cslib/instr_norm.path_recipe(doc, target, i)` expands
  a path into the flat action list. `screens[route].layout` is a list of component ids.

Hop resolution (`compass_static.action`):
1. the widget whose handler is the hop lambda (as before);
2. **parameter flow**: the lambda is handed to an app composable that wraps it (`onClick = { onOpen(id) }`), also
   through fields of content lambdas: the widgets whose handler is such a wrapper (`resolved_by: param-flow`);
3. **inner hops**: later `creates X #id` edges of the chain, when the first one is a library lambda (`inner-hop`);
4. **merged-case nodes** (`cslib/route.trigger_hop`): a `creates X #id` edge into one class-id case of an R8-merged
   lambda class that is a ui-tree node for its other cases;
5. an app composable widget: its inner concrete widget (`+inner-widget`) or `inner_widgets`.

The component id now includes the handler parameter position (an app widget taking onAdd / onEdit / onDelete has one
component per handler). Checker: `scripts/compass_v9_sanity.py ROOT [--v8 V8_ROOT]` (N1–N6 + hop coverage).

## Version 10.0: the component is the clickable Frida can find

compass-dynamic finds a component by a BFS (depth <= 7, 400 objects) from each clickable node's
SemanticsConfiguration, looking for the component's lambda (class + R8 class id). Probes on R8full GoodTime /
Habitized (`scripts/compass_probe/`) showed where things sit in that walk: the lambda handed to the library clickable
(`Button(onClick = L)`, `Modifier.clickable(onClick = L)`) is at depth 5-6, what L captures at depth 7, anything deeper
is out of reach. v9 often gave the deepest handler (the lambda that calls `navigate`) or an app composable that only
receives it as a parameter, so the agent did not find it. 10.0 (`cslib/clickable.py`):

- **Clickable resolution.** Every component row is followed to the LIBRARY call that makes it clickable: the widget
  call itself, or through app-composable parameters, wrapper lambdas (`{ onOpen() }`), content lambdas (field reads in
  the lambda's own class-id case) and `remember` to a library widget (compose-widget-db name + role) or a
  `Modifier.clickable`-like factory. The component gets `clickable` {kind, widget, role, how (direct / param /
  wrapper), widget_smali, call_site, in, click_lambda, wrappers, through}.
- **Matchers in reach order.** `match` = click lambda (`detect: onClick`), then the lambda it captures (`captured`);
  nothing two captures deep. On one screen, a matcher shared by sibling items (one app composable per item) is moved
  to `shared_match` when the component has a less shared one. Unresolved clickables keep the v9 matcher
  (`detect: unresolved`). A hop into a lazy-list item puts the hop's chain lambdas (`captured`) on its navigating
  touch.
- **Type and label from the clickable.** Type from the library widget (icon-button, button, clickable, menu-item ...).
  The label comes from inside the clickable: the widget call's arguments, its content lambda (only its own class-id
  case; merged classes whose case is unknown give no label), the first Text / Icon after a `Modifier.clickable`, or the
  arguments of the app-composable call that passes the handler on (`PreferenceItem(title = .., onClick = ..)`).
  Texts of an enclosing composable are only `context_text`.
- **Component id per instance.** The lambdas a row forwards to are part of the id: an app composable called once per
  item no longer merges all items into one component.
- **Hop widget choice.** Widgets whose lambdas reach the hop's own sink case first; a widget on the screen whose own
  handler opens the next screen (`direct-sink`) is preferred when the hop's widgets are all inside a dialog / sheet.
- **Navigation fixes.** No "navigation" sink from a kotlinx serializer initialiser (`ObjectSerializer("<FQN>",
  Dest.INSTANCE, ..)`: GoodTime had 14 bogus `<app-shell>` handlers); a destination whose Content is a merged lambda
  method without region gets its class-id case from its registration (`new L(N, ..)` handed to the ComposableLambda
  with its key), so screens no longer take in other destinations' widgets (Habitized onboarding_third: 53 -> 3
  components); Compose `Res.string` keys per merged initialiser case.

Checks: `scripts/compass_v10_sanity.py` (N1-N11 + W1), `scripts/compass_v10_probe_check.py` (matchers vs probe
snapshots), `scripts/compass_v10_tag_check.py` (the real compass-dynamic agent tags the components, read back with
`uiautomator dump`).

## Version 12.0: list items are components (device-verified on the playground)

The on-device check of v11 (`scripts/verify_static_widgets/`, results in `out/verification/static widget/v11/`) hands
every hop / trigger / action component to the real Frida agent, one screen at a time, and looks for the agent's id in
`uiautomator dump`. The largest group of widgets never tagged were `lazy-list-item` components: the component of a handler
inside `LazyColumn { items(..) { .. } }` was the LazyColumn itself, its "click lambda" the list's content lambda
(`LazyListScope.() -> Unit`), which only the scrolling container holds.

| v11 | v12 |
|---|---|
| the ui-tree does not enter the list's content lambda (a plain Function1, not composable content) | `ScreenTree.lazy_items`: for a LazyColumn / LazyRow / grid / pager call, the lambda arguments created at the call are read from the DEX; `dex_body` follows every `new-instance` whose class has a ui-tree body (the item lambdas registered with `LazyListScope.item(ComposableLambda(..))`) in the case it constructs |
| a list whose content lambda is handed in as a parameter (Breezy settings, Reply inbox) stays empty | `route.expand_lazy_params`: after the handler analysis, the content lambda's class + class id (known to the analysis) gives the body; it is attached under the list node and the analysis runs again |
| app composables inside an item never become handler rows (only named library widgets do) | `handlers.Analyzer.is_leaf_consumer`: an app composable inside a list item (`in_lazy_item`) is a consumer; `Clickables.consumer` follows its parameter to the clickable. Item lambdas do not count as "passed to a child" in `inner_handlers` (Now in Android keeps `st2.c`) |
| the path's hop lambda is the list content lambda, so `widgets_for(hop)` gives only the LazyColumn row | `action()` -> `item_rows`: the screen row whose handler is the deepest lambda the call chain creates after the hop, else the row under the deepest chain unit (the item lambda in its R8 case) whose consumer is a chain call; lazy rows rank last |
| R8 inlines `Modifier.clickable / toggleable / selectable` into `new androidx.compose.foundation.*Element(.., onClick)` or a kept builder `selection/a.a(ZZLFunction1;)Modifier` | `clickable.click_element`, `Clickables._element`, `is_modifier` (static `androidx/compose/foundation/*` returning Modifier) |
| one call site run for several items (Breezy's preference row) gives one component id for all of them | `guide.instance_of` / `route.widget_step`: the handler's R8 case is part of the component instance |
| the hop action keeps the handler's matchers when its own clickable is not resolved, although its layout component has the click lambda | `Guide.main_action`: the layout component's matchers first when the action has no `onClick` matcher (not for a list container, whose "click lambda" is its content lambda) |
| item labels from inside the clickable can come from another R8-merged case (Seal: "appearance" labelled with a subtitle dialog text); a list container's label is its first item's text | an app composable called with its own texts (`SettingItem(title, ..)`) is labelled by those call args; a `lazy-list-item` component keeps its content text only as `context_text` |

Playground (groundtruth/R8Full/fair, 53 APKs), v11 -> v12: targets with paths 2351 -> 2351 (no app differs); path actions
whose component is a lazy container 1386 -> 672 (the rest are mostly `scroll_to` for targets composed inside an item,
where scrolling the list is the action); first matcher the click lambda (`onClick`) 1476 -> 2540, a deep `captured` guess
1192 -> 359; components 4240 -> 9213 (list items are components now); sanity checks N1-N6, N9-N11 pass (N7 / N8: 5 unresolved app composables / callbacks, v11 3).

Not changed: a click lambda shared by several components of a screen stays in `shared_match` (counted per component).
Counting it per clickable call site fixed the Pokedex card hop but made the click lambda inside a shared row composable look
unique (Jotter / Seal / Dooz rows were tagged on the first row of the screen on the device), so it was reverted.

Known: list items under a screen composable shared by several routes can still take another route's item text as
label (Jotter Settings -> About labelled "Clear all local data"; the matcher is right). Reply's inbox items are expanded
only where the content lambda's case is known.

## Version 13.0: the shell is a screen per activity, and chains say which UI state they need

compass-dynamic v4 (on v11) left 669 of 1,169 playground targets unreached; for 390 of them the page was shown and
the target code did not run. Their paths were `<app-shell>` + `wait`: static had tied the target to the app frame,
with no widget and no condition. A device experiment on the 10 apps with most such targets
(`docs/analysis/2-compass-dynamic/v6/`) showed where they really run: of the 89 hit targets that static had as
"shell, wait", 38 ran only after 1 to 3 UI actions (a tab, a dialog, a menu, a list item) and 2 in another activity.

| v12 | v13 |
|---|---|
| `<app-shell>` has no widget tree: no components, no handlers, every shell trigger is a `lambda` / `composition` that waits | `Screens.shell_index`: one tree per manifest activity, from the composable lambdas its own methods create (`setContent { }`, also read from a ComposableSingletons field) and the app composables they call (the activity's app superclasses included; destinations are barriers; budget 6,000 nodes). `<app-shell>` = the launcher activity, **`<activity:fully.qualified.Name>`** = another activity that composes something. The handler analysis runs on it like on a screen: its widgets are components, shell hops resolve to them (`ui-event` with a component instead of `lambda`) |
| a shell chain whose outermost composable is not under `setContent` in the static tree (a page behind an unresolved navigation, a composable handed around as a value) has no tree | `Screens.add_shell_roots`: after the search, every such chain root becomes one more root of its shell's tree (at most 60) |
| every shell path starts with `launch_app` | a path on `<activity:X>` starts with `start_component` (`am start -n pkg/X`, `su -c` when not exported) and `assisted: true`: no user path to that activity is proven |
| guards are scanned on the trigger widget's tree path only, so a target that runs on composition has no placement guard | `Guide.gate_guards`: for triggers without a resolved widget (`composition` / `effect` / `lambda` / `ui-event-unresolved`), the conditions on the chain's own composable edges: a conditional call of the next composable, the call that receives the next content lambda, and the boolean a visibility widget gets (`DropdownMenu(expanded)`, `AnimatedVisibility(visible)`). Stage `composition`. A condition on a parameter is lifted to the caller's argument, through a boolean built by a branch, up to 3 levels (`Dialog(show = tab.dialog.isShown)`) |
| enablers by field write never matched: the test was `":" in read`, but field refs are `Lcls;->name TYPE` | fixed; plus `state_reads` (the fields behind getters, parameters and captured objects) and `closure.state_writes`: a mutator call on an object read from a field (`MutableState.setValue`, a state list `add`; by shape, R8 renames them) |
| - | enablers only for app state: not fields of the Compose runtime (Composer classes), not fields that the handlers of more than 15 % of the screen's components write, not fields outside the packages of the app's handlers / activities |
| - | every UI path has **`gates`**: `[{k, kind, unit}]`, outermost first. `kind`: `cond` (a composable calls the next one under a condition), `content` (composable content handed to a widget), `event` (a plain lambda handed to a widget / effect), `callback` (a lambda created outside composition). `unit` is the first unit behind the gate, `k` its index in `call_sequence`: a probe there tells the dynamic part that the gate was passed |
| `Tracer.sources` is exponential on long arithmetic chains (hash / layout code) | a work budget per method (60,000 steps) and a memo for top-level queries; beyond the budget a value is `unknown` |
| `--max-paths` keeps the 20 cheapest paths; composition gates raise a UI path's `dyn_cost` above an entry-point path's, so 9 playground targets lost every UI path | `UI_RESERVE`: 10 UI paths of a target always stay under the cap |

Playground (groundtruth/R8Full/fair, 53 APKs), v12 -> v13 (`scripts/compass_v13_run.sh`): targets with a UI path 1,169 -> 1,182; screens
296 -> 322 (17 are another activity's content); components on a shell 0 -> 2,874; shell paths whose trigger is a component 0 -> 222; UI
paths that only launch and wait 5,021 -> 4,229; blockers with an enabler 2,173 -> 3,437 (268 by a field or state write, 0 before); 39,826
gates. Run time 391 s -> 536 s.

Device result (`docs/analysis/2-compass-dynamic/v6/README.md`): the placement fits better (of 45 targets that really needed UI actions or
another activity, the first path fits 17 instead of 4), but compass-dynamic v6 reached 102 targets on v13 and 101 on v12 in the 10 apps
tested: the new paths did not raise reach by themselves.

Not done: state kept in a `remember`ed local (`var tab by rememberSaveable { .. }`) has no field, so its gate has no
enabler (ViMusic tabs); how another activity is opened from the app's own UI (`startActivity(Intent(ctx, X))` sinks
are not followed).

## Version 14.0: what the dynamic part needs to know its page and to enter a route

The second blocker of compass-dynamic v4 was "page never entered": 166 of the 669 unreached playground targets
(`docs/analysis/2-compass-dynamic/v7/README.md`). Two static facts were missing.

| v13 | v14 |
|---|---|
| the dynamic part recognises its page from the widgets on screen; on a page static has no widget for (a first-run page, a start page whose list is still empty) it does not know where it is | summary key **`nav_runtime`**: `controllers` = the class of the app's `NavController`, found by shape: a reference-type parameter of a `NavHost` call whose class chain (in the DEX) has a field of type `android.app.Activity` and one of type `android.content.Context` (string literals and framework types survive R8; class names do not). `controller_bases` = the top app class of that chain. The dynamic agent finds the live instance with it and reads the back stack: the page is then known by its route, whatever is on screen. `navigation3_hosts` lists `NavDisplay` hosts, which have no controller (not supported at run time) |
| every route path starts with `launch_app` of the launcher activity, also when the route's graph is built by another activity (Breezy Weather: all 10 settings routes are registered in `SettingsActivity`; from the launcher activity they do not exist) | `Guide.route_activity(route)`: the manifest activity whose own method (or a class nested in it) makes the `NavHost` call that the route's registration belongs to. When it is not the launcher activity, the path starts with `start_component` of that activity and `assisted: true`, like a path on `<activity:X>` in v13. Only this certain case: the nearest activity in the backward call graph is often a library activity that shares code (an OSS-licences screen was picked for 295 Expense Manager paths in a first version) |
| the normalised launch action drops `assisted` and `exported` | kept |

Playground (groundtruth/R8Full/fair, 53 APKs), v13 -> v14 (`scripts/compass_v14_run.sh`): targets with a UI path 1,182 -> 1,182, UI paths
7,778 -> 7,778 (nothing else changes); a controller class in all 28 apps with a `NavHost` call (8 apps have a Navigation 3 `NavDisplay` host, 6 of them only that);
218 paths of 1 app (Breezy Weather) now start in the activity that hosts their route. Run time 538 s.

Not done: which user action opens that other activity from the launcher activity; the back stack holder of a Navigation 3 app.

## Version 15.0: Navigation 3 back stacks for the dynamic part

14.0 left Navigation 3 apps without page identity: `NavDisplay` has no controller, the app owns its back stack (a list of route keys).

| v14 | v15 |
|---|---|
| `nav_runtime.navigation3_hosts` lists the host method, pc and start key | each host also has `callee`: the method the host invokes at that pc (`cls`, `name`, descriptor, `static`). The dynamic part hooks it and keeps, on every recomposition, the argument that is a list of route keys |
| typed routes are known by name only | `nav_runtime.route_keys`: dotted key class -> route for every typed destination (`type-safe` and `nav3-entry`), so a live key object maps to its route and a route to the class whose instance opens it |

Playground (53 APKs): 8 apps with a Navigation 3 host, all 8 with a callee; 137 route keys; UI targets and paths unchanged (1,182 / 7,778); 418 s.
Real apps (39 APKs, first 13.0+ run on them): 962 UI targets (v11: 943), 8,237 UI paths, a NavController class in 23 apps, a Navigation 3 host with callee in 12, 340 route keys; 552 s.

Device result: `docs/analysis/2-compass-dynamic/v8/README.md`.

## Version 16.0: the texts on the way to a target (for the LLM guide)

After R8 a target is `Ljj;->a` and its call chain is a row of such names: nothing a person or a language model can
look for on a screen. What survives R8 is what the code shows.

| v15 | v16 |
|---|---|
| a UI path names the target, its chain, its blockers | each UI path also has **`texts`** (at most 8): the default-locale value of every string resource id, and every string literal that reads like a label, in the methods of its call chain (target first; resources before literals) |
| - | only composition code counts: a chain unit whose method takes or uses the `Composer`. The chain often runs on into library code, whose literals are log messages (a first version gave 30 Habitized paths "error checking package certificate") |
| - | a literal is a label when it starts with a capital, has at most 5 words and no code or log punctuation, is not a log word (error, failed, invalid, must ...), and is not an identifier (`ImageVector`) or an animation label (`Built-in slide`) |
| - | a unit `sig@lo-hi` (one case of an R8-merged lambda) is read in its pc range only |

`compass_static.chain_texts`; exported through `instr_norm.PATH_EXTRA`. compass-dynamic v9 shows them to the model
as `SHOWS: "Backup from", "Restore"` next to the target.

Playground (53 APKs): 2,914 of 7,778 UI paths have texts (692 of 1,182 UI targets, 52 apps; 7,501 texts); 430 s.
Real apps (39 APKs): 3,112 of 8,237 UI paths (595 of 962 UI targets, 38 apps; 11,411 texts); 577 s.
Targets, paths and every other field are as in v15.

Not done: Compose Multiplatform resources (`Res.string.x`), texts of the trigger widget's own composable when it
is not on the chain.

## Limits

- **Navigation from the start:** shortest route only. Login state, permissions and server data along the way are not modelled. Back navigation is not modelled either.
- **Library-created lambdas** (coroutines, flows) reach screens through generic glue (`lambda` kind). The paths are ranked but over-approximate.
- **Widgets:** resolution depends on the screen tree and the handler analysis. Handlers inside dialog / sheet content lambdas or custom modifiers can stay `ui-event-unresolved`; `match` (the handler lambda class) is still given for the dynamic part.
- **Unreached targets:** `@Preview` functions, DI modules, DTO serializers and theme getters have no UI caller. Their non-UI entry points are listed in the summary (`per_target[].cases[].non_ui_entries`).
