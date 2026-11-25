# ui-navigation-path

For a Jetpack Compose APK, this tool finds:
- every **navigation graph** and how graphs nest (root graph → feature graphs);
- the **routes (sub-screens)** in each graph, with its start route;
- **which route can navigate to which**, with the call chain as evidence;
- the **navigation cycles**;
- the **entry points**: navigation done outside any screen (start-destination resolver, bottom-bar tabs, deep links).

**Standalone.** DEX / destination detection is copied from [`../ui-navigation`](../ui-navigation) (`navpath/dex.py`, `navpath/detect.py`) and the mapping reader from [`../ui-handlers`](../ui-handlers) (`navpath/mapping.py`). Graphs, reachability and cycles are new (`navpath/graphs.py`, `navpath/reach.py`).

**Input:** the APK and its [`ui-tree`](../ui-tree) output (for the Composer type and the composable nodes).

```
pip install -r requirements.txt        # androguard 4.1.4, loguru (Python 3.11+)
python ../ui-tree/ui_tree.py --keycat --out-dir input <app.apk>          # once per build
python ui_navigation_path.py <app.apk> input/<stem>.ui-tree.json [--mapping mapping.txt] \
       [--app-prefix PKG ...] [--out-dir output]
```

| output | content |
|---|---|
| `output/no-mapping/<stem>.navigation-path.json` | APK only (always written) |
| `output/<stem>.navigation-path.json` | the same + original names from `mapping.txt` (with `--mapping`): destination classes, screen composables, sink methods (e.g. a `Navigator.toX` helper), frames at the navigate pc, every unit of every chain, entry points |

Class names that R8 keeps in the DEX (e.g. Compose Destinations' generated `…navgraphs.*NavGraph` classes) appear in both outputs; they are not taken from the mapping.

## How it works

| step | anchor (survives R8) | code |
|---|---|---|
| **destinations** | route-literal getter + `Content(…, Composer, …)` (Compose Destinations objects); `invoke(navBuilder, "route", …, ComposableLambda)` (Navigation-Compose string routes). Singleton fields get their class id from the constructor argument stored into the **dispatch field**. | `detect.py` |
| **type routes** (`type-safe`, `nav3-entry`) | type-safe Navigation-Compose `composable<T> { }` and Navigation 3 `entry<T> { }`: a call whose parameters include a KClass built from `const-class T` (through a static `(Class)KClass` factory) **and** a ComposableLambda; the registration function must serve ≥ 2 route classes. The route **is class T**. Label: T's kept class name, else its kotlinx-serialization `serialName` (generated `$$serializer`: one serialName + `new T`; object keys: `ObjectSerializer("name", T.INSTANCE)`), else `type:<class>`. Kind `nav3-entry` when the APK holds Navigation 3's `androidx.navigation.runtime.NavKey`. | `detect.typed_destinations` |
| **graphs** | a class whose `()List` methods read destination singletons (its routes) or other graph singletons (nested graphs). Route = route literal in `<clinit>`; start = the destination / graph singleton `<clinit>` reads; label = the `toString` literal. | `graphs.py` |
| **sinks** (a navigate site) | 1. a read of a destination singleton (also a type route's `object` singleton); 2. a **route literal** of any string-route destination (full or base route; R8 inlines `XDestination.route`); 3. a call **into a single-route destination class** from outside (R8 turns `XDestination(args)` into a static factory); 4. a read of a **graph** singleton (= that graph's start route); 5. **creating a type-route object** (`new T(…)`: `navigate(Route.Detail(id))`, Nav3 `backStack.add(Key(…))`), outside T itself and its serializer. Sites inside graph / destination classes are definitions, not navigations. | `detect.transitions`, `reach.index_sinks` |
| **reverse graph** | built once over the whole DEX. **Calls:** direct, static, virtual, and interface calls to their implementations (≤ 8; FunctionN-style interfaces skipped). **Creations:** a constructor call or singleton read with class id *c* → only case *c* of the R8-merged lambda class (a constructor that sets its own id counts too). Whole methods are reached only for a real anonymous lambda: a small class (≤ 6 methods) with no dispatch, created at ≤ 3 sites, and only its **instance** methods. R8 horizontally merges unrelated classes: a screen composable (static) can share a class with a lambda, and a small helper class can be created at many sites. | `reach.Backward` |
| **edges** | a backward search from every sink, stopping at a destination's `Content` unit: route A → sink target B, with the shortest chain (content → … → sink). A unit in the shared prefix of a content method whose routes have cases matches no route. Units with > 60 predecessors (library hubs) are not expanded. | `Backward.screens_reaching` |
| **entry points** | sinks no screen reaches (start resolvers, deep-link dispatchers, shell / bottom bar, the root graph start). `method_targets` = how many routes that method opens (a shell bar opens several). | `ui_navigation_path.py` |
| **cycles** | Tarjan SCCs, plus elementary cycles inside each SCC (length ≤ 8, ≤ 500), plus self-loops | `reach.sccs`, `simple_cycles` |
| **reachability** | from the root graph's start route + every entry point; `unreachable_routes` = never reached | |

### Output (`*.navigation-path.json`)

| key | content |
|---|---|
| `summary` | counts, root graphs, app start route(s), routes never navigated to, unreachable routes, cycles |
| `graph_tree` | root graph → nested graphs, each with route, start and routes |
| `graphs[]` | class, label, route, start route / start graph, routes, nested graphs, parent graph |
| `routes[]` | route, graph, destination class, class id, Content region, screen composable, `navigates_to[]` (target, kind, sink, chain length), `navigated_from[]` |
| `adjacency` | route → routes it can navigate to |
| `graph_adjacency` | graph → graph edge counts |
| `edges[]` | from, to, kind (`destination` / `route-literal` / `destination-builder` / `graph`), sink (method, pc, via), `chain[]` (unit + how it was reached: call / creates X #id) |
| `cycles` | `strongly_connected_components`, `simple_cycles`, `self_loops` |
| `entry_points[]` | method, pc, target, kind, `method_targets` |

## Type-safe routes and Navigation 3 (evaluation apps)

| app | style | routes | edges (oracle P / R) | labels without mapping |
|---|---|---|---|---|
| nowinandroid | Navigation 3 `entry<XNavKey>` | 5 / 5 | 6 (P 1.00 / R 1.00) | serialNames (`…foryou.api.navigation.ForYouNavKey`) |

nowinandroid's graph: every top-level screen → `TopicNavKey`, `SearchNavKey → InterestsNavKey`, `TopicNavKey → TopicNavKey`. Entry points: the bottom bar (`TopLevelNavItemKt.<clinit>`) and `NiaApp` (start).


## Limits

- **Type routes:** nested `navigation<Graph>` is not modelled as a graph; type-route apps have `graphs = 0`.
- **Navigation-Compose string routes need a recognisable builder class.** The builder must hold Navigation's fingerprint strings. 4 of the 7 string-route evaluation apps get no or almost no routes because of this (see `output/eval/README.md`).
- **Back / up navigation** (`navigateUp`, `popBackStack`) is not modelled: those calls carry no destination.
- **Ambiguous builders:** calls into an R8-merged destination class that hosts several routes are not used as sinks.
- **Bounded search:** backward search depth 18 and 4000 units per sink; interface dispatch up to 8 implementations.
- **Navigation from DI-created objects** (flows collected in a view model's init, observers in the activity) is reported as an entry point, not as a screen edge.
- **Builds:** `ui-tree` must be run on the same build as the APK; outputs for older builds are not interchangeable.
