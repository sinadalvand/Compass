# ui-navigation

This tool finds the **probable navigation destinations and screens** of a Jetpack Compose APK. It works from the APK's DEX plus its [`ui-tree`](../ui-tree) output. For each screen it reports:
- which part of the call/widget tree belongs to it (owned or shared);
- the transitions between screens.

With the build's `mapping.txt` it **verifies** every claim; the mapping is used only for verification, never for detection.

The method follows [`docs/navigation`](../../docs/navigation):
1. find the registrations that survive R8;
2. resolve each content lambda to its screen composable;
3. collect everything reachable from that screen.

```
pip install -r requirements.txt         # androguard 4.1.4, loguru (Python 3.11+)
python ui_navigation.py <app.apk> <ui-tree.json> [--mapping mapping.txt] [--app-prefix PKG ...] [--out-dir output]
```

Output: `output/<stem>.navigation.json` (everything) and `output/<stem>.navigation.md` (tables).

## How it works (APK only)

| step | anchor (survives R8) | code |
|---|---|---|
| fingerprints | `"android-app://androidx.navigation/"`, Navigation error strings, `"Unknown screen "` | `detect.fingerprints`, `nav_library_classes` |
| **Nav2 string routes** | `invoke(<nav builder>, const-string route, …, ComposableLambda)`. The builder type must be a class that holds the Navigation fingerprint strings, which keeps LazyList `item(key){}` out. | `detect.nav2_destinations` |
| content lambda | `new ComposableLambda(key, …, new Lambda(classId))` inline, or a static field (ComposableSingletons) filled in `<clinit>`. The ComposableLambda type is the return type of ui-tree `wrapper` emits. | `_lambda_from_value`, `_lambda_from_field` |
| **destination objects** (Compose Destinations) | a class with a `()String` method returning route literals (snake/slash) **and** a `(X, Composer, I)V` Content method. A CamelCase `()String` (data-object `toString`) gives the label. | `detect.destination_objects` |
| R8 class merging | many destinations or lambdas share one class and dispatch on a class-id field. Each `getRoute` and Content case is decoded from the `packed-switch`; singleton fields come from `<clinit>`. | `dex.class_id_dispatch`, `_instance_fields` |
| screen composable | first app composable called in the content region | `screens.root_successors` |
| **screen membership** | BFS over ui-tree app nodes (emits + edges). Details below the table. | `screens.walk`, `assign` |
| **transitions** | a route literal passed to a non-composable call (`navigate`), or a read of a destination singleton outside its class. Linked to a screen through the ui-tree node that creates the handler lambda (`handlers: new-instance`, class id matched). | `detect.transitions`, `screens.link_transitions` |

Details of the screen-membership BFS:
- It never enters another destination's content root.
- It enters an R8-merged lambda method **only in the class-id case(s) its caller constructs**: `new` with a constant id, a singleton field, or a ComposableSingletons field. If the id is unknown, the lambda was built elsewhere and is not entered.
- The unit of membership is a method, or a single case of a merged method (`sig@start-end`).
- A unit reached from one screen is **owned**; one reached from several is **shared**.
- App nodes reached from no screen are **shell**: the activity, NavHost and app frame.

## Verification (`--mapping`)

R8 uses pc-based line numbers: a mapping range is *instruction offset + 1*. Every instruction therefore retraces to its own original frames, and each class-id case can be checked on its own. Retracing reuses [`../ui-tree-check/check_r8.py`](../ui-tree-check). For pc lookups the verifier also uses stacks that carry no residual-signature record, because merged methods with different original signatures share one DEX method.

| check | meaning |
|---|---|
| `identity_ok` | **Nav2:** the registration call retraces to `navigation.compose…composable`, and the content region retraces to an app lambda. When the original is a Kotlin 2 `lambda_<key>`, its key must equal the ComposableLambda key read from the DEX. **Destination object:** the route literal's pc retraces to `XDestination.getBaseRoute/getRoute`; the label equals `XDestination`; the route equals `snake_case(X)`; the Content case region retraces to `XDestination.Content`. |
| `screen_ok` | the screen composable's original name matches the destination (`XPageDestination` → `XPage`) |
| `assigned_units_by_origin` | each assigned unit, retraced: **own feature** (the screen composable's package, one level up), **other feature** (another destination's feature, i.e. a wrong assignment), other app code (shared components, shell) or library |
| `navigate_from_ok` | the retraced source of a navigate call lies in the package of a screen it was attributed to |

## Results (ToyApp R8 full, cell 4)

```
python ui_navigation.py ../../temp/apks/dev.sina.toyapp/release-R8full/ToyApp-4-release-R8full.apk \
    ../ui-tree/output/ToyApp-4-release-R8full.ui-tree.json \
    --mapping ../../temp/apks/dev.sina.toyapp/release-R8full/ToyApp-4-release-R8full-mapping.txt
```

| | ToyApp |
|---|---|
| navigation system found | Navigation-Compose string routes |
| destinations | 3 (`home`, `settings`, `detail`) |
| destinations verified (`identity_ok`) | **3/3** |
| screen composable matches destination | (no destination names in Nav2) |
| membership units / owned / shared | 4 / 4 / 0 |
| units per screen (min / median / max) | 0 / 2 / 2 |
| assigned units by origin: own feature / other app code / library / **other feature** | 4 / 0 / 0 / **0** |
| widgets (named calls + literals) attributed | 6 |
| transitions: navigate / graph-definition / unlinked | 2 / 0 / 1 |
| navigate source in an attributed screen (exactly one screen) | 2/2 (2/2) |
| app nodes not reached by any screen (shell) | 100 |
| run time | 3 s |

The ToyApp screens agree with `Nav.kt`; the originals below come from the mapping.

| route | content (retraced) | screen | owned |
|---|---|---|---|
| `home` | `NavKt.AppNav$lambda$5$lambda$4$lambda$3` | `ShapesKt.Greeting("home")` | `Greeting`, `GoSettings`. Transitions: `navigate("detail")` from `AppNav$…$lambda$0`, `navigate("settings")` from `GoSettings$lambda…` |
| `settings` | `ComposableSingletons$NavKt.lambda_1547582064` (key = DEX key) | none; only a library `Text("settings")` | — |
| `detail` | `ComposableSingletons$NavKt.lambda_560999375` (key = DEX key) | `featuretwo.SecondKt.SecondModuleScreen` | `SecondModuleScreen` and its internal composable; texts "second module", "second internal" |

## Limits

- **Conservative membership.** Merged lambdas whose class id the caller does not supply are not entered (1 in ToyApp: the "go" button's `{ Text("go") }`). Some real members of a screen can therefore be missing.
- **Library composables.** keycat did not name some of them, so they count as app nodes.
- **Merged handler classes.** When a handler class is created in several places with an unresolvable id, a transition can be attributed to several screens.
- **Navigation outside composables.** Calls made in a navigator class (e.g. `Navigator.toX()` helpers) stay "unlinked".
- **Not covered yet.** Type-safe Navigation 2.8+ (`const-class` + serializer names), Navigation 3 and Voyager/Circuit follow the doc but are not exercised by ToyApp.

## R8 full mode
`Destination.Content` is recognised as `(scope, Composer, $changed)V` with the Composer anywhere among 2–3 parameters, and at most one other non-int parameter, because R8 full mode reorders parameters or drops them (`uinav.detect._content_shape`).
