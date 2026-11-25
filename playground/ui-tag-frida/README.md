# ui-tag-frida — tint a live Compose widget so UiAutomator can see it

Inject a unique `testTag` into a running Jetpack Compose widget with Frida; `uiautomator dump`
then shows it as `resource-id="<tag>"` on that exact node, even though the app never set one.

```bash
cd playground/ui-tag-frida && npm install        # frida-java-bridge (Frida 17 no longer bundles it)
unset VIRTUAL_ENV
uv run python playground/ui-tag-frida/ui_tag.py --package <app.id> --fresh --tap \
    --rule 'Text : \[Login\]=frida_login'                         # tag the "Login" row, tap it by tag
uv run python playground/ui-tag-frida/ui_tag.py --package <app.id> --no-launch --list   # print live semantics configs
uv run python playground/ui-tag-frida/ui_tag.py --package <app.id> --fresh --tap --repeat-ms 400 \
    --rule 'Text : \[Login\]=frida_login' --rule 'Text : \[(Continue|Weiter)\]=frida_continue'
```

## Mechanism
UiAutomator reads `AccessibilityNodeInfo`, which Compose builds from each `LayoutNode`'s
`SemanticsConfiguration`. `agent.js` finds live `LayoutNode`s with `Java.choose`, climbs from a
text match to the nearest clickable ancestor, and does
`config.set(SemanticsProperties.TestTag, tag)` + `config.set(SemanticsPropertiesAndroid.TestTagsAsResourceId, true)`.

## Gotchas found (Android 17 AVD, Frida 17.24.3, Compose debug build)
| Problem | Fix |
|---|---|
| `Java is not defined` | Frida 17: bundle `frida-java-bridge` via `frida.Compiler` |
| App aborts with `invalid JNI transition frame reference` on **any** replaced Java method (even pass-through) on `AndroidComposeViewAccessibilityDelegateCompat.populateAccessibilityNodeInfoProperties` | Don't hook; mutate live objects found with `Java.choose` |
| `testTag` alone does not give a resource-id | Also set `TestTagsAsResourceId=true` on the node |
| `SemanticsPropertiesAndroid.INSTANCE` and its static key are `null` | Class is uninitialised; `Field.get(null)` via reflection forces `<clinit>` |
| Tag vanishes after recomposition | Config is rebuilt; re-apply with `--repeat-ms`, and make the regex match every state of the widget (e.g. `Continue|Weiter`) |
| Two overlapping `uiautomator dump` calls crash the dumper | Run one at a time |

## Auto mode: tag every actionable widget, then act by id (`ui_auto.py`)
```bash
uv run python playground/ui-tag-frida/ui_auto.py --package <app.id> --fresh \
  --act click:<label> --act scroll:scroll:down --act click:continue
```
- `agent.autoTag()` tags every placed node whose semantics has click / long-click / scroll / set-text / toggle.
- **id = `frida_<kind>_<hash6 of the child-index path root→node>`**, deliberately *not* derived from text, so it
  survives locale changes ("Continue" → "Weiter") and recomposition; identical across fresh launches (checked).
  Labels are returned as aliases only, so `click:<label>` resolves via the first listing.
- Actions use bounds from the `uiautomator dump`: `click` = tap, `longclick` = 900 ms press, `scroll` = swipe inside the node.
  Actions a node does not support (e.g. long-click on a click-only row) are refused.
- Lazy lists only compose visible rows, so off-screen rows have no id until scrolled into view (`--repeat-ms` tags them then).
- To see scrolling on a short list, shrink the display (`adb shell wm size 1080x1500`, reset with `wm size reset`).
