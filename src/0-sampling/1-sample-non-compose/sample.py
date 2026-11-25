"""1-sample-non-compose: uniform random targets over the app's own methods, minus Compose UI:
@Composable functions and every lambda / callback that belongs to Compose UI.

    python3 -I sample.py [-n 50] [-j CPUS] [-o output] <apk | folder | list.txt> ...

Excluded (first match wins; rule names as in the .log):
  library                                  outside the app packages (no library targets at all)
  compose:composable                       descriptor has Landroidx/compose/runtime/Composer; (not a lambda)
  compose:lambda/callback                  lambda/callback code (lambda body, *$$ExternalSyntheticLambda*,
                                           Kotlin Lambda/SuspendLambda/FunctionReference subclass, anonymous $N
                                           class) whose descriptor has Composer or a Compose type, or whose
                                           top-level class hosts a @Composable, or ComposableSingletons/LiveLiterals
  compose:ComposableSingletons/LiveLiterals  any method of those holder classes
  compose:stability-marker                 getStable / $stable
  compose:extends-compose-type             class extends an androidx.compose type (Modifier.Node, Shape, ...)
  compose:compose-type-in-descriptor       takes/returns an androidx.compose type (Modifier ext., DrawScope ...)
Non-Compose lambdas (e.g. a coroutine in a ViewModel) are kept.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)          # samplelib.py lives next to this file (works with python3 -I)


def rule(info, opts):
    if info.is_lib:
        return "library"
    import samplelib
    return samplelib.compose_rule(info)


STRATEGY = {"name": "1-sample-non-compose", "version": "1.0", "rule": rule,
            "desc": "app-package methods minus Compose UI (composables + Compose lambdas/callbacks), uniform random"}

if __name__ == "__main__":
    import samplelib
    sys.exit(samplelib.main("sample", HERE))
