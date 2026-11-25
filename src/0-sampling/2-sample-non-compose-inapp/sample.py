"""2-sample-non-compose-inapp: uniform random targets over the methods that really belong to the
app: app packages only, minus generated code / callbacks / boilerplate (EXCLUDE_CLASS,
EXCLUDE_METHOD below, verbatim from the GAPS-C procedure), minus Compose UI (same rule as
1-sample-non-compose).

    python3 -I sample.py [-n 50] [-j CPUS] [-o output] [--exclude-all-lambdas] <apk | folder | list.txt> ...

Order (first match wins; rule names as in the .log):
  library        outside the app packages
  class:<alt>    EXCLUDE_CLASS (matched on the de-obfuscated class descriptor)
  method:<alt>   EXCLUDE_METHOD (matched on the method name, and on its base name for Kotlin
                 inline-class mangled names such as 'copy-jXw82LU' / 'equals-impl0')
  compose:*      Compose UI rule of 1-sample-non-compose
  lambda:*       only with --exclude-all-lambdas: every remaining lambda / callback body
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)          # samplelib.py lives next to this file (works with python3 -I)

EXCLUDE_CLASS = re.compile(r"""
  ^L(?:android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|org/(?:intellij|jetbrains|json|xmlpull|w3c)|
       com/google|com/squareup|okhttp3|okio|retrofit2|dagger|hilt_aggregated_deps|io/reactivex|
       coil|com/bumptech|org/koin|timber)/                                   # libraries / framework
  | /R(?:\$[^;/]*)?;$                                                        # R, R$id, R$string ...
  | /BuildConfig;$
  | /Manifest(?:\$[^;/]*)?;$
  | /(?:Hilt_|Dagger)[^;/]*;$                                                # Hilt/Dagger generated
  | _(?:Factory|MembersInjector|Provide[^;/]*Factory|HiltModules[^;/]*|GeneratedInjector|ComponentTreeDeps)[^;/]*;$
  | _Impl(?:\$[^;/]*)?;$                                                     # Room DAO/DB impls
  | \$\$serializer;$                                                         # kotlinx.serialization
  | /DataBinderMapperImpl;$ | /databinding/[^;]*Binding(?:Impl)?;$ | /DataBindingTriggerBackdoor;$
  | (?:Directions|Args)(?:\$[^;/]*)?;$                                       # Navigation Safe Args
  | /ComposableSingletons\$[^;]*;$                                           # Compose singleton lambdas holder
  | /LiveLiterals\$[^;]*;$                                                   # Compose live literals (debug)
  | \$\$ExternalSynthetic[^;]*;$                                             # D8/R8 synthetics
  | -\$\$Lambda\$[^;]*;$ | \$\$Lambda\$[^;]*;$                               # desugared lambda forwarders
  | \$WhenMappings;$ | \$DefaultImpls;$ | \$Creator;$                        # Kotlin/Parcelize helpers
""", re.VERBOSE)

# --- 2. Method-level excludes (match against the method name) ---
EXCLUDE_METHOD = re.compile(r"""
  ^(?:<clinit>
    | access\$[^(]*                          # synthetic accessors
    | [^(]*\$default                         # Kotlin default-arg bridges
    | [^(]*\$lambda-\d+\$lambda[^(]*\$\d+    # (rare) nested bridge stubs   [orig: '\$\d+ ?' -> 'multiple repeat' on py3.13+; same matches under ^...$]
    | component\d+ | copy | equals | hashCode | toString      # data-class boilerplate
    | values | valueOf | getEntries | \$values                  # enum boilerplate
    | writeToParcel | describeContents | newArray | createFromParcel
    | getStable | \$stable                   # Compose stability markers
  )$
""", re.VERBOSE)

# The same alternatives one by one, only to name the rule that fired in the log. The decision
# itself is always EXCLUDE_CLASS / EXCLUDE_METHOD above.
LIB_ALT = re.compile(r"^L(?:android|androidx|java|javax|kotlin|kotlinx|dalvik|sun|org/(?:intellij|jetbrains|json|"
                     r"xmlpull|w3c)|com/google|com/squareup|okhttp3|okio|retrofit2|dagger|hilt_aggregated_deps|"
                     r"io/reactivex|coil|com/bumptech|org/koin|timber)/")
CLASS_ALTS = [
    ("R", r"/R(?:\$[^;/]*)?;$"), ("BuildConfig", r"/BuildConfig;$"), ("Manifest", r"/Manifest(?:\$[^;/]*)?;$"),
    ("Hilt_*/Dagger*", r"/(?:Hilt_|Dagger)[^;/]*;$"),
    ("*_Factory/_MembersInjector/_HiltModules/...",
     r"_(?:Factory|MembersInjector|Provide[^;/]*Factory|HiltModules[^;/]*|GeneratedInjector|ComponentTreeDeps)[^;/]*;$"),
    ("*_Impl", r"_Impl(?:\$[^;/]*)?;$"), ("*$$serializer", r"\$\$serializer;$"),
    ("DataBinding", r"/DataBinderMapperImpl;$|/databinding/[^;]*Binding(?:Impl)?;$|/DataBindingTriggerBackdoor;$"),
    ("*Directions/*Args", r"(?:Directions|Args)(?:\$[^;/]*)?;$"),
    ("ComposableSingletons$*", r"/ComposableSingletons\$[^;]*;$"), ("LiveLiterals$*", r"/LiveLiterals\$[^;]*;$"),
    ("*$$ExternalSynthetic*", r"\$\$ExternalSynthetic[^;]*;$"), ("*$$Lambda$*", r"-\$\$Lambda\$[^;]*;$|\$\$Lambda\$[^;]*;$"),
    ("*$WhenMappings/*$DefaultImpls/*$Creator", r"\$WhenMappings;$|\$DefaultImpls;$|\$Creator;$"),
]
CLASS_ALTS = [(n, re.compile(p)) for n, p in CLASS_ALTS]


def class_rule(cls):
    if not EXCLUDE_CLASS.search(cls):
        return None
    for n, p in CLASS_ALTS:
        if p.search(cls):
            return "class:" + n
    # only the library alternative matched. All candidates are already inside the app packages,
    # so this happens only when an app package sits under a listed library prefix (e.g. an app
    # in com.google.samples.*); keeping the rule would drop the whole app -> not applied.
    return None if LIB_ALT.search(cls) else "class:?"


def method_rule(name):
    if EXCLUDE_METHOD.match(name):
        return "method:" + _mlabel(name)
    if "-" in name and not name.startswith("$"):      # Kotlin inline-class mangling
        base = name.split("-", 1)[0]
        if EXCLUDE_METHOD.match(base):
            return "method:" + _mlabel(base) + "(mangled)"
    return None


def _mlabel(n):
    if n.startswith("access$"):
        return "access$*"
    if n.endswith("$default"):
        return "*$default"
    if re.fullmatch(r"component\d+", n):
        return "componentN"
    if "$lambda-" in n:
        return "*$lambda-N$lambda*$N"
    return n


def rule(info, opts):
    if info.is_lib:
        return "library"
    r = class_rule(info.cls) or method_rule(info.name)
    if r:
        return r
    import samplelib
    r = samplelib.compose_rule(info)
    if r:
        return r
    if opts.get("exclude_all_lambdas") and info.lam:
        return "lambda:" + info.lam
    return None


STRATEGY = {"name": "2-sample-non-compose-inapp", "version": "1.0", "rule": rule,
            "desc": "app-package methods minus EXCLUDE_CLASS/EXCLUDE_METHOD (generated/boilerplate) "
                    "minus Compose UI, uniform random",
            "args": [(("--exclude-all-lambdas",),
                      {"action": "store_true",
                       "help": "also exclude every remaining (non-Compose) lambda / callback body"})]}

if __name__ == "__main__":
    import samplelib
    sys.exit(samplelib.main("sample", HERE))
