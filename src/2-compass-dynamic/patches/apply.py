"""Idempotent patches to node_modules (re-applied by run.sh after every npm install).

frida-java-bridge 7.1.0, class-factory.js _make(): every new class wrapper calls
ensureClassInitialized(env, cls) = JNI GetFieldID(cls, "x", "Z"). For ARRAY classes
([Lfoo;, [Ljava.lang.Object;, [Ljava.lang.reflect.Field;) this SIGSEGVs in
art::mirror::Class::FindInstanceField (fault addr 0x10) on the API 37 x86_64 emulators, killing
the app whenever a hooked method takes/returns an object array or getDeclaredFields() is called.
Arrays need no <clinit>: skip the call for them."""
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
f = HERE / "node_modules" / "frida-java-bridge" / "lib" / "class-factory.js"
s = f.read_text()
old = "      ensureClassInitialized(env, classHandle);\n"
new = "      if (!name.startsWith('[')) ensureClassInitialized(env, classHandle);  // compass-dynamic patch\n"
if "compass-dynamic patch" not in s:
    assert old in s, "frida-java-bridge changed: re-check patches/apply.py"
    f.write_text(s.replace(old, new, 1))
    print("patched", f)
