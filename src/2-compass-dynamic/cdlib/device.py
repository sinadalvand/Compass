"""One Android device, addressed by serial (adb -s ...). Everything app-independent lives here:
root + frida-server health, install, launch, uiautomator dump (serialised), input, screencap,
system-dialog handling."""
from __future__ import annotations

import hashlib
import re
import subprocess as sp
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from loguru import logger

FRIDA_VERSION = "17.24.3"
FRIDA_CANDIDATES = (f"/data/local/tmp/frida-server-{FRIDA_VERSION}", "/data/local/tmp/frida-server")

# buttons of system / permission / crash dialogs that are safe to press to get back to the app
DIALOG_OK = re.compile(r"^(allow|allow all the time|while using the app|only this time|ok|got it|continue|"
                       r"wait|close|dismiss|accept|agree|skip|not now|no thanks|later)$", re.I)
# "<app> isn't responding": always Wait (Close app would kill the process under test)
ANR = re.compile(r"(isn.t responding|not responding)", re.I)
CRASHED = re.compile(r"(keeps stopping|has stopped|stopped unexpectedly)", re.I)
SYSTEM_PKGS = ("com.android.permissioncontroller", "com.google.android.permissioncontroller",
               "android", "com.android.systemui")


def md5(path: Path) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def bounds(b: str) -> tuple[int, int, int, int]:
    return tuple(map(int, b.replace("][", ",").strip("[]").split(",")))  # type: ignore


def center(n: dict) -> tuple[int, int]:
    x1, y1, x2, y2 = bounds(n["bounds"])
    return (x1 + x2) // 2, (y1 + y2) // 2


def tap_point(n: dict, nodes: list[dict] | None) -> tuple[int, int]:
    """Where to tap node n: its centre, unless a smaller clickable nested in n covers the centre
    (GymSesh: the centre of a split card is its own "Clone" button, so "open the card" cloned the
    split, again and again). Then the nearest point of n that no nested clickable covers."""
    x1, y1, x2, y2 = bounds(n["bounds"])
    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
    if not nodes:
        return cx, cy
    inner = []
    for m in nodes:
        if m is n or m.get("bounds") == n.get("bounds"):
            continue
        if m.get("clickable") != "true" and m.get("long-clickable") != "true" and m.get("checkable") != "true":
            continue
        b = bounds(m["bounds"])
        if b[0] >= x1 and b[1] >= y1 and b[2] <= x2 and b[3] <= y2:
            inner.append(b)
    if not inner:
        return cx, cy
    free = lambda p: not any(b[0] <= p[0] <= b[2] and b[1] <= p[1] <= b[3] for b in inner)
    if free((cx, cy)):
        return cx, cy
    pts = [(x1 + (x2 - x1) * i // 10, y1 + (y2 - y1) * j // 8) for i in range(1, 10) for j in range(1, 8)]
    pts.sort(key=lambda p: (p[0] - cx) ** 2 + (p[1] - cy) ** 2)
    return next((p for p in pts if free(p)), (cx, cy))


def _inside(pt, n) -> bool:
    x1, y1, x2, y2 = bounds(n["bounds"])
    return x1 <= pt[0] <= x2 and y1 <= pt[1] <= y2


class DeviceError(RuntimeError):
    pass


class Device:
    def __init__(self, serial: str):
        self.serial = serial
        self._dump_lock = threading.Lock()
        self.frida_server: str | None = None
        self.size: tuple[int, int] | None = None

    # ------------------------------------------------------------ adb
    def adb(self, *a, timeout: float = 60, check: bool = False) -> str:
        try:
            r = sp.run(["adb", "-s", self.serial, *a], capture_output=True, text=True, timeout=timeout)
        except sp.TimeoutExpired:
            if check:
                raise DeviceError(f"adb {' '.join(a)} timed out after {timeout}s")
            logger.warning(f"[{self.serial}] adb {' '.join(a)[:80]} timed out")
            return ""
        if check and r.returncode != 0:
            raise DeviceError(f"adb {' '.join(a)} -> {r.returncode}: {r.stderr.strip()[:300]}")
        return r.stdout

    def sh(self, cmd: str, timeout: float = 60) -> str:
        return self.adb("shell", cmd, timeout=timeout)

    def online(self) -> bool:
        return self.adb("get-state", timeout=10).strip() == "device"

    def boot_completed(self) -> bool:
        return self.sh("getprop sys.boot_completed", timeout=10).strip() == "1"

    def mem_available_mb(self) -> int:
        m = re.search(r"MemAvailable:\s+(\d+)", self.sh("cat /proc/meminfo", timeout=10))
        return int(m.group(1)) // 1024 if m else -1

    def screen_size(self) -> tuple[int, int]:
        if not self.size:
            m = re.search(r"(\d+)x(\d+)", self.sh("wm size", timeout=10))
            self.size = (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)
        return self.size

    # ------------------------------------------------------------ root + frida-server
    def ensure_root(self) -> bool:
        if self.sh("id -u", timeout=10).strip() == "0":
            return True
        self.adb("root", timeout=30)
        for _ in range(20):
            time.sleep(1)
            if self.online() and self.sh("id -u", timeout=10).strip() == "0":
                return True
        return False

    def frida_server_running(self) -> bool:
        return bool(self.sh("pidof frida-server frida-server-" + FRIDA_VERSION, timeout=10).strip())

    def pick_frida_server(self) -> str:
        for p in FRIDA_CANDIDATES:
            v = self.sh(f"[ -x {p} ] && {p} --version", timeout=20).strip()
            if v == FRIDA_VERSION:
                return p
        raise DeviceError(f"no frida-server {FRIDA_VERSION} on the device (looked at {FRIDA_CANDIDATES})")

    def start_frida_server(self, restart: bool = False) -> str:
        if not self.ensure_root():
            raise DeviceError("adb root failed")
        self.frida_server = self.frida_server or self.pick_frida_server()
        if restart:
            self.sh("pkill -f frida-server", timeout=15)
            time.sleep(1)
        if not self.frida_server_running():
            sp.Popen(["adb", "-s", self.serial, "shell", f"nohup {self.frida_server} -D >/dev/null 2>&1 &"],
                     stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)
            for _ in range(15):
                time.sleep(1)
                if self.frida_server_running():
                    break
            else:
                raise DeviceError("frida-server did not start")
        return self.frida_server

    # ------------------------------------------------------------ app lifecycle
    def installed_md5(self, pkg: str) -> str | None:
        paths = self.sh(f"pm path {pkg}", timeout=20).strip().splitlines()
        base = next((p[8:] for p in paths if p.endswith("base.apk")), None)
        if not base:
            return None
        out = self.sh(f"md5sum {base}", timeout=30).split()
        return out[0] if out else None

    def install(self, apk: Path, pkg: str) -> str:
        """The app on the device must be the very APK the static analysis used."""
        if self.installed_md5(pkg) == md5(apk):
            return "already installed (same APK)"
        if self.installed_md5(pkg):
            self.adb("uninstall", pkg, timeout=120)
        out = self.adb("install", "-r", "-g", str(apk), timeout=600)
        if "Success" not in out:
            raise DeviceError(f"install failed: {out.strip()[-300:]}")
        return "installed"

    def uninstall(self, pkg: str):
        self.adb("uninstall", pkg, timeout=120)

    def purge(self, pkg: str) -> dict:
        """After an app run: remove the app and everything it (and we) left on the device."""
        out = {}
        self.sh(f"am force-stop {pkg}", timeout=20)
        out["clear"] = self.sh(f"pm clear {pkg}", timeout=30).strip()
        out["uninstall"] = self.adb("uninstall", pkg, timeout=120).strip()
        self.sh(f"rm -rf /sdcard/Android/data/{pkg} /sdcard/Android/media/{pkg} /sdcard/Android/obb/{pkg} "
                f"/data/data/{pkg} /data/user/0/{pkg} /data/user_de/0/{pkg} /sdcard/cd_dump.xml", timeout=30)
        self.sh("pm trim-caches 999G", timeout=60)
        out["still_installed"] = bool(self.sh(f"pm path {pkg}", timeout=20).strip())
        return out

    def pids(self, pkg: str) -> list[int]:
        out = self.sh(f"pidof {pkg}", timeout=10).split()
        return [int(x) for x in out if x.isdigit()]

    def force_stop(self, pkg: str):
        self.sh(f"am force-stop {pkg}", timeout=20)

    def clear(self, pkg: str):
        self.sh(f"pm clear {pkg}", timeout=30)

    def grant_all(self, pkg: str):
        """pm clear resets runtime permissions: grant every requested dangerous one again."""
        dump = self.sh(f"dumpsys package {pkg}", timeout=30)
        perms = set(re.findall(r"(android\.permission\.[A-Z_]+): granted=false", dump))
        for p in sorted(perms):
            self.sh(f"pm grant {pkg} {p}", timeout=10)
        return sorted(perms)

    _launchers: dict = {}

    def launch(self, pkg: str):
        """Start (or bring back) the launcher activity. `monkey` aborts on AVDs without hardware
        keys ("SYS_KEYS has no physical keys"), so the activity is resolved and started with
        am start; monkey (--pct-syskeys 0) is only the fallback."""
        comp = self._launchers.get(pkg)
        if comp is None:
            out = self.sh(f"cmd package resolve-activity --brief -a android.intent.action.MAIN "
                          f"-c android.intent.category.LAUNCHER {pkg}", timeout=20).strip().splitlines()
            comp = next((l.strip() for l in reversed(out) if "/" in l), "")
            self._launchers[pkg] = comp
        if comp:
            self.sh(f"am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "
                    f"-f 0x10200000 -n {comp}", timeout=30)      # NEW_TASK | RESET_TASK_IF_NEEDED: resumes a running task
        else:
            self.sh(f"monkey --pct-syskeys 0 -p {pkg} -c android.intent.category.LAUNCHER 1", timeout=30)

    def current_focus(self) -> str:
        out = self.sh("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'", timeout=15)
        m = re.search(r"mCurrentFocus=Window\{[^ ]+ [^ ]+ ([^}]+)\}", out)
        return m.group(1) if m else ""

    def foreground_pkg(self) -> str:
        return self.current_focus().split("/")[0]

    # ------------------------------------------------------------ ui
    def dump(self, save: Path | None = None, tries: int = 4) -> list[dict]:
        """uiautomator dump -> list of node attribute dicts. Never two dumps at once on a device."""
        with self._dump_lock:
            for k in range(tries):
                # one adb round trip: dump + cat (uiautomator itself takes ~2.4 s on the API 37 emulators)
                out = self.adb("exec-out", "uiautomator dump /sdcard/cd_dump.xml && cat /sdcard/cd_dump.xml", timeout=40)
                if "<?xml" in out:
                    xml = out[out.find("<?xml"):]
                    try:
                        root = ET.fromstring(xml)
                    except ET.ParseError:
                        time.sleep(0.5)
                        continue
                    if save:
                        save.write_text(xml)
                    return [n.attrib for n in root.iter("node")]
                time.sleep(0.6 + 0.4 * k)
        return []

    def screencap(self, path: Path):
        try:
            r = sp.run(["adb", "-s", self.serial, "exec-out", "screencap", "-p"], capture_output=True, timeout=30)
            if r.stdout.startswith(b"\x89PNG"):
                path.write_bytes(r.stdout)
        except sp.TimeoutExpired:
            pass

    def tap(self, x: int, y: int):
        self.sh(f"input tap {x} {y}", timeout=15)

    def long_press(self, x: int, y: int, ms: int = 900):
        self.sh(f"input swipe {x} {y} {x} {y} {ms}", timeout=15)

    def swipe(self, x1, y1, x2, y2, ms: int = 400):
        self.sh(f"input swipe {x1} {y1} {x2} {y2} {ms}", timeout=15)

    def text(self, s: str):
        s = s.replace(" ", "%s").replace("'", "").replace('"', "")
        self.sh(f"input text '{s}'", timeout=15)

    def key(self, code: str | int):
        self.sh(f"input keyevent {code}", timeout=15)

    def back(self):
        self.key(4)

    def home(self):
        self.key(3)

    def rotate(self):
        self.sh("settings put system accelerometer_rotation 0", timeout=10)
        r = self.sh("settings get system user_rotation", timeout=10).strip()
        self.sh(f"settings put system user_rotation {1 if r in ('0', '') else 0}", timeout=10)

    def portrait(self):
        self.sh("settings put system accelerometer_rotation 0; settings put system user_rotation 0", timeout=10)

    def dismiss_system_dialogs(self, nodes: list[dict], pkg: str) -> list[str]:
        """Press the safe button of a permission / ANR / crash dialog owned by the system. For an
        ANR ("isn't responding") only Wait is pressed: Close app would kill the app under test."""
        done = []
        sysn = [n for n in nodes if n.get("package") in SYSTEM_PKGS or
                (n.get("package") != pkg and n.get("package", "").startswith("com.google.android"))]
        anr = any(ANR.search((n.get("text") or "")) for n in sysn)
        crashed = not anr and any(CRASHED.search((n.get("text") or "")) for n in sysn)
        if anr and pkg not in self.current_focus():
            # an ANR dialog of ANOTHER app (Wallpaper's, left over after it was uninstalled, on top
            # of the app under test): close it; Wait is only for the app under test
            anr, crashed = False, True
        for n in sysn:
            label = (n.get("text") or n.get("content-desc") or "").strip()
            if anr and label.lower() != "wait":
                continue
            if crashed and label.lower() != "close app":
                continue                       # the app is already dead: close the "keeps stopping" dialog
            target = n if n.get("clickable") == "true" else None
            if target is None and label:
                # ANR rows: the clickable parent holds the label (icon + text)
                x, y = center(n)
                cl = [m for m in sysn if m.get("clickable") == "true" and _inside((x, y), m)]
                target = cl[-1] if cl else None
            if target is not None and (DIALOG_OK.match(label) or (crashed and label.lower() == "close app")):
                self.tap(*center(target))
                done.append(("ANR: " if anr else "crash: " if crashed else "") + label)
                time.sleep(0.8)
                break
        return done
