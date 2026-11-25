"""Frida side of one app on one device.

Spawn gating: every process start on the device is paused until we resume it. The app's processes
(<pkg> and <pkg>:<name>) get the agent (target hooks) BEFORE their code runs - whatever started them:
the launcher, `am start`, a broadcast, a service, a content provider. Other processes are resumed
at once. Spawns are handled on a worker thread (attaching inside the spawn-added callback deadlocks
Frida's main loop)."""
from __future__ import annotations

import queue
import threading
import time
from pathlib import Path

import frida
from loguru import logger

HERE = Path(__file__).resolve().parents[1]
_COMPILED: str | None = None


def agent_source() -> str:
    global _COMPILED
    if _COMPILED is None:
        _COMPILED = frida.Compiler().build(str(HERE / "agent" / "agent.js"), project_root=str(HERE))
    return _COMPILED


class Session:
    def __init__(self, serial: str, pkg: str, cfg: dict):
        self.serial, self.pkg, self.cfg = serial, pkg, cfg
        self.fd = None
        self.q: queue.Queue = queue.Queue()
        self.lock = threading.Lock()
        self.scripts: dict[int, tuple] = {}       # pid -> (session, script, identifier)
        self.main_pid: int | None = None
        self.hits: dict[int, dict] = {}           # hook id -> first {t, pid, process} of the whole app run
        self.hit_log: list[dict] = []             # first hit of each hook in each process
        self.spawned: dict[int, float] = {}       # pid -> spawn time
        self.probe_log: list[dict] = []           # call-chain probes of the current path
        self.hook_state: dict[str, str] | None = None
        self.events: list[dict] = []              # spawn / detach / error log
        self.crashes = 0
        self.defer_hooks: float = 0.0             # > 0: install the target hooks this many seconds after spawn
        self._stop = False
        self._worker = threading.Thread(target=self._run, daemon=True, name=f"spawn-{serial}")

    # ------------------------------------------------------------ lifecycle
    def open(self):
        self.fd = frida.get_device(self.serial, timeout=15)
        self.fd.on("spawn-added", lambda sp: self.q.put(sp))
        self.fd.enable_spawn_gating()
        for sp in self.fd.enumerate_pending_spawn():
            self.q.put(sp)
        self._worker.start()

    def close(self):
        self._stop = True
        self.q.put(None)
        try:
            self.fd.disable_spawn_gating()
        except Exception:
            pass
        for pid, (s, sc, _) in list(self.scripts.items()):
            try:
                s.detach()
            except Exception:
                pass
        self.scripts.clear()

    def ours(self, ident: str) -> bool:
        return ident == self.pkg or ident.startswith(self.pkg + ":")

    def _run(self):
        while not self._stop:
            sp = self.q.get()
            if sp is None:
                break
            try:
                if self.ours(sp.identifier):
                    self._instrument(sp.pid, sp.identifier)
            except Exception as e:
                self.events.append({"t": time.time(), "event": "attach-failed", "pid": sp.pid, "error": str(e)[:300]})
                logger.warning(f"[{self.serial}] attach to {sp.identifier} ({sp.pid}) failed: {e}")
            finally:
                try:
                    self.fd.resume(sp.pid)
                except Exception:
                    pass

    def _instrument(self, pid: int, ident: str):
        s = self.fd.attach(pid)
        sc = s.create_script(agent_source())
        sc.on("message", lambda m, d, pid=pid, ident=ident: self._on_message(m, pid, ident))
        s.on("detached", lambda reason, crash: self._on_detached(pid, ident, reason, crash))
        sc.load()
        if self.defer_hooks:
            # hooks after the app has started (the process is resumed by the caller right away):
            # Java.use initialises the hooked classes, and a target class whose static initialiser
            # needs the Application context crashes the app when that happens at spawn (Seal:
            # ExceptionInInitializerError, "lateinit property context has not been initialized")
            def late(sc=sc, pid=pid):
                time.sleep(self.defer_hooks)
                try:
                    sc.exports_sync.configure(self.cfg)
                    self.events.append({"t": time.time(), "event": "hooks-late", "pid": pid})
                except Exception as e:
                    self.events.append({"t": time.time(), "event": "hooks-late-failed", "pid": pid, "error": str(e)[:200]})
            threading.Thread(target=late, daemon=True).start()
        else:
            sc.exports_sync.configure(self.cfg)
        with self.lock:
            self.spawned[pid] = time.time()
            self.scripts[pid] = (s, sc, ident)
            if ident == self.pkg:
                self.main_pid = pid
        self.events.append({"t": time.time(), "event": "spawn", "pid": pid, "process": ident})

    def _on_message(self, m: dict, pid: int, ident: str):
        if m.get("type") == "error":
            self.events.append({"t": time.time(), "event": "script-error", "pid": pid, "error": m.get("description", "")[:300]})
            return
        p = m.get("payload") or {}
        if p.get("type") == "probe":
            with self.lock:
                self.probe_log.append({"id": p["id"], "t": time.time(), "pid": pid})
            return
        if p.get("type") == "hit":
            ev = {"id": p["id"], "t": time.time(), "pid": pid, "process": ident}
            if p.get("stack"):
                ev["stack"] = p["stack"]                  # v6: Java stack of the first hit (cfg.stacks)
            with self.lock:
                self.hit_log.append(ev)
                self.hits.setdefault(p["id"], ev)
        elif p.get("type") == "trace":
            self.events.append({"t": time.time(), "event": "trace", "s": p["s"]})
            logger.debug(f"trace {p['s']}")
        elif p.get("type") == "hooks":
            if ident == self.pkg or self.hook_state is None:
                self.hook_state = p["state"]
        elif p.get("type") == "error":
            self.events.append({"t": time.time(), "event": "agent-error", "pid": pid, **{k: v for k, v in p.items() if k != "type"}})

    def _on_detached(self, pid, ident, reason, crash):
        with self.lock:
            self.scripts.pop(pid, None)
            if pid == self.main_pid:
                self.main_pid = None
        ev = {"t": time.time(), "event": "detached", "pid": pid, "process": ident, "reason": str(reason)}
        if crash is not None:
            ev["crash"] = (getattr(crash, "summary", None) or str(crash))[:500]
            self.crashes += 1
        self.events.append(ev)

    # ------------------------------------------------------------ main-process RPC
    def main(self):
        with self.lock:
            v = self.scripts.get(self.main_pid) if self.main_pid else None
        return v[1] if v else None

    def wait_main(self, timeout: float = 20) -> bool:
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.main():
                return True
            time.sleep(0.3)
        return False

    _pool = None

    def rpc(self, name: str, *args, default=None, timeout: float = 20.0):
        """Synchronous agent call with a timeout: exports_sync blocks forever when the app process
        hangs half-dead (OpenNote: crash dialog up, the runner stuck for minutes)."""
        sc = self.main()
        if sc is None:
            return default
        import concurrent.futures as cf
        if Session._pool is None:
            Session._pool = cf.ThreadPoolExecutor(max_workers=4, thread_name_prefix="rpc")
        fut = Session._pool.submit(lambda: getattr(sc.exports_sync, name)(*args))
        try:
            return fut.result(timeout=timeout)
        except cf.TimeoutError:
            self.events.append({"t": time.time(), "event": "rpc-timeout", "rpc": name})
            with self.lock:
                if self.main_pid is not None and self.scripts.get(self.main_pid, (None, sc))[1] is sc:
                    self.main_pid = None        # treat the process as gone: the runner relaunches
            return default
        except Exception as e:
            self.events.append({"t": time.time(), "event": "rpc-error", "rpc": name, "error": str(e)[:300]})
            return default

    def probes_since(self, since: float) -> dict[int, float]:
        with self.lock:
            out = {}
            for ev in self.probe_log:
                if ev["t"] >= since and ev["id"] not in out:
                    out[ev["id"]] = round(ev["t"] - since, 2)
            return out

    def crashes_since(self, since: float) -> list[dict]:
        return [e for e in self.events if e["event"] == "detached" and e["t"] >= since and e.get("crash")]

    def hit(self, hook_id: int, since: float = 0.0) -> dict | None:
        """First hit of hook_id at or after `since` (a hit sent by a process spawned after `since`)."""
        with self.lock:
            for ev in self.hit_log:
                if ev["id"] == hook_id and ev["t"] >= since:
                    return ev
        return None
