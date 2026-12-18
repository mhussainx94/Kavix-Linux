"""kavixd — the Kavix security daemon.

Threads: kx-ipc (+ one per client), kx-db (single SQLite writer + event publisher), kx-watch (inotify producer),
kx-scan-N (consumers, SCHED_IDLE), kx-sentinel (/proc sampling), kx-deadlock (/proc/locks wait-for graph).
Lock order (never reversed, never held during I/O): config_lock -> subscribers_lock -> stats_lock.
"""
from __future__ import annotations

import argparse
import ctypes
import glob
import logging
import os
import queue
import signal
import socket
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass

from kavix import __version__, config, deadlock, procfs, processes, sdnotify
from kavix.engines import build_engines
from kavix.events import Event, EventStore, now_iso, sev_rank
from kavix.ipc import IPCError, Server, send
from kavix.scanner import scan_path

log = logging.getLogger("kavixd")
_libc = ctypes.CDLL(None, use_errno=True)
PR_SET_NAME = 15
HEARTBEAT_MAX_AGE = 20.0


def set_thread_name(name: str):
    """Give the calling thread a kernel-visible name (shows in /proc/PID/task/*/comm, ps -L, top -H)."""
    try:
        _libc.prctl(PR_SET_NAME, ctypes.c_char_p(name.encode()[:15]), 0, 0, 0)
    except Exception:
        pass


@dataclass
class ScanJob:
    path: str
    origin: str
    pid: int | None = None
    follow: bool = False


class Kavixd:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.started = time.time()
        self.stopping = threading.Event()
        self.reload_requested = threading.Event()
        self.config_lock = threading.Lock()
        self.subscribers_lock = threading.Lock()
        self.stats_lock = threading.Lock()
        self.scan_q: queue.Queue = queue.Queue(maxsize=256)       # bounded buffer
        self.event_q: queue.Queue = queue.Queue(maxsize=1024)
        self.subscribers: list[tuple[socket.socket, int]] = []
        self.stats = {"files_scanned": 0, "threats": 0, "indicators": 0, "deadlocks": 0,
                      "dropped_jobs": 0, "dropped_events": 0}
        self.heartbeats: dict[str, float] = {}
        self.engine_warned: dict[str, float] = {}                 # engine -> monotonic time of last warning
        self.engine_warn_lock = threading.Lock()                  # leaf lock, never held during I/O
        self.engines = build_engines(cfg)
        self.clamd = next((e for e in self.engines if e.name == "clamd"), None)
        self.findings: list[dict] = []
        self.last_deadlock: dict = {"cycles": [], "locks": 0, "blocked": 0}
        self.watcher = None
        self.threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ helpers
    def beat(self, name: str):
        self.heartbeats[name] = time.monotonic()

    def bump(self, key: str, n: int = 1):
        with self.stats_lock:
            self.stats[key] += n

    def emit(self, ev: Event, wait: bool = False) -> int | None:
        reply: queue.Queue | None = queue.Queue(1) if wait else None
        try:
            self.event_q.put((ev, reply), timeout=1)
        except queue.Full:
            self.bump("dropped_events")
            return None
        if reply:
            try:
                return reply.get(timeout=5)
            except queue.Empty:
                return None
        return None

    def spawn(self, name: str, target, *args):
        t = threading.Thread(target=target, args=args, name=name, daemon=True)
        t.start()
        self.threads.append(t)

    def read_store(self) -> EventStore:
        return EventStore(self.cfg["daemon"]["database"])

    # ------------------------------------------------------------------ db writer + pub/sub
    def db_writer(self):
        set_thread_name("kx-db")
        store = EventStore(self.cfg["daemon"]["database"])
        last_purge = 0.0
        while not self.stopping.is_set() or not self.event_q.empty():
            self.beat("db")
            if time.monotonic() - last_purge > 3600:
                n = store.purge_older_than(self.cfg["daemon"]["retention_days"])
                if n:
                    log.info("retention: purged %d old events", n)
                last_purge = time.monotonic()
            try:
                item = self.event_q.get(timeout=1)
            except queue.Empty:
                continue
            ev, reply = item
            try:
                ev.id = store.insert(ev)
            except sqlite3.Error as e:
                log.error("event store: %s", e)
                ev.id = None
            if reply:
                reply.put(ev.id)
            self.publish(ev)
        store.close()

    def publish(self, ev: Event):
        with self.subscribers_lock:
            subs = list(self.subscribers)          # copy under the lock, send outside it
        dead = []
        line = None
        for sock, min_rank in subs:
            if sev_rank(ev.severity) < min_rank:
                continue
            try:
                if line is None:
                    line = ev.to_dict()
                send(sock, {"event": line})
            except OSError:
                dead.append(sock)
        if dead:
            with self.subscribers_lock:
                self.subscribers = [s for s in self.subscribers if s[0] not in dead]
            for s in dead:
                s.close()

    def on_subscribe(self, sock: socket.socket, peer, args: dict):
        sock.settimeout(2.0)
        with self.subscribers_lock:
            self.subscribers.append((sock, sev_rank(str(args.get("min_severity", "info")))))

    # ------------------------------------------------------------------ IPC handler
    def handle(self, peer, op: str, args: dict):
        pid, uid, _gid = peer
        if op == "ping":
            return {"pong": True, "version": __version__}
        if op == "status":
            return self.status()
        if op == "events.query":
            st = self.read_store()
            try:
                return {"events": st.query(int(args.get("limit", 20)), str(args.get("min_severity", "info")),
                                           int(args.get("since_id", 0)), args.get("type"))}
            finally:
                st.close()
        if op == "events.get":
            st = self.read_store()
            try:
                ev = st.get(int(args["id"]))
            finally:
                st.close()
            if not ev:
                raise IPCError("not_found", f"no event {args['id']}")
            return {"event": ev}
        if op == "scan.report":
            return self.scan_report(uid, args)
        if op == "audit.report":
            label, score = str(args.get("label", "")), args.get("score")
            eid = self.emit(Event("audit.run", "info", f"Security audit: {score}/100 ({label})", "cli",
                                  rule="K-AUD", actor_uid=uid, details={"score": score, "label": label}), wait=True)
            return {"id": eid}
        if op == "action.report":
            if uid != 0:
                raise IPCError("forbidden", "only root may report admin actions")
            typ = str(args.get("type", ""))
            if typ not in ("action.terminate", "action.quarantine", "action.restore"):
                raise IPCError("bad_request", "unknown action type")
            eid = self.emit(Event(typ, "medium", str(args.get("summary", typ))[:300], "cli", rule="K-ACT",
                                  actor_uid=int(args.get("actor_uid", uid)), pid=args.get("pid"),
                                  target=str(args.get("target", ""))[:500], details=args.get("details") or {}), wait=True)
            return {"id": eid}
        if op == "deadlock.check":
            return deadlock.analyze()
        if op == "sentinel.findings":
            return {"findings": self.findings}
        raise IPCError("unknown_op", f"unknown op {op!r}")

    def scan_report(self, uid: int, args: dict) -> dict:
        results = args.get("results") or []
        if not isinstance(results, list) or len(results) > 200:
            raise IPCError("bad_request", "results must be a list of at most 200 items")
        counts = args.get("counts") or {}
        ids = []
        for r in results:
            if not isinstance(r, dict) or r.get("status") != "infected":
                continue
            dets = [d for d in r.get("detections", []) if isinstance(d, dict)][:5]
            names = ", ".join(sorted({str(d.get("signature")) for d in dets}))
            eid = self.emit(Event("threat.detected", "high", f"Malware found by scan: {os.path.basename(str(r.get('path')))} ({names})",
                                  "cli", rule="K-SCAN-001", actor_uid=uid, target=str(r.get("path"))[:500],
                                  sha256=r.get("sha256"), details={"detections": dets, "origin": "cli"}), wait=True)
            ids.append(eid)
        self.emit(Event("scan.result", "info", f"Manual scan: {counts.get('files', '?')} files, {counts.get('infected', 0)} infected",
                        "cli", actor_uid=uid, details={"counts": counts, "cmdline": str(args.get("cmdline", ""))[:300]}))
        return {"ids": ids}

    def status(self) -> dict:
        names = {}
        for t in procfs.list_tasks(os.getpid()):
            names[t["tid"]] = t
        now = time.monotonic()
        threads = [{"name": t["comm"], "tid": tid, "policy": t["policy"], "cpu_s": round(t["cpu_s"], 2),
                    "heartbeat_age": round(now - self.heartbeats[t["comm"][3:]], 1)
                    if t["comm"].startswith("kx-") and t["comm"][3:] in self.heartbeats else None}
                   for tid, t in names.items()]
        engines = {}
        for e in self.engines:
            h = e.health()
            if e.name == "clamd" and h["state"] != "ready" and time.time() - self.started < 120:
                h = {**h, "state": "loading"}
            engines[e.name] = h
        sig = sorted(glob.glob("/var/lib/clamav/daily.c[lv]d"))
        sig_info = None
        if sig:
            mt = os.path.getmtime(sig[0])
            sig_info = {"file": sig[0], "date": time.strftime("%Y-%m-%d", time.localtime(mt)),
                        "age_days": round((time.time() - mt) / 86400, 1)}
        st = self.read_store()
        try:
            counts = st.counts_since(time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 86400)))
        finally:
            st.close()
        with self.stats_lock:
            stats = dict(self.stats)
        with self.subscribers_lock:
            nsubs = len(self.subscribers)
        return {"version": __version__, "pid": os.getpid(), "uptime_s": round(time.time() - self.started),
                "config": self.cfg.get("_path"), "threads": threads, "engines": engines, "signatures": sig_info,
                "watched_dirs": self.watcher.dirs if self.watcher else [],
                "queues": {"scan": self.scan_q.qsize(), "scan_capacity": self.scan_q.maxsize,
                           "events": self.event_q.qsize()},
                "stats": stats, "counts_24h": counts, "subscribers": nsubs}

    # ------------------------------------------------------------------ watcher (producer)
    def watch_loop(self):
        from kavix.watcher import Watcher
        set_thread_name("kx-watch")
        wcfg = self.cfg["watcher"]

        def on_file(path):
            try:
                self.scan_q.put(ScanJob(path, "watcher"), timeout=1)
            except queue.Full:
                self.bump("dropped_jobs")
                log.warning("scan queue full: dropped %s", path)

        self.watcher = Watcher(wcfg["dirs"], wcfg["ignore_suffixes"], wcfg["max_bytes"], on_file)
        self.watcher.refresh()
        while not self.stopping.is_set():
            self.beat("watch")
            self.watcher.poll(1.0)
        self.watcher.close()

    # ------------------------------------------------------------------ scan workers (consumers)
    def scan_worker(self, idx: int):
        set_thread_name(f"kx-scan-{idx}")
        try:   # lower ONLY this thread: background scanning yields the CPU to everything else
            os.sched_setscheduler(threading.get_native_id(), os.SCHED_IDLE, os.sched_param(0))
        except OSError as e:
            log.warning("could not set SCHED_IDLE on scan worker %d: %s", idx, e)
        name = f"scan-{idx}"
        while True:
            self.beat(name)
            try:
                job = self.scan_q.get(timeout=1)
            except queue.Empty:
                if self.stopping.is_set():
                    return
                continue
            if job is None:
                return
            res = scan_path(self.engines, job.path, self.cfg["watcher"]["max_bytes"], follow=job.follow)
            if res.status != "skipped":
                self.warn_engine_errors(job.path, res.errors)
            if res.status in ("clean", "infected"):
                self.bump("files_scanned")
            if res.status == "infected":
                self.bump("threats")
                names = ", ".join(sorted({d["signature"] for d in res.detections}))
                what = f"process {job.pid} binary" if job.pid else os.path.basename(job.path)
                self.emit(Event("threat.detected", "high", f"Malware detected: {what} ({names})", job.origin,
                                rule="K-SCAN-001", pid=job.pid, target=job.path, sha256=res.sha256,
                                details={"detections": res.detections, "origin": job.origin,
                                         "errors": res.errors}))

    def warn_engine_errors(self, path: str, errors: list[str], interval: float = 60.0):
        """Log engine errors at WARNING, at most once per `interval` seconds per engine."""
        now = time.monotonic()
        for err in errors:
            engine = err.split(":", 1)[0].split()[0] if err.strip() else "?"
            with self.engine_warn_lock:
                last = self.engine_warned.get(engine)
                due = last is None or now - last >= interval
                if due:
                    self.engine_warned[engine] = now
            if due:
                log.warning("engine %s error scanning %s: %s (further %s errors suppressed for %ds)",
                            engine, path, err, engine, int(interval))

    # ------------------------------------------------------------------ process sentinel
    def sentinel_loop(self):
        set_thread_name("kx-sentinel")
        scfg = self.cfg["sentinel"]
        hist: dict[int, deque] = {}
        cooldown: dict[tuple, float] = {}
        scanned: set[tuple] = set()
        prev, prev_t = procfs.snapshot(), time.monotonic()
        prev_zombies: set[tuple[int, int]] = set()      # K-PROC-005 needs 2 consecutive samples
        me = os.getpid()
        while not self.stopping.is_set():
            for _ in range(scfg["interval_seconds"]):
                self.beat("sentinel")
                if self.stopping.wait(1):
                    return
            cur, t = procfs.snapshot(), time.monotonic()
            cpu = procfs.cpu_percent(prev, cur, t - prev_t)
            prev, prev_t = cur, t
            for pid in list(hist):
                if pid not in cur:
                    del hist[pid]
            for pid, pct in cpu.items():
                hist.setdefault(pid, deque(maxlen=scfg["cpu_samples"])).append(pct)
            cur.pop(me, None)
            found = processes.indicators(cur, {p: list(h) for p, h in hist.items()}, scfg["cpu_percent"],
                                         scfg["cpu_samples"], scfg["zombie_threshold"], tuple(scfg["cpu_allowlist"]),
                                         prev_zombie_parents=prev_zombies,
                                         zombie_ignore=tuple(scfg["zombie_ignore"]))
            prev_zombies = set(processes.zombie_parents(cur, scfg["zombie_threshold"], tuple(scfg["zombie_ignore"])))
            self.findings = [f.to_dict() for f in found]
            now = time.time()
            for f in found:
                key = (f.pid, f.starttime, f.rule)
                if now - cooldown.get(key, 0) < 600:
                    continue
                cooldown[key] = now
                self.bump("indicators")
                self.emit(Event("process.indicator", f.severity, f"Suspicious process {f.pid} ({f.comm}): {f.message}",
                                "sentinel", rule=f.rule, pid=f.pid, target=f.exe, details=f.to_dict()))
                if f.rule in ("K-PROC-001", "K-PROC-002", "K-PROC-003") and (f.pid, f.starttime) not in scanned:
                    scanned.add((f.pid, f.starttime))
                    try:
                        self.scan_q.put(ScanJob(f"/proc/{f.pid}/exe", "sentinel", f.pid, follow=True), timeout=1)
                    except queue.Full:
                        self.bump("dropped_jobs")
            if len(cooldown) > 10000:
                cooldown = {k: v for k, v in cooldown.items() if now - v < 600}

    # ------------------------------------------------------------------ deadlock monitor
    def deadlock_loop(self):
        set_thread_name("kx-deadlock")
        seen: set[tuple] = set()
        interval = self.cfg["deadlock"]["interval_seconds"]
        while not self.stopping.is_set():
            for _ in range(interval):
                self.beat("deadlock")
                if self.stopping.wait(1):
                    return
            try:
                rep = deadlock.analyze()
            except Exception as e:     # never let analysis kill the thread
                log.error("deadlock analysis failed: %s", e)
                continue
            self.last_deadlock = rep
            for cy in rep["cycles"]:
                key = tuple(tuple(x) for x in cy["key"])
                if key in seen:
                    continue
                seen.add(key)
                self.bump("deadlocks")
                names = ", ".join(f"{p['pid']} ({p['comm']})" for p in cy["processes"])
                self.emit(Event("deadlock.detected", "high", f"Deadlock: processes {names} wait on each other",
                                "deadlock", rule="K-DLK-001", pid=cy["victim"],
                                details={"cycle": cy["pids"], "steps": cy["steps"], "victim": cy["victim"]}))

    # ------------------------------------------------------------------ lifecycle
    def run(self) -> int:
        set_thread_name("kavixd")
        signal.signal(signal.SIGTERM, lambda *_: self.stopping.set())
        signal.signal(signal.SIGINT, lambda *_: self.stopping.set())
        signal.signal(signal.SIGHUP, lambda *_: self.reload_requested.set())
        os.makedirs(os.path.dirname(self.cfg["daemon"]["database"]), exist_ok=True)
        EventStore(self.cfg["daemon"]["database"]).close()
        server = Server(self.cfg["daemon"]["socket"], self.handle, self.on_subscribe, self.stopping,
                        heartbeat=lambda: self.beat("ipc"))
        server.bind()
        self.spawn("kx-db", self.db_writer)
        self.spawn("kx-ipc", server.serve)
        for i in range(self.cfg["daemon"]["scan_workers"]):
            self.spawn(f"kx-scan-{i + 1}", self.scan_worker, i + 1)
        if self.cfg["watcher"]["enabled"]:
            self.spawn("kx-watch", self.watch_loop)
        if self.cfg["sentinel"]["enabled"]:
            self.spawn("kx-sentinel", self.sentinel_loop)
        if self.cfg["deadlock"]["enabled"]:
            self.spawn("kx-deadlock", self.deadlock_loop)
        self.emit(Event("system.start", "info", f"kavixd {__version__} started", "daemon"))
        log.info("kavixd %s ready (pid %d, %d scan workers)", __version__, os.getpid(), self.cfg["daemon"]["scan_workers"])
        sdnotify.notify("READY=1\nSTATUS=watching")
        last_dog = 0.0
        while not self.stopping.wait(1):
            if self.reload_requested.is_set():
                self.reload_requested.clear()
                self.reload()
            if time.monotonic() - last_dog >= 10:
                last_dog = time.monotonic()
                stale = [n for n, t in self.heartbeats.items() if last_dog - t > HEARTBEAT_MAX_AGE]
                if stale:
                    log.error("threads not responding: %s — withholding watchdog ping", ", ".join(stale))
                else:
                    sdnotify.notify("WATCHDOG=1")
        sdnotify.notify("STOPPING=1")
        log.info("shutting down")
        self.emit(Event("system.stop", "info", "kavixd stopping", "daemon"))
        for _ in range(self.cfg["daemon"]["scan_workers"]):
            try:
                self.scan_q.put_nowait(None)
            except queue.Full:
                break
        for t in self.threads:
            t.join(timeout=3)
        with self.subscribers_lock:
            for s, _ in self.subscribers:
                s.close()
        return 0

    def reload(self):
        try:
            new = config.load(self.cfg.get("_path"))
        except (ValueError, OSError) as e:
            log.error("reload failed, keeping old config: %s", e)
            return
        with self.config_lock:
            self.cfg["watcher"]["dirs"] = new["watcher"]["dirs"]
            self.cfg["notify"] = new["notify"]
            self.cfg["sentinel"].update(new["sentinel"])
        if self.watcher:
            self.watcher.set_patterns(new["watcher"]["dirs"])
        log.info("configuration reloaded from %s", new["_path"])
        self.emit(Event("system.reload", "info", "configuration reloaded", "daemon"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kavixd", description="Kavix security daemon")
    ap.add_argument("--config", help="config file (default /etc/kavix/kavix.toml or $KAVIX_CONFIG)")
    ap.add_argument("--version", action="version", version=f"kavixd {__version__}")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        cfg = config.load(a.config)
    except (ValueError, OSError) as e:
        log.error("bad configuration: %s", e)
        return 2
    return Kavixd(cfg).run()
