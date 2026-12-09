"""Data side of `kavix top`: a background poller builds an immutable Snapshot every second.

The curses thread only ever reads `Model.snapshot()`; it never blocks on IPC or /proc. All actions offered here
are read-only (deadlock check, audit, scanning the user's own Downloads) — no root operation is reachable.
"""
from __future__ import annotations

import calendar
import os
import socket
import threading
import time
from dataclasses import dataclass, field

from kavix import deadlock, procfs
from kavix.events import sev_rank
from kavix.ipc import Client, IPCError

POLL_S = 1.0
DEADLOCK_EVERY_S = 5.0
POSTURE_EVERY_S = 10.0
ALERT_HOLD_S = 3.0
SPARK_MINUTES = 30
UNAVAILABLE = "daemon unavailable — sudo systemctl start kavixd"


# ---------------------------------------------------------------- pure helpers (unit-tested)
def parse_ts(ts: str) -> float | None:
    """Event timestamp ('YYYY-MM-DDTHH:MM:SS[.mmm]Z', UTC) -> epoch seconds."""
    try:
        return float(calendar.timegm(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return None


def events_per_minute(events: list[dict], now: float, minutes: int = SPARK_MINUTES) -> list[int]:
    """Bucket events into `minutes` one-minute bins; the last bin is the current minute."""
    bins = [0] * minutes
    for ev in events:
        t = parse_ts(ev.get("ts", ""))
        if t is None:
            continue
        age = int((now - t) // 60)
        if 0 <= age < minutes:
            bins[minutes - 1 - age] += 1
    return bins


def parse_cpu_times(text: str) -> dict[str, tuple[int, int]]:
    """/proc/stat -> {'cpu': (busy, total), 'cpu0': …}. Idle = idle + iowait."""
    out = {}
    for line in text.splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        try:
            vals = [int(x) for x in parts[1:9]]
        except ValueError:
            continue
        vals += [0] * (8 - len(vals))
        total = sum(vals)
        out[parts[0]] = (total - vals[3] - vals[4], total)
    return out


def cpu_usage(prev: dict[str, tuple[int, int]], cur: dict[str, tuple[int, int]]) -> list[float]:
    """Per-core usage % (cpu0, cpu1, …) between two /proc/stat samples."""
    cores = sorted((k for k in cur if k != "cpu"), key=lambda k: int(k[3:]) if k[3:].isdigit() else 0)
    out = []
    for k in cores:
        b1, t1 = cur[k]
        b0, t0 = prev.get(k, (b1, t1))
        dt = t1 - t0
        out.append(max(0.0, min(100.0, (b1 - b0) / dt * 100)) if dt > 0 else 0.0)
    return out


def group_findings(findings: list[dict]) -> list[dict]:
    """Sentinel findings (one per pid×rule) -> one row per process, most severe first."""
    rows: dict[int, dict] = {}
    for f in findings:
        r = rows.setdefault(f.get("pid", 0), {"pid": f.get("pid", 0), "comm": f.get("comm", "?"), "exe": f.get("exe"),
                                              "severity": "info", "rules": []})
        r["rules"].append((f.get("rule", "?"), f.get("severity", "low"), f.get("message", "")))
        if sev_rank(f.get("severity", "low")) > sev_rank(r["severity"]):
            r["severity"] = f.get("severity", "low")
    for r in rows.values():
        r["rules"].sort()
    return sorted(rows.values(), key=lambda r: (-sev_rank(r["severity"]), r["pid"]))


def process_details(pid: int) -> dict:
    """Read-only PCB summary + parent chain for the details box (handles vanished processes)."""
    p = procfs.read_proc(pid)
    if not p:
        return {"pid": pid, "gone": True}
    chain = []
    q, seen = p, set()
    while q and q.ppid > 0 and q.ppid not in seen and len(chain) < 8:
        seen.add(q.ppid)
        q = procfs.read_proc(q.ppid, full=False)
        if q:
            chain.append((q.pid, q.comm))
    return {"pid": pid, "gone": False, "comm": p.comm, "user": p.user, "state": p.state, "exe": p.exe,
            "exe_deleted": p.exe_deleted, "cmd": p.cmd, "threads": p.num_threads, "chain": chain}


# ---------------------------------------------------------------- snapshot
@dataclass
class Snapshot:
    taken: float = 0.0                       # time.time() of this snapshot
    host: str = ""
    daemon_ok: bool = False
    daemon_error: str = UNAVAILABLE
    status: dict = field(default_factory=dict)
    feed: list[dict] = field(default_factory=list)          # newest first, severity >= low
    spark: list[int] = field(default_factory=lambda: [0] * SPARK_MINUTES)
    suspicious: list[dict] = field(default_factory=list)    # group_findings() rows
    details: dict[int, dict] = field(default_factory=dict)  # pid -> process_details()
    posture: tuple[int, str] | None = None
    cpu: list[float] = field(default_factory=list)
    load: tuple[float, float, float] = (0.0, 0.0, 0.0)
    top: list[tuple[float, int, str]] = field(default_factory=list)  # (cpu%, pid, comm)
    deadlock: dict = field(default_factory=lambda: {"cycles": [], "locks": 0, "blocked": 0})
    deadlock_at: float = 0.0
    alert_until: float = 0.0                 # time.time() until which the header shows the new alert
    alert_id: int | None = None


class Model:
    def __init__(self, cfg: dict, start: bool = True):
        self.cfg = cfg
        self.client = Client(cfg["daemon"]["socket"], timeout=2)
        self._lock = threading.Lock()           # guards _snap and _msg (never held during I/O)
        self._snap = Snapshot(host=socket.gethostname())
        self._msg = ("", 0.0)
        self._stopping = threading.Event()
        self._wake = threading.Event()
        self._force_deadlock = False
        self._posture_local: tuple[int, str] | None = None
        self._busy: set[str] = set()
        self._last_event_id: int | None = None
        self._alert = (0.0, None)
        self._prev_cpu = parse_cpu_times(procfs.read_text("/proc/stat") or "")
        self._prev_procs = procfs.snapshot(full=False)
        self._prev_t = time.monotonic()
        self._last_dl = 0.0
        self._last_posture = 0.0
        self._posture_remote: tuple[int, str] | None = None
        self._thread = threading.Thread(target=self._run, name="kx-top-poll", daemon=True)
        if start:
            self._thread.start()

    # ---- UI-facing API (non-blocking)
    def snapshot(self) -> Snapshot:
        with self._lock:
            return self._snap

    def message(self) -> str:
        with self._lock:
            text, until = self._msg
        return text if time.time() < until else ""

    def set_message(self, text: str, hold: float = 8.0):
        with self._lock:
            self._msg = (text, time.time() + hold)

    def request_deadlock_check(self):
        self._force_deadlock = True
        self.set_message("deadlock check: running …")
        self._wake.set()

    def stop(self):
        self._stopping.set()
        self._wake.set()

    def run_audit(self):
        self._background("audit", self._audit)

    def scan_downloads(self):
        self._background("scan", self._scan)

    # ---- background actions
    def _background(self, name: str, fn):
        with self._lock:
            if name in self._busy:
                self._msg = (f"{name} already running …", time.time() + 4)
                return
            self._busy.add(name)

        def wrap():
            try:
                fn()
            except Exception as e:          # a failed action must never take the dashboard down
                self.set_message(f"{name} failed: {e}")
            finally:
                with self._lock:
                    self._busy.discard(name)
        threading.Thread(target=wrap, name=f"kx-top-{name}", daemon=True).start()

    def _audit(self):
        from kavix import audit
        self.set_message("audit: running read-only checks …", 120)
        st = self.snapshot().status or None
        rep = audit.run_all(st)
        self._posture_local = (rep["score"], rep["label"])
        try:
            self.client.request("audit.report", {"score": rep["score"], "label": rep["label"]})
        except (IPCError, OSError, ValueError):
            pass
        skipped = sum(1 for c in rep["checks"] if c["status"] == "SKIP")
        self.set_message(f"audit: {rep['score']}/100 {rep['label']}" + (f" · {skipped} check(s) skipped without sudo" if skipped else ""))
        self._wake.set()

    def _scan(self):
        from kavix.engines import build_engines
        from kavix.scanner import Scanner
        d = os.path.expanduser("~/Downloads")
        if not os.path.isdir(d):
            self.set_message(f"scan: {d} does not exist")
            return
        self.set_message(f"scanning {d} …", 600)
        res = Scanner(build_engines(self.cfg), threads=4).run([d])
        bad = [r for r in res if r.status == "infected"]
        self.set_message(f"scan done: {len(res)} files, {len(bad)} infected" + (" — run kavix scan for details" if bad else ""), 15)

    # ---- poller
    def _run(self):
        while not self._stopping.is_set():
            try:
                self.poll_once()
            except Exception as e:          # keep polling; show the problem instead of dying silently
                self.set_message(f"poll error: {e}")
            self._wake.wait(POLL_S)
            self._wake.clear()

    def poll_once(self):
        now, mono = time.time(), time.monotonic()
        old = self.snapshot()
        s = Snapshot(taken=now, host=old.host, deadlock=old.deadlock, deadlock_at=old.deadlock_at,
                     details=old.details)
        self._poll_daemon(s, now, mono)
        self._poll_local(s, mono)
        s.posture = self._posture_local or self._posture_remote
        s.alert_until, s.alert_id = self._alert
        with self._lock:
            self._snap = s

    def _poll_daemon(self, s: Snapshot, now: float, mono: float):
        try:
            s.status = self.client.request("status")
            findings = self.client.request("sentinel.findings").get("findings", [])
            events = self.client.request("events.query", {"limit": 300, "min_severity": "info"}).get("events", [])
            s.daemon_ok = True
        except (IPCError, OSError, ValueError) as e:
            s.daemon_ok, s.daemon_error = False, UNAVAILABLE
            if isinstance(e, IPCError) and e.code not in ("unavailable",):
                s.daemon_error = f"daemon error: {e.message}"
            return
        s.spark = events_per_minute(events, now)
        s.feed = [ev for ev in reversed(events) if sev_rank(ev.get("severity", "info")) >= 1][:50]
        newest = max((ev.get("id", 0) for ev in events), default=0)
        if self._last_event_id is not None:
            fresh = [ev for ev in events if ev.get("id", 0) > self._last_event_id
                     and ev.get("severity") in ("high", "critical")]
            if fresh:
                self._alert = (now + ALERT_HOLD_S, max(ev["id"] for ev in fresh))
        self._last_event_id = max(newest, self._last_event_id or 0)
        s.suspicious = group_findings(findings)
        s.details = {r["pid"]: process_details(r["pid"]) for r in s.suspicious[:20]}
        if mono - self._last_posture >= POSTURE_EVERY_S or self._last_posture == 0:
            self._last_posture = mono
            try:
                aud = self.client.request("events.query", {"limit": 1, "type": "audit.run"}).get("events", [])
                if aud:
                    d = aud[-1].get("details") or {}
                    if d.get("score") is not None:
                        self._posture_remote = (int(d["score"]), str(d.get("label", "")))
            except (IPCError, OSError, ValueError, TypeError):
                pass

    def _poll_local(self, s: Snapshot, mono: float):
        cur_cpu = parse_cpu_times(procfs.read_text("/proc/stat") or "")
        s.cpu = cpu_usage(self._prev_cpu, cur_cpu)
        self._prev_cpu = cur_cpu
        try:
            s.load = os.getloadavg()
        except OSError:
            pass
        cur, dt = procfs.snapshot(full=False), mono - self._prev_t
        pct = procfs.cpu_percent(self._prev_procs, cur, dt)
        self._prev_procs, self._prev_t = cur, mono
        s.top = sorted(((v, pid, cur[pid].comm) for pid, v in pct.items() if pid in cur and v > 0),
                       key=lambda x: -x[0])[:5]
        if self._force_deadlock or mono - self._last_dl >= DEADLOCK_EVERY_S:
            forced, self._force_deadlock = self._force_deadlock, False
            self._last_dl = mono
            s.deadlock, s.deadlock_at = deadlock.analyze(), time.time()
            if forced:
                n = len(s.deadlock["cycles"])
                self.set_message("deadlock check: " + ("no cycle in the wait-for graph" if not n
                                                       else f"{n} cycle(s) — see the DEADLOCK MONITOR panel"))
