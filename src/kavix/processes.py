"""Process analysis: tree, suspicious-process indicators, and guarded termination via pidfd."""
from __future__ import annotations

import os
import signal
import time
from collections import Counter, defaultdict
from dataclasses import dataclass

from kavix import procfs

TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
RULES = {
    "K-PROC-001": ("high", "executable deleted while still running"),
    "K-PROC-002": ("medium", "running from a temporary / world-writable directory"),
    "K-PROC-003": ("high", "name disguised as a kernel thread"),
    "K-PROC-004": ("medium", "sustained high CPU (possible cryptominer)"),
    "K-PROC-005": ("low", "parent has several zombie children"),
}


@dataclass
class Finding:
    rule: str
    severity: str
    pid: int
    starttime: int
    comm: str
    message: str
    exe: str | None = None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def looks_like_kernel_thread_name(p: procfs.Proc) -> bool:
    cmd = " ".join(p.cmdline).strip()
    return bool(cmd) and cmd.startswith("[") and cmd.endswith("]")


DEFAULT_ZOMBIE_IGNORE = ("systemd", "(generators)")


def zombie_parents(snap: dict[int, procfs.Proc], threshold: int = 3,
                   ignore: tuple = DEFAULT_ZOMBIE_IGNORE) -> dict[tuple[int, int], int]:
    """(pid, starttime) of every parent with >= threshold zombie children -> zombie count.
    PID 1 (init reaps orphans in bursts), kernel threads and parents whose command name (comm) is in
    `ignore` (systemd reapers such as `systemd --user` and "(generators)") are never reported."""
    zombies = Counter(p.ppid for p in snap.values() if p.state == "Z")
    out = {}
    for ppid, n in zombies.items():
        par = snap.get(ppid)
        if (n >= threshold and ppid > 1 and par is not None and not par.is_kernel_thread
                and par.comm not in ignore):
            out[(ppid, par.starttime)] = n
    return out


def indicators(snap: dict[int, procfs.Proc], cpu_hist: dict[int, list[float]] | None,
               cpu_percent: float = 80, cpu_samples: int = 3, zombie_threshold: int = 3,
               cpu_allowlist: tuple = (), prev_zombie_parents: set | None = None,
               zombie_ignore: tuple = DEFAULT_ZOMBIE_IGNORE) -> list[Finding]:
    """One-sample indicators. If `prev_zombie_parents` is given (daemon), K-PROC-005 additionally requires the
    parent to have been over the threshold in the previous sample too (2 consecutive samples)."""
    out = []
    zparents = zombie_parents(snap, zombie_threshold, tuple(zombie_ignore))
    for p in snap.values():
        if p.is_kernel_thread:
            continue
        def add(rule, detail=""):
            sev, text = RULES[rule]
            out.append(Finding(rule, sev, p.pid, p.starttime, p.comm, text + (f" — {detail}" if detail else ""), p.exe))
        if p.exe_deleted:
            add("K-PROC-001", p.exe or "")
        if p.exe and p.exe.startswith(TEMP_DIRS):
            add("K-PROC-002", p.exe)
        if looks_like_kernel_thread_name(p):
            add("K-PROC-003", f"cmdline {' '.join(p.cmdline)!r}, real binary {p.exe or '?'}")
        if cpu_hist is not None and p.exe not in cpu_allowlist:
            hist = cpu_hist.get(p.pid, [])
            if len(hist) >= cpu_samples and all(x >= cpu_percent for x in hist[-cpu_samples:]):
                add("K-PROC-004", f"{hist[-1]:.0f}% CPU")
        zkey = (p.pid, p.starttime)
        if zkey in zparents and (prev_zombie_parents is None or zkey in prev_zombie_parents):
            add("K-PROC-005", f"{zparents[zkey]} zombie children")
    return out


def children_map(snap: dict[int, procfs.Proc]) -> dict[int, list[int]]:
    ch = defaultdict(list)
    for p in snap.values():
        ch[p.ppid].append(p.pid)
    for v in ch.values():
        v.sort()
    return ch


def render_tree(snap: dict[int, procfs.Proc], label) -> list[str]:
    ch = children_map(snap)
    roots = sorted(pid for pid, p in snap.items() if p.ppid not in snap)
    lines = []

    def rec(pid, prefix, last, top):
        branch = "" if top else ("└─ " if last else "├─ ")
        lines.append(prefix + branch + label(snap[pid]))
        kids = ch.get(pid, [])
        for i, k in enumerate(kids):
            rec(k, prefix + ("" if top else ("   " if last else "│  ")), i == len(kids) - 1, False)

    for r in roots:
        rec(r, "", True, True)
    return lines


def ancestors(pid: int) -> list[int]:
    out, seen = [], set()
    while pid > 0 and pid not in seen:
        seen.add(pid)
        p = procfs.read_proc(pid, full=False)
        if not p:
            break
        out.append(pid)
        pid = p.ppid
    return out


def is_kavixd(p: procfs.Proc) -> bool:
    return p.comm == "kavixd" or any(os.path.basename(a) == "kavixd" for a in p.cmdline[:3])


def refuse_reason(pid: int) -> str | None:
    if pid <= 1:
        return "PID 1 (init / systemd) is protected"
    p = procfs.read_proc(pid)
    if not p:
        return "no such process"
    if p.is_kernel_thread:
        return "kernel threads cannot be terminated from user space"
    if is_kavixd(p):
        return "refusing to terminate the Kavix daemon itself (use systemctl)"
    if pid in ancestors(os.getpid()):
        return "that is this command or one of its parents (your shell / terminal)"
    return None


def signal_process(pid: int, starttime: int, sig: int):
    """Race-free signal: hold a pidfd, then check it is still the same process we confirmed."""
    fd = os.pidfd_open(pid)
    try:
        p = procfs.read_proc(pid, full=False)
        if not p or p.starttime != starttime:
            raise ProcessLookupError("PID was reused by another process")
        signal.pidfd_send_signal(fd, sig)
    finally:
        os.close(fd)


def wait_gone(pid: int, starttime: int, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        p = procfs.read_proc(pid, full=False)
        if not p or p.starttime != starttime or p.state in ("Z", "X"):
            return True
        time.sleep(0.1)
    return False
