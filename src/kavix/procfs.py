"""Read the kernel's process table straight from /proc (no psutil).

Every function tolerates processes vanishing mid-read (/proc is racy).
"""
from __future__ import annotations

import os
import pwd
import re
from dataclasses import dataclass, field

CLK_TCK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
PF_KTHREAD = 0x00200000
POLICY_NAMES = {0: "OTHER", 1: "FIFO", 2: "RR", 3: "BATCH", 5: "IDLE", 6: "DEADLINE"}
STATE_NAMES = {"R": "running", "S": "sleeping", "D": "uninterruptible (disk) sleep", "Z": "zombie",
               "T": "stopped", "t": "traced", "I": "idle kernel thread", "X": "dead", "W": "paging", "P": "parked"}
_GONE = (FileNotFoundError, ProcessLookupError, PermissionError, NotADirectoryError)


def read_text(path: str) -> str | None:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except (OSError,):
        return None


def parse_stat(text: str) -> dict:
    """Parse /proc/PID/stat. The command name may contain spaces and ')' so split at the LAST ')'."""
    lp, rp = text.index("("), text.rfind(")")
    pid = int(text[:lp].strip())
    comm = text[lp + 1:rp]
    f = text[rp + 2:].split()
    # f[0] is field 3 (state); field N lives at f[N-3]
    g = lambda n: int(f[n - 3]) if len(f) > n - 3 else 0
    return {
        "pid": pid, "comm": comm, "state": f[0], "ppid": g(4), "pgrp": g(5), "session": g(6),
        "tty_nr": g(7), "flags": g(9), "utime": g(14), "stime": g(15), "priority": g(18),
        "nice": g(19), "num_threads": g(20), "starttime": g(22), "vsize": g(23), "rss": g(24),
        "processor": g(39), "rt_priority": g(40), "policy": g(41),
    }


def parse_status(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


@dataclass
class Proc:
    pid: int
    comm: str
    state: str
    ppid: int
    utime: int
    stime: int
    priority: int
    nice: int
    num_threads: int
    starttime: int
    vsize: int
    rss: int
    processor: int
    rt_priority: int
    policy: int
    flags: int
    uid: int = -1
    cmdline: list[str] = field(default_factory=list)
    exe: str | None = None
    exe_deleted: bool = False

    @property
    def is_kernel_thread(self) -> bool:
        return bool(self.flags & PF_KTHREAD) or self.pid == 2 or self.ppid == 2

    @property
    def cpu_ticks(self) -> int:
        return self.utime + self.stime

    @property
    def cmd(self) -> str:
        return " ".join(self.cmdline) if self.cmdline else f"[{self.comm}]"

    @property
    def user(self) -> str:
        return username(self.uid)

    @property
    def rss_bytes(self) -> int:
        return self.rss * PAGE


_users: dict[int, str] = {}


def username(uid: int) -> str:
    if uid < 0:
        return "?"
    if uid not in _users:
        try:
            _users[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _users[uid] = str(uid)
    return _users[uid]


def read_exe(pid: int) -> tuple[str | None, bool]:
    try:
        target = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None, False
    if target.endswith(" (deleted)"):
        return target[: -len(" (deleted)")], True
    return target, False


def read_cmdline(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
    except OSError:
        return []
    return [p.decode(errors="replace") for p in raw.split(b"\0") if p]


def read_proc(pid: int, full: bool = True) -> Proc | None:
    text = read_text(f"/proc/{pid}/stat")
    if not text:
        return None
    try:
        s = parse_stat(text)
    except (ValueError, IndexError):
        return None
    s.pop("pgrp"), s.pop("session"), s.pop("tty_nr")
    p = Proc(**s)
    try:
        p.uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None
    if full:
        p.cmdline = read_cmdline(pid)
        p.exe, p.exe_deleted = read_exe(pid)
    return p


def list_pids() -> list[int]:
    return sorted(int(d) for d in os.listdir("/proc") if d.isdigit())


def snapshot(full: bool = True) -> dict[int, Proc]:
    out = {}
    for pid in list_pids():
        p = read_proc(pid, full)
        if p:
            out[pid] = p
    return out


def read_status(pid: int, tid: int | None = None) -> dict:
    path = f"/proc/{pid}/task/{tid}/status" if tid else f"/proc/{pid}/status"
    text = read_text(path)
    return parse_status(text) if text else {}


def list_tasks(pid: int) -> list[dict]:
    """Threads (tasks) of a process: each is a schedulable entity with its own TID."""
    out = []
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task"))
    except OSError:
        return out
    for tid in tids:
        text = read_text(f"/proc/{pid}/task/{tid}/stat")
        if not text:
            continue
        s = parse_stat(text)
        st = read_status(pid, tid)
        try:
            pol = POLICY_NAMES.get(os.sched_getscheduler(tid), "?")
        except OSError:
            pol = POLICY_NAMES.get(s["policy"], "?")
        out.append({"tid": tid, "comm": s["comm"], "state": s["state"], "policy": pol, "nice": s["nice"],
                    "cpu_s": (s["utime"] + s["stime"]) / CLK_TCK, "processor": s["processor"],
                    "vol": int(st.get("voluntary_ctxt_switches", 0)),
                    "nonvol": int(st.get("nonvoluntary_ctxt_switches", 0))})
    return out


def fd_count(pid: int) -> int | None:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def boot_time() -> float:
    for line in (read_text("/proc/stat") or "").splitlines():
        if line.startswith("btime"):
            return float(line.split()[1])
    return 0.0


def proc_start_epoch(p: Proc) -> float:
    return boot_time() + p.starttime / CLK_TCK


def uptime() -> float:
    return float((read_text("/proc/uptime") or "0").split()[0])


def cpu_percent(prev: dict[int, Proc], cur: dict[int, Proc], elapsed: float) -> dict[int, float]:
    """CPU% of one CPU between two snapshots (same pid AND same start time, to avoid PID reuse)."""
    out = {}
    if elapsed <= 0:
        return out
    for pid, p in cur.items():
        q = prev.get(pid)
        if q and q.starttime == p.starttime:
            out[pid] = max(0.0, (p.cpu_ticks - q.cpu_ticks) / CLK_TCK / elapsed * 100)
    return out


# ---------------------------------------------------------------- /proc/locks
_LOCK_RE = re.compile(
    r"^\s*(?P<ord>\d+):\s+(?P<arrow>(?:->\s*)*)(?P<type>\S+)\s+(?P<adv>\S+)\s+(?P<mode>\S+)\s+"
    r"(?P<pid>-?\d+)\s+(?P<maj>[0-9a-fA-F]+):(?P<min>[0-9a-fA-F]+):(?P<ino>\d+)\s+(?P<start>\S+)\s+(?P<end>\S+)")


@dataclass
class Lock:
    ordinal: int
    blocked: bool
    type: str
    mode: str
    pid: int
    dev: str
    inode: int

    @property
    def file_id(self) -> tuple[str, int]:
        return (self.dev, self.inode)


def parse_locks(text: str) -> list[Lock]:
    out = []
    for line in text.splitlines():
        m = _LOCK_RE.match(line)
        if not m:
            continue
        out.append(Lock(int(m["ord"]), bool(m["arrow"].strip()), m["type"], m["mode"], int(m["pid"]),
                        f"{int(m['maj'], 16)}:{int(m['min'], 16)}", int(m["ino"])))
    return out


# ---------------------------------------------------------------- /proc/net
_TCP_STATES = {"0A": "LISTEN"}


def parse_net(text: str, proto: str) -> list[dict]:
    """Listening sockets from /proc/net/{tcp,tcp6,udp,udp6}."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        local, state, inode = f[1], f[3], int(f[9])
        if proto.startswith("tcp") and state != "0A":
            continue
        if proto.startswith("udp") and state != "07":
            continue
        addr_hex, port_hex = local.split(":")
        port = int(port_hex, 16)
        if len(addr_hex) == 8:
            addr = ".".join(str(b) for b in bytes.fromhex(addr_hex)[::-1])
        else:
            words = [addr_hex[i:i + 8] for i in range(0, 32, 8)]
            raw = b"".join(bytes.fromhex(w)[::-1] for w in words)
            addr = ":".join(raw[i:i + 2].hex() for i in range(0, 16, 2))
            addr = "::" if set(raw) == {0} else addr
        out.append({"proto": proto, "addr": addr, "port": port, "inode": inode})
    return out


def socket_owners() -> dict[int, int]:
    """Map socket inode -> pid by scanning /proc/*/fd (complete only as root)."""
    owners = {}
    for pid in list_pids():
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                try:
                    t = os.readlink(f"/proc/{pid}/fd/{fd}")
                except OSError:
                    continue
                if t.startswith("socket:["):
                    owners.setdefault(int(t[8:-1]), pid)
        except OSError:
            continue
    return owners
