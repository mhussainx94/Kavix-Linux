"""Read-only hardening audit with a posture score. Never changes the system."""
from __future__ import annotations

import glob
import os
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass

from kavix import procfs

BASELINE = "/usr/share/kavix/suid-baseline.txt"
SYSCTL_ROOT = "/proc/sys"

# (id, title, [(key, op, expected)], weight)   — grouped into 9 checks
SYSCTL_CHECKS = [
    ("K-AUD-001", "Kernel pointers hidden (kptr_restrict)", [("kernel.kptr_restrict", ">=", 1)], 2),
    ("K-AUD-002", "Kernel log restricted (dmesg_restrict)", [("kernel.dmesg_restrict", "==", 1)], 2),
    ("K-AUD-003", "Full ASLR (randomize_va_space)", [("kernel.randomize_va_space", "==", 2)], 3),
    ("K-AUD-004", "Unprivileged eBPF disabled", [("kernel.unprivileged_bpf_disabled", ">=", 1)], 2),
    ("K-AUD-005", "Symlink / hardlink protection", [("fs.protected_symlinks", "==", 1), ("fs.protected_hardlinks", "==", 1)], 2),
    ("K-AUD-006", "FIFO / regular-file protection in sticky dirs", [("fs.protected_fifos", ">=", 1), ("fs.protected_regular", ">=", 1)], 1),
    ("K-AUD-007", "No core dumps from setuid programs", [("fs.suid_dumpable", "==", 0)], 2),
    ("K-AUD-008", "TCP SYN-flood protection", [("net.ipv4.tcp_syncookies", "==", 1)], 1),
    ("K-AUD-009", "ICMP redirects ignored / not sent",
     [("net.ipv4.conf.all.accept_redirects", "==", 0), ("net.ipv4.conf.all.send_redirects", "==", 0),
      ("net.ipv6.conf.all.accept_redirects", "==", 0)], 1),
]


@dataclass
class Check:
    id: str
    title: str
    status: str      # PASS | WARN | FAIL | SKIP
    reason: str
    weight: int = 1

    def to_dict(self):
        return self.__dict__.copy()


def read_sysctl(key: str, root: str = SYSCTL_ROOT) -> int | None:
    txt = procfs.read_text(os.path.join(root, key.replace(".", "/")))
    try:
        return int(txt.split()[0]) if txt else None
    except (ValueError, IndexError):
        return None


def sysctl_checks(root: str = SYSCTL_ROOT) -> list[Check]:
    out = []
    for cid, title, conds, w in SYSCTL_CHECKS:
        bad, missing = [], []
        for key, op, exp in conds:
            v = read_sysctl(key, root)
            if v is None:
                missing.append(key)
            elif not (v >= exp if op == ">=" else v == exp):
                bad.append(f"{key}={v} (want {'≥' if op == '>=' else ''}{exp})")
        if missing and len(missing) == len(conds):
            out.append(Check(cid, title, "SKIP", "not available on this kernel", w))
        elif bad:
            out.append(Check(cid, title, "FAIL", "; ".join(bad), w))
        else:
            out.append(Check(cid, title, "PASS", "ok", w))
    return out


def suid_files(roots=("/usr", "/bin", "/sbin", "/opt", "/etc", "/var")) -> set[str]:
    found = set()
    for root in roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        dev = os.stat(root).st_dev
        for d, dirs, files in os.walk(root, onerror=lambda e: None):
            dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))
                       and _same_dev(os.path.join(d, x), dev)]
            for f in files:
                p = os.path.join(d, f)
                try:
                    m = os.lstat(p).st_mode
                except OSError:
                    continue
                if stat.S_ISREG(m) and m & (stat.S_ISUID | stat.S_ISGID):
                    found.add(p)
    return found


def _same_dev(p, dev):
    try:
        return os.lstat(p).st_dev == dev
    except OSError:
        return False


def check_suid(baseline_path: str = BASELINE) -> Check:
    if not os.path.exists(baseline_path):
        return Check("K-AUD-010", "No new SUID/SGID programs since install", "SKIP", "no baseline (run postinst)", 3)
    with open(baseline_path) as fh:
        base = {ln.strip() for ln in fh if ln.strip()}
    base |= {os.path.realpath(p) for p in base}
    new = sorted(p for p in suid_files() if p not in base and os.path.realpath(p) not in base)
    if new:
        return Check("K-AUD-010", "No new SUID/SGID programs since install", "FAIL", "new: " + ", ".join(new[:5]) +
                     (f" (+{len(new) - 5} more)" if len(new) > 5 else ""), 3)
    return Check("K-AUD-010", "No new SUID/SGID programs since install", "PASS", "matches baseline", 3)


def check_world_writable(roots=("/etc", "/usr", "/var", "/opt")) -> Check:
    bad = []
    for root in roots:
        for d, dirs, _ in os.walk(root, onerror=lambda e: None):
            dirs[:] = [x for x in dirs if not os.path.islink(os.path.join(d, x))]
            try:
                m = os.lstat(d).st_mode
            except OSError:
                continue
            if m & stat.S_IWOTH and not m & stat.S_ISVTX:
                bad.append(d)
    if bad:
        return Check("K-AUD-011", "World-writable dirs have the sticky bit", "FAIL", ", ".join(bad[:5]), 2)
    return Check("K-AUD-011", "World-writable dirs have the sticky bit", "PASS", "none found", 2)


def check_listening() -> Check:
    socks = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        socks += procfs.parse_net(procfs.read_text(f"/proc/net/{proto}") or "", proto)
    owners = procfs.socket_owners()
    wild = []
    for s in socks:
        if s["addr"] in ("0.0.0.0", "::"):
            pid = owners.get(s["inode"])
            p = procfs.read_proc(pid, full=False) if pid else None
            wild.append(f"{s['proto']}/{s['port']} ({p.comm if p else '?'})")
    if wild:
        return Check("K-AUD-012", "No services listening on all interfaces", "WARN", ", ".join(sorted(set(wild))[:8]), 2)
    return Check("K-AUD-012", "No services listening on all interfaces", "PASS", f"{len(socks)} local-only sockets", 2)


def check_kavix(status: dict | None) -> Check:
    if not status:
        return Check("K-AUD-013", "Kavix daemon + ClamAV healthy", "FAIL", "kavixd not running", 3)
    eng = status.get("engines", {})
    clamd = eng.get("clamd", {}).get("state", "missing")
    sig = status.get("signatures") or {}
    if clamd != "ready":
        return Check("K-AUD-013", "Kavix daemon + ClamAV healthy", "WARN", f"kavixd running, clamd {clamd}", 3)
    if sig and sig.get("age_days", 0) > 7:
        return Check("K-AUD-013", "Kavix daemon + ClamAV healthy", "WARN", f"signatures {sig['age_days']} days old", 3)
    return Check("K-AUD-013", "Kavix daemon + ClamAV healthy", "PASS", "kavixd + clamd ready", 3)


def check_firewall() -> Check:
    nft = shutil.which("nft")
    if os.geteuid() != 0:
        return Check("K-AUD-014", "Firewall rules loaded", "SKIP", "needs root", 2)
    if not nft:
        return Check("K-AUD-014", "Firewall rules loaded", "WARN", "nftables not installed", 2)
    try:
        out = subprocess.run([nft, "list", "ruleset"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return Check("K-AUD-014", "Firewall rules loaded", "SKIP", "nft failed", 2)
    if "chain" in out:
        return Check("K-AUD-014", "Firewall rules loaded", "PASS", "ruleset present", 2)
    return Check("K-AUD-014", "Firewall rules loaded", "WARN", "empty ruleset (no firewall)", 2)


def check_ssh() -> Check:
    conf = "/etc/ssh/sshd_config"
    if not os.path.exists(conf):
        return Check("K-AUD-015", "SSH root login disabled", "PASS", "sshd not installed", 1)
    text = (procfs.read_text(conf) or "") + "".join(procfs.read_text(f) or "" for f in glob.glob("/etc/ssh/sshd_config.d/*.conf"))
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0].lower() == "permitrootlogin" and parts[1].lower() == "yes":
            return Check("K-AUD-015", "SSH root login disabled", "FAIL", "PermitRootLogin yes", 1)
    return Check("K-AUD-015", "SSH root login disabled", "PASS", "not permitted", 1)


def score(checks: list[Check]) -> tuple[int, str]:
    evaluated = [c for c in checks if c.status != "SKIP"]
    total = sum(c.weight for c in evaluated) or 1
    got = sum(c.weight * (1 if c.status == "PASS" else 0.5 if c.status == "WARN" else 0) for c in evaluated)
    s = round(got / total * 100)
    return s, ("Fortified" if s >= 85 else "Hardened" if s >= 60 else "Exposed")


def run_all(status: dict | None) -> dict:
    t0 = time.time()
    checks = sysctl_checks() + [check_suid(), check_world_writable(), check_listening(), check_kavix(status),
                                check_firewall(), check_ssh()]
    s, label = score(checks)
    return {"score": s, "label": label, "checks": [c.to_dict() for c in checks], "seconds": round(time.time() - t0, 1)}
