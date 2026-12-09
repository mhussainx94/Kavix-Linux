"""ClamAV daemon engine using file-descriptor passing (SCM_RIGHTS).

We open the file; clamd receives the already-open descriptor and never needs permission to read the path.
"""
from __future__ import annotations

import os
import socket
import time

from kavix.engines import Verdict

DEFAULT_SOCKET = "/var/run/clamav/clamd.ctl"


def socket_path(conf_path: str) -> str:
    try:
        with open(conf_path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "LocalSocket":
                    return parts[1]
    except OSError:
        pass
    return DEFAULT_SOCKET


def parse_reply(reply: str) -> tuple[str, str | None]:
    """'1: Eicar-Test-Signature FOUND' -> ('infected', name); '1: OK' -> ('clean', None)."""
    r = reply.strip("\0\r\n ")
    if r.endswith(" FOUND"):
        body = r[: -len(" FOUND")]
        return "infected", body.rsplit(": ", 1)[-1]
    if r.endswith(" ERROR"):
        return "error", r[: -len(" ERROR")].rsplit(": ", 1)[-1]
    if r.endswith(": OK") or r == "OK":
        return "clean", None
    return "error", r or "empty reply"


class ClamdEngine:
    name = "clamd"

    def __init__(self, conf_path: str, timeout: float = 60.0):
        self.path = socket_path(conf_path)
        self.timeout = timeout
        self._health: tuple[float, dict] | None = None

    def _cmd(self, cmd: bytes, timeout: float = 2.0) -> str:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(self.path)
            s.sendall(cmd)
            return _recv_until_nul(s)

    def health(self, max_age: float = 5.0) -> dict:
        if self._health and time.monotonic() - self._health[0] < max_age:
            return self._health[1]
        try:
            pong = self._cmd(b"zPING\0", 1.0)
            ver = self._cmd(b"zVERSION\0", 1.0) if pong.strip("\0\n ") == "PONG" else ""
            h = {"state": "ready", "version": ver.strip("\0\n ")}
        except OSError as e:
            h = {"state": "unavailable", "error": e.strerror or str(e), "socket": self.path}
        self._health = (time.monotonic(), h)
        return h

    def available(self) -> bool:
        return self.health()["state"] == "ready"

    def scan_fd(self, fd: int, display_path: str = "") -> Verdict:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect(self.path)
                s.settimeout(self.timeout)
                s.sendall(b"zFILDES\0")
                socket.send_fds(s, [b"\0"], [fd])
                status, detail = parse_reply(_recv_until_nul(s))
        except OSError as e:
            self._health = None
            return Verdict(self.name, "error", error=f"clamd: {e.strerror or e}")
        if status == "infected":
            return Verdict(self.name, "infected", signature=detail)
        if status == "error":
            return Verdict(self.name, "error", error=detail)
        return Verdict(self.name, "clean")


def _recv_until_nul(s: socket.socket) -> str:
    buf = b""
    while not buf.endswith(b"\0"):
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode(errors="replace")
