"""ClamAV daemon engine.

Primary: file-descriptor passing (FILDES + SCM_RIGHTS). We open the file; clamd receives the already-open
descriptor and never needs permission to read the path.
Fallback: INSTREAM. kavixd runs in its own systemd mount namespace (ProtectSystem/ProtectHome), so an fd it
passes has a path clamd's AppArmor profile cannot resolve ("disconnected path") and clamd refuses it. When
FILDES returns an error we stream the bytes instead, read with pread from the same fd.
"""
from __future__ import annotations

import os
import socket
import struct
import time

from kavix.engines import Verdict

DEFAULT_SOCKET = "/var/run/clamav/clamd.ctl"
DEFAULT_STREAM_MAX = 25 * 1024 * 1024        # clamd's built-in StreamMaxLength
CHUNK = 64 * 1024


def _conf_value(conf_path: str, key: str) -> str | None:
    try:
        with open(conf_path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == key:
                    return parts[1]
    except OSError:
        pass
    return None


def socket_path(conf_path: str) -> str:
    return _conf_value(conf_path, "LocalSocket") or DEFAULT_SOCKET


def parse_size(text: str | None, default: int = DEFAULT_STREAM_MAX) -> int:
    """clamd.conf size syntax: '100M', '512K', '1G' or plain bytes."""
    if not text:
        return default
    mult = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}.get(text[-1].upper(), 1)
    try:
        return int(text[:-1] if mult != 1 else text) * mult
    except ValueError:
        return default


def stream_max_length(conf_path: str) -> int:
    return parse_size(_conf_value(conf_path, "StreamMaxLength"))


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
        self.stream_max = stream_max_length(conf_path)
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
        v = self._scan_fildes(fd)
        if v.status == "error":
            first = v.error
            v = self._scan_instream(fd)
            if v.status == "error":
                v.error = f"FILDES: {first}; INSTREAM: {v.error}"
        return v

    def _verdict(self, reply: str) -> Verdict:
        status, detail = parse_reply(reply)
        if status == "infected":
            return Verdict(self.name, "infected", signature=detail)
        if status == "error":
            return Verdict(self.name, "error", error=detail)
        return Verdict(self.name, "clean")

    def _scan_fildes(self, fd: int) -> Verdict:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect(self.path)
                s.settimeout(self.timeout)
                s.sendall(b"zFILDES\0")
                socket.send_fds(s, [b"\0"], [fd])
                reply = _recv_until_nul(s)
        except OSError as e:
            self._health = None
            return Verdict(self.name, "error", error=f"clamd: {e.strerror or e}")
        return self._verdict(reply)

    def _scan_instream(self, fd: int) -> Verdict:
        try:
            size = os.fstat(fd).st_size
            if size > self.stream_max:
                return Verdict(self.name, "error", error=f"too large for INSTREAM ({size} > {self.stream_max} bytes)")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect(self.path)
                s.settimeout(self.timeout)
                s.sendall(b"zINSTREAM\0")
                off = 0
                while True:
                    data = os.pread(fd, CHUNK, off)
                    if not data:
                        break
                    off += len(data)
                    if off > self.stream_max:      # file grew while we read it
                        return Verdict(self.name, "error", error="too large for INSTREAM")
                    s.sendall(struct.pack("!I", len(data)) + data)
                s.sendall(b"\0\0\0\0")
                reply = _recv_until_nul(s)
        except OSError as e:
            self._health = None
            return Verdict(self.name, "error", error=f"clamd INSTREAM: {e.strerror or e}")
        return self._verdict(reply)


def _recv_until_nul(s: socket.socket) -> str:
    buf = b""
    while not buf.endswith(b"\0"):
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.decode(errors="replace")
