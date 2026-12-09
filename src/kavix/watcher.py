"""inotify through ctypes: the kernel tells us when a file finishes being written in a watched folder."""
from __future__ import annotations

import ctypes
import glob
import logging
import os
import select
import struct
import time

log = logging.getLogger("kavix.watcher")

IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000
IN_NONBLOCK = os.O_NONBLOCK
IN_CLOEXEC = os.O_CLOEXEC
EVENT_HDR = struct.Struct("iIII")   # struct inotify_event { int wd; uint32 mask, cookie, len; char name[]; }

_libc = ctypes.CDLL(None, use_errno=True)
_libc.inotify_init1.argtypes = [ctypes.c_int]
_libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]


def unpack_events(buf: bytes) -> list[tuple[int, int, int, str]]:
    out, off = [], 0
    while off + EVENT_HDR.size <= len(buf):
        wd, mask, cookie, length = EVENT_HDR.unpack_from(buf, off)
        off += EVENT_HDR.size
        name = buf[off:off + length].split(b"\0", 1)[0].decode(errors="replace")
        off += length
        out.append((wd, mask, cookie, name))
    return out


class Inotify:
    def __init__(self):
        self.fd = _libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))

    def add_watch(self, path: str, mask: int) -> int:
        wd = _libc.inotify_add_watch(self.fd, os.fsencode(path), mask)
        if wd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), path)
        return wd

    def read(self, timeout: float = 1.0) -> list[tuple[int, int, int, str]]:
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            return unpack_events(os.read(self.fd, 64 * 1024))
        except BlockingIOError:
            return []

    def close(self):
        os.close(self.fd)


class Watcher:
    """Watches configured globs (non-recursive). Calls on_file(path) once a file is complete."""

    def __init__(self, patterns: list[str], ignore_suffixes: list[str], max_bytes: int, on_file):
        self.patterns = patterns
        self.ignore = tuple(ignore_suffixes)
        self.max_bytes = max_bytes
        self.on_file = on_file
        self.ino = Inotify()
        self.wds: dict[int, str] = {}
        self.recent: dict[str, float] = {}
        self.last_refresh = 0.0

    def refresh(self):
        watched = set(self.wds.values())
        for pat in self.patterns:
            for d in glob.glob(pat):
                if d in watched or not os.path.isdir(d):
                    continue
                try:
                    self.wds[self.ino.add_watch(d, IN_CLOSE_WRITE | IN_MOVED_TO)] = d
                    log.info("watching %s", d)
                except OSError as e:
                    log.warning("cannot watch %s: %s", d, e.strerror)
        self.last_refresh = time.monotonic()

    def set_patterns(self, patterns: list[str]):
        self.patterns = patterns
        self.refresh()

    @property
    def dirs(self) -> list[str]:
        return sorted(self.wds.values())

    def poll(self, timeout: float = 1.0):
        if time.monotonic() - self.last_refresh > 30:
            self.refresh()
        for wd, mask, _cookie, name in self.ino.read(timeout):
            if mask & IN_Q_OVERFLOW:
                log.warning("inotify queue overflow: some events were lost")
                continue
            if mask & IN_IGNORED:
                self.wds.pop(wd, None)
                continue
            if mask & IN_ISDIR or not name or name.endswith(self.ignore):
                continue
            d = self.wds.get(wd)
            if not d:
                continue
            path = os.path.join(d, name)
            now = time.monotonic()
            if now - self.recent.get(path, 0) < 2.0:
                continue
            self.recent[path] = now
            if len(self.recent) > 4096:
                self.recent = {p: t for p, t in self.recent.items() if now - t < 10}
            self.on_file(path)

    def close(self):
        self.ino.close()
