"""Threaded file scanner: walker thread -> bounded queue (producer-consumer) -> N worker threads."""
from __future__ import annotations

import errno
import fcntl
import os
import queue
import stat
import threading
import time
from dataclasses import asdict, dataclass, field

SKIP_ROOTS = ("/proc", "/sys", "/dev", "/run")
EICAR_PARTS = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STAND", "ARD-ANTIVIRUS-TEST-FILE!$H+H*")


def eicar_bytes() -> bytes:
    """The harmless industry-standard AV test string, joined at runtime so no source file contains it."""
    return "".join(EICAR_PARTS).encode()


class Skip(Exception):
    pass


@dataclass
class ScanResult:
    path: str
    status: str                      # clean | infected | error | skipped
    detections: list[dict] = field(default_factory=list)
    sha256: str | None = None
    size: int | None = None
    duration_ms: float = 0.0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def safe_open(path: str, max_bytes: int | None = None, follow: bool = False) -> tuple[int, int]:
    """Open read-only without following symlinks; refuse anything that is not a regular file."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise Skip("symlink")
        if e.errno in (errno.EACCES, errno.EPERM):
            raise Skip("permission denied")
        if e.errno == errno.ENOENT:
            raise Skip("vanished")
        raise Skip(e.strerror or str(e))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise Skip("not a regular file")
    if max_bytes and st.st_size > max_bytes:
        os.close(fd)
        raise Skip("too large")
    fl = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)
    return fd, st.st_size


def scan_fd(engines: list, fd: int, path: str, size: int | None = None) -> ScanResult:
    t0 = time.perf_counter()
    res = ScanResult(path, "clean", size=size)
    verdicts = 0
    for eng in engines:
        if eng.name == "clamd" and not eng.available():
            res.errors.append("clamd unavailable")
            continue
        if eng.name == "clamscan" and not eng.active():
            continue
        v = eng.scan_fd(fd, path)
        if v.sha256:
            res.sha256 = v.sha256
        if v.status == "error":
            res.errors.append(f"{v.engine}: {v.error}")
            continue
        verdicts += 1
        if v.status == "infected":
            res.detections.append({"engine": v.engine, "signature": v.signature})
    if res.detections:
        res.status = "infected"
    elif verdicts == 0:
        res.status = "error"
    res.duration_ms = (time.perf_counter() - t0) * 1000
    return res


def scan_path(engines: list, path: str, max_bytes: int | None = None, follow: bool = False) -> ScanResult:
    try:
        fd, size = safe_open(path, max_bytes, follow)
    except Skip as s:
        return ScanResult(path, "skipped", errors=[str(s)])
    try:
        return scan_fd(engines, fd, path, size)
    finally:
        os.close(fd)


def walk(paths: list[str], stop: threading.Event, cross_fs: bool = False):
    """Iterative walk: never follows symlinks, stays on the starting filesystem, skips pseudo-filesystems."""
    for root in paths:
        root = os.path.abspath(root)
        try:
            st = os.lstat(root)
        except OSError:
            yield root
            continue
        if not stat.S_ISDIR(st.st_mode):
            yield root
            continue
        dev = st.st_dev
        stack = [root]
        while stack and not stop.is_set():
            d = stack.pop()
            if d != root and d.startswith(SKIP_ROOTS) and any(d == s or d.startswith(s + "/") for s in SKIP_ROOTS):
                continue
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if cross_fs or e.stat(follow_symlinks=False).st_dev == dev:
                                stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            yield e.path
                    except OSError:
                        continue


class Scanner:
    """Bounded-buffer producer-consumer: 1 walker (producer) -> Queue(maxsize) -> N workers (consumers)."""

    def __init__(self, engines: list, threads: int = 4, max_bytes: int | None = None, queue_size: int = 256):
        self.engines = engines
        self.threads = max(1, threads)
        self.max_bytes = max_bytes
        self.jobs: queue.Queue = queue.Queue(maxsize=queue_size)
        self.results: queue.Queue = queue.Queue()
        self.stop = threading.Event()

    def _walker(self, paths, cross_fs):
        try:
            for p in walk(paths, self.stop, cross_fs):
                while not self.stop.is_set():
                    try:
                        self.jobs.put(p, timeout=0.5)
                        break
                    except queue.Full:
                        continue
        finally:
            for _ in range(self.threads):
                while True:
                    try:
                        self.jobs.put(None, timeout=0.5)
                        break
                    except queue.Full:
                        if self.stop.is_set():
                            break

    def _worker(self):
        while True:
            try:
                p = self.jobs.get(timeout=0.5)
            except queue.Empty:
                if self.stop.is_set():
                    return
                continue
            if p is None:
                return
            if self.stop.is_set():
                continue
            self.results.put(scan_path(self.engines, p, self.max_bytes))

    def run(self, paths: list[str], cross_fs: bool = False, on_result=None) -> list[ScanResult]:
        workers = [threading.Thread(target=self._worker, name=f"kx-scan-{i + 1}", daemon=True)
                   for i in range(self.threads)]
        walker = threading.Thread(target=self._walker, args=(paths, cross_fs), name="kx-walk", daemon=True)
        walker.start()
        for w in workers:
            w.start()
        out = []
        try:
            while any(w.is_alive() for w in workers) or not self.results.empty():
                try:
                    r = self.results.get(timeout=0.2)
                except queue.Empty:
                    continue
                out.append(r)
                if on_result:
                    on_result(r)
        except KeyboardInterrupt:
            self.stop.set()
            raise
        return out
