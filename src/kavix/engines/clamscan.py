"""Slow fallback: run clamscan (reloads the whole signature DB every call). Used only if clamd is unavailable."""
from __future__ import annotations

import logging
import shutil
import subprocess

from kavix.engines import Verdict

log = logging.getLogger("kavix.engines")
_warned = False


class ClamscanEngine:
    name = "clamscan"

    def __init__(self, fallback_for=None):
        self.fallback_for = fallback_for   # skip when this engine (clamd) is healthy
        self.binary = shutil.which("clamscan")

    def available(self) -> bool:
        return bool(self.binary)

    def health(self) -> dict:
        return {"state": "ready" if self.binary else "unavailable"}

    def active(self) -> bool:
        if not self.binary:
            return False
        return self.fallback_for is None or not self.fallback_for.available()

    def scan_fd(self, fd: int, display_path: str = "") -> Verdict:
        global _warned
        if not self.binary:
            return Verdict(self.name, "error", error="clamscan not installed")
        if not _warned:
            log.warning("using clamscan fallback (slow: reloads signatures for every call)")
            _warned = True
        try:
            r = subprocess.run([self.binary, "--no-summary", "--stdout", "--", f"/dev/fd/{fd}"],
                               pass_fds=(fd,), capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as e:
            return Verdict(self.name, "error", error=str(e))
        if r.returncode == 1:
            sig = next((ln.rsplit(": ", 1)[-1][: -len(" FOUND")] for ln in r.stdout.splitlines()
                        if ln.endswith(" FOUND")), "unknown")
            return Verdict(self.name, "infected", signature=sig)
        if r.returncode == 0:
            return Verdict(self.name, "clean")
        return Verdict(self.name, "error", error=(r.stderr or r.stdout).strip()[:200])
