"""SHA-256 blocklist engine: instant, offline. File format: '<sha256>  <name>' per line, '#' comments."""
from __future__ import annotations

import hashlib
import os

from kavix.engines import Verdict

CHUNK = 1 << 20


def sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    off = 0
    while True:
        buf = os.pread(fd, CHUNK, off)   # pread: never depends on (or moves) the fd offset
        if not buf:
            return h.hexdigest()
        h.update(buf)                   # hashlib releases the GIL for large buffers
        off += len(buf)


def load_db(path: str) -> dict[str, str]:
    db = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts[0]) == 64:
                    db[parts[0].lower()] = parts[1].strip() if len(parts) > 1 else "Kavix.Hash.Match"
    except OSError:
        pass
    return db


class HashEngine:
    name = "hash"

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.db = load_db(db_path)

    def available(self) -> bool:
        return True

    def health(self) -> dict:
        return {"state": "ready", "signatures": len(self.db)}

    def scan_fd(self, fd: int, display_path: str = "") -> Verdict:
        try:
            digest = sha256_fd(fd)
        except OSError as e:
            return Verdict(self.name, "error", error=str(e))
        sig = self.db.get(digest)
        return Verdict(self.name, "infected" if sig else "clean", signature=sig, sha256=digest)
