"""Event model and the SQLite event store (only the daemon's db-writer thread writes)."""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
SCHEMA_VERSION = "1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  rule TEXT, source TEXT NOT NULL, actor_uid INTEGER, pid INTEGER,
  target TEXT, sha256 TEXT, summary TEXT NOT NULL, details TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_sev ON events(severity);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def now_iso() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}Z"


@dataclass
class Event:
    type: str
    severity: str
    summary: str
    source: str
    rule: str | None = None
    actor_uid: int | None = None
    pid: int | None = None
    target: str | None = None
    sha256: str | None = None
    details: dict = field(default_factory=dict)
    ts: str = field(default_factory=now_iso)
    id: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        keys = cls.__dataclass_fields__.keys()
        return cls(**{k: v for k, v in d.items() if k in keys})


class EventStore:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, timeout=5, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
        self.db.commit()

    def insert(self, ev: Event) -> int:
        cur = self.db.execute(
            "INSERT INTO events (ts,type,severity,rule,source,actor_uid,pid,target,sha256,summary,details) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (ev.ts, ev.type, ev.severity, ev.rule, ev.source, ev.actor_uid, ev.pid, ev.target, ev.sha256,
             ev.summary, json.dumps(ev.details, default=str)))
        self.db.commit()
        ev.id = cur.lastrowid
        return ev.id

    def _row(self, r) -> dict:
        d = dict(r)
        d["details"] = json.loads(d["details"]) if d.get("details") else {}
        return d

    def query(self, limit: int = 20, min_severity: str = "info", since_id: int = 0, type: str | None = None) -> list[dict]:
        sevs = SEVERITIES[sev_rank(min_severity):]
        sql = f"SELECT * FROM events WHERE id > ? AND severity IN ({','.join('?' * len(sevs))})"
        args: list = [since_id, *sevs]
        if type:
            sql += " AND type = ?"
            args.append(type)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        return [self._row(r) for r in self.db.execute(sql, args)][::-1]

    def get(self, event_id: int) -> dict | None:
        r = self.db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        return self._row(r) if r else None

    def counts_since(self, iso_ts: str) -> dict:
        rows = self.db.execute("SELECT severity, COUNT(*) FROM events WHERE ts >= ? GROUP BY severity", (iso_ts,))
        return {s: n for s, n in rows}

    def purge_older_than(self, days: int) -> int:
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - days * 86400))
        cur = self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        self.db.commit()
        return cur.rowcount

    def close(self):
        self.db.close()
