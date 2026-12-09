"""Detection engines. Every engine scans an already-open file descriptor."""
from __future__ import annotations

import logging
from dataclasses import dataclass

log = logging.getLogger("kavix.engines")


@dataclass
class Verdict:
    engine: str
    status: str            # clean | infected | error
    signature: str | None = None
    error: str | None = None
    sha256: str | None = None


def build_engines(cfg: dict, only: str | None = None) -> list:
    from kavix.engines.clamd import ClamdEngine
    from kavix.engines.clamscan import ClamscanEngine
    from kavix.engines.hashsig import HashEngine

    ecfg = cfg["engines"]
    order = [only] if only and only != "auto" else ecfg["order"]
    engines = []
    clamd = None
    for name in order:
        if name == "hash":
            engines.append(HashEngine(ecfg["hash_db"]))
        elif name == "clamd":
            clamd = ClamdEngine(ecfg["clamd_conf"])
            engines.append(clamd)
        elif name == "clamscan":
            if only == "clamscan" or ecfg["clamscan_fallback"]:
                engines.append(ClamscanEngine(fallback_for=None if only == "clamscan" else clamd))
    return engines
