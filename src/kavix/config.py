"""Configuration: built-in defaults overlaid with /etc/kavix/kavix.toml (TOML, read with tomllib)."""
from __future__ import annotations

import copy
import logging
import os
import tomllib

log = logging.getLogger("kavix.config")

DEFAULT_PATH = "/etc/kavix/kavix.toml"

DEFAULTS: dict = {
    "daemon": {
        "socket": "/run/kavix/kavixd.sock",
        "database": "/var/lib/kavix/events.db",
        "retention_days": 30,
        "scan_workers": 4,
    },
    "engines": {
        "order": ["hash", "clamd", "clamscan"],
        "clamd_conf": "/etc/clamav/clamd.conf",
        "clamscan_fallback": True,
        "hash_db": "/usr/share/kavix/signatures/sha256.txt",
    },
    "watcher": {
        "enabled": True,
        "dirs": ["/tmp", "/var/tmp", "/dev/shm", "/home/*/Downloads"],
        "ignore_suffixes": [".part", ".crdownload", ".tmp"],
        "max_bytes": 104857600,
    },
    "sentinel": {
        "enabled": True,
        "interval_seconds": 5,
        "cpu_percent": 80,
        "cpu_samples": 3,
        "zombie_threshold": 3,
        "zombie_ignore": ["systemd", "(generators)"],
        "cpu_allowlist": ["/usr/sbin/clamd", "/usr/bin/freshclam", "/usr/lib/xorg/Xorg"],
    },
    "deadlock": {"enabled": True, "interval_seconds": 10},
    "quarantine": {"vault": "/var/lib/kavix-quarantine"},
    "notify": {"min_severity": "medium"},
}

_RANGES = {
    ("daemon", "retention_days"): (1, 3650),
    ("daemon", "scan_workers"): (1, 64),
    ("watcher", "max_bytes"): (1, 8 << 30),
    ("sentinel", "interval_seconds"): (1, 3600),
    ("sentinel", "cpu_percent"): (1, 100),
    ("sentinel", "cpu_samples"): (1, 100),
    ("sentinel", "zombie_threshold"): (1, 10000),
    ("deadlock", "interval_seconds"): (1, 3600),
}
SEVERITIES = ("info", "low", "medium", "high", "critical")


def _check(section: str, key: str, value, default):
    if isinstance(default, bool):
        ok = isinstance(value, bool)
    elif isinstance(default, int):
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif isinstance(default, list):
        ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
    else:
        ok = isinstance(value, type(default))
    if not ok:
        raise ValueError(f"config [{section}] {key}: expected {type(default).__name__}, got {type(value).__name__}")
    lo_hi = _RANGES.get((section, key))
    if lo_hi and not (lo_hi[0] <= value <= lo_hi[1]):
        raise ValueError(f"config [{section}] {key}: {value} outside {lo_hi[0]}..{lo_hi[1]}")
    if (section, key) == ("notify", "min_severity") and value not in SEVERITIES:
        raise ValueError(f"config [notify] min_severity must be one of {SEVERITIES}")


def load(path: str | None = None) -> dict:
    path = path or os.environ.get("KAVIX_CONFIG") or DEFAULT_PATH
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(path):
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        for section, values in data.items():
            if section not in cfg or not isinstance(values, dict):
                log.warning("config: unknown section [%s] ignored", section)
                continue
            for key, value in values.items():
                if key not in cfg[section]:
                    log.warning("config: unknown key [%s] %s ignored", section, key)
                    continue
                _check(section, key, value, cfg[section][key])
                cfg[section][key] = value
    cfg["_path"] = path
    return cfg
