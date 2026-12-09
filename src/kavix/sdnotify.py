"""Minimal sd_notify: datagrams to $NOTIFY_SOCKET (READY=1, WATCHDOG=1, STOPPING=1, STATUS=...)."""
from __future__ import annotations

import os
import socket


def address(raw: str | None) -> str | None:
    if not raw:
        return None
    return "\0" + raw[1:] if raw.startswith("@") else raw


def notify(state: str) -> bool:
    addr = address(os.environ.get("NOTIFY_SOCKET"))
    if not addr:
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(state.encode(), addr)
        return True
    except OSError:
        return False
