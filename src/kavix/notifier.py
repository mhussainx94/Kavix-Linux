"""kavix-notify — per-user agent: subscribes to kavixd events and shows desktop pop-ups (notify-send → D-Bus)."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time

from kavix import __version__, config
from kavix.ipc import Client, IPCError

TITLES = {"threat.detected": "Kavix: threat detected", "process.indicator": "Kavix: suspicious process",
          "deadlock.detected": "Kavix: deadlock detected"}


def body_for(ev: dict) -> str:
    body = ev.get("summary", "")
    if ev.get("type") == "threat.detected" and ev.get("id") and ev.get("source") != "sentinel":
        body += f"\nQuarantine it: sudo kavix quarantine {ev['id']}"
    elif ev.get("type") == "process.indicator" and ev.get("pid"):
        body += f"\nInspect: kavix inspect {ev['pid']}"
    elif ev.get("type") == "deadlock.detected" and ev.get("pid"):
        body += f"\nRun: kavix deadlock"
    return body


class Popup:
    def __init__(self):
        self.binary = shutil.which("notify-send")
        self.last = 0.0
        self.suppressed = 0

    def show(self, ev: dict):
        now = time.monotonic()
        if now - self.last < 2.0:          # rate limit: one pop-up per 2 s, extras are counted
            self.suppressed += 1
            return
        self.last = now
        body = body_for(ev)
        if self.suppressed:
            body += f"\n(+{self.suppressed} more events — kavix events)"
            self.suppressed = 0
        urgency = "critical" if ev.get("severity") in ("high", "critical") else "normal"
        title = TITLES.get(ev.get("type"), "Kavix")
        if self.binary:
            try:
                subprocess.run([self.binary, "--app-name=Kavix", "--icon=kavix", f"--urgency={urgency}", title, body],
                               timeout=5, check=False, capture_output=True)
                return
            except (OSError, subprocess.TimeoutExpired):
                pass
        print(f"[{ev.get('severity', '').upper()}] {title}: {body}", file=sys.stderr, flush=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kavix-notify", description="Kavix desktop notifications")
    ap.add_argument("--config")
    ap.add_argument("--min-severity")
    ap.add_argument("--version", action="version", version=f"kavix-notify {__version__}")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    min_sev = a.min_severity or cfg["notify"]["min_severity"]
    popup = Popup()
    backoff = 1
    while True:
        try:
            for ev in Client(cfg["daemon"]["socket"]).subscribe(min_sev):
                backoff = 1
                if ev.get("type", "").startswith(("threat.", "process.", "deadlock.")):
                    popup.show(ev)
        except (IPCError, OSError, ValueError):
            pass
        except KeyboardInterrupt:
            return 0
        time.sleep(backoff)
        backoff = min(30, backoff * 2)
