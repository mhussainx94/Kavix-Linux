"""Integration tests for the Kali VM: KAVIX_INTEGRATION=1 make test-kali"""
import os
import subprocess
import sys
import time

import pytest

from kavix import deadlock
from kavix.engines.clamd import ClamdEngine
from kavix.scanner import eicar_bytes, scan_path

pytestmark = pytest.mark.skipif(os.environ.get("KAVIX_INTEGRATION") != "1", reason="set KAVIX_INTEGRATION=1")
ROOT = os.path.join(os.path.dirname(__file__), "..", "..")


def test_clamd_fd_passing(tmp_path):
    eng = ClamdEngine("/etc/clamav/clamd.conf")
    if not eng.available():
        pytest.skip("clamd not running (sudo systemctl start clamav-daemon)")
    f = tmp_path / "eicar.com"
    f.write_bytes(eicar_bytes())
    os.chmod(f, 0o600)            # clamd (user clamav) cannot open this path itself — only our fd works
    r = scan_path([eng], str(f))
    assert r.status == "infected", r


def test_deadlock_demo_detected():
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "demos", "deadlock_demo.py")],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        found = []
        for _ in range(20):
            time.sleep(0.5)
            found = deadlock.analyze()["cycles"]
            if found:
                break
        assert found and len(found[0]["pids"]) == 2
    finally:
        for c in (found[0]["pids"] if found else []):
            try:
                os.kill(c, 9)
            except ProcessLookupError:
                pass
        p.wait(timeout=10)
