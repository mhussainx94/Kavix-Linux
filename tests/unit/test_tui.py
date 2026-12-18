"""`kavix top` helpers, events-per-minute bucketing, K-PROC-005 false-positive fixes, and a pty smoke test."""
import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time

import pytest

from kavix import procfs, processes, tui, tui_model

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")


def mk(pid, **kw):
    base = dict(pid=pid, comm="x", state="S", ppid=1, utime=0, stime=0, priority=20, nice=0, num_threads=1,
                starttime=100, vsize=0, rss=0, processor=0, rt_priority=0, policy=0, flags=0, uid=0,
                cmdline=["/usr/bin/x"], exe="/usr/bin/x")
    base.update(kw)
    return procfs.Proc(**base)


# ---------------------------------------------------------------- drawing helpers
def test_sparkline():
    assert tui.sparkline([]) == ""
    assert tui.sparkline([0, 0, 0]) == "▁▁▁"
    s = tui.sparkline([0, 1, 2, 4, 8])
    assert len(s) == 5 and s[0] == "▁" and s[-1] == "█"
    assert list(s) == sorted(s)                     # monotone input -> monotone bars
    assert tui.sparkline(list(range(50)), 30) == tui.sparkline(list(range(20, 50)))
    assert tui.sparkline([0, 1, 100])[1] != "▁"     # a small non-zero count is still visible


def test_bar_and_gauge():
    assert tui.bar(0, 8) == "░" * 8
    assert tui.bar(1, 8) == "█" * 8
    assert tui.bar(0.25, 8) == "██░░░░░░"
    assert tui.bar(2.0, 4) == "████" and tui.bar(-1, 4) == "░░░░"
    assert tui.bar(0.001, 10).startswith("█")     # non-empty queue never looks empty
    assert tui.bar(0.5, 0) == ""
    g = tui.gauge(12, 256, 30)
    assert len(g) == 30 and g.endswith(" 12 / 256") and g.startswith("█")
    assert tui.gauge(0, 0, 12).endswith(" 0 / 0")


def test_trunc_width_safe():
    assert tui.trunc("hello", 10) == "hello"
    assert tui.trunc("hello world", 6) == "hello…"
    assert tui.text_width(tui.trunc("hello world", 6)) == 6
    assert tui.trunc("abc", 0) == ""
    assert tui.trunc("a\nb\tc\x1b[31m", 20) == "a?b?c?[31m"        # control chars cannot reach the terminal
    wide = "文件文件文件"                                             # 2 cells each
    t = tui.trunc(wide, 7)
    assert tui.text_width(t) <= 7 and t.endswith("…")
    assert tui.text_width(tui.pad("ab", 6)) == 6
    assert tui.text_width(tui.pad("文件文件", 5)) == 5


def test_wrap_tokens_and_duration():
    toks = ["25882 deadlock-P1", "──▶", "B.lock", "──▶", "25883 deadlock-P2", "──▶", "A.lock", "──▶", "25882"]
    lines = tui.wrap_tokens(toks, 24)
    assert all(tui.text_width(x) <= 24 for x in lines)
    assert " ".join(lines).split() == " ".join(toks).split()
    assert tui.duration(5) == "5s" and tui.duration(10140) == "2h49m" and tui.duration(90000) == "1d01h"


def test_heartbeat_colours():
    assert tui.heartbeat_role(0.4) == tui.GREEN
    assert tui.heartbeat_role(7) == tui.AMBER
    assert tui.heartbeat_role(25) == tui.RED
    assert tui.heartbeat_role(None) == tui.DIM


# ---------------------------------------------------------------- model helpers
def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(epoch)) + ".000Z"


def test_events_per_minute():
    now = 1_800_000_000.0
    evs = [{"ts": iso(now - 5)}, {"ts": iso(now - 30)}, {"ts": iso(now - 61)}, {"ts": iso(now - 29 * 60 - 1)},
           {"ts": iso(now - 31 * 60)}, {"ts": iso(now + 120)}, {"ts": "garbage"}, {}]
    b = tui_model.events_per_minute(evs, now)
    assert len(b) == 30
    assert b[-1] == 2 and b[-2] == 1 and b[0] == 1 and sum(b) == 4


def test_cpu_usage_from_proc_stat():
    a = "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0\nintr 1\n"
    b = "cpu  250 0 150 900 0 0 0 0 0 0\ncpu0 150 0 100 450 0 0 0 0\ncpu1 100 0 50 450 0 0 0 0\nintr 1\n"
    pa, pb = tui_model.parse_cpu_times(a), tui_model.parse_cpu_times(b)
    assert set(pa) == {"cpu", "cpu0", "cpu1"}
    u = tui_model.cpu_usage(pa, pb)
    assert u[0] == pytest.approx(75.0) and u[1] == pytest.approx(50.0)
    assert tui_model.cpu_usage(pb, pb) == [0.0, 0.0]


def test_group_findings():
    f = [{"pid": 7, "comm": "m", "rule": "K-PROC-004", "severity": "medium", "message": "cpu"},
         {"pid": 7, "comm": "m", "rule": "K-PROC-001", "severity": "high", "message": "deleted"},
         {"pid": 3, "comm": "z", "rule": "K-PROC-005", "severity": "low", "message": "zombies"}]
    g = tui_model.group_findings(f)
    assert [r["pid"] for r in g] == [7, 3]
    assert g[0]["severity"] == "high" and [r[0] for r in g[0]["rules"]] == ["K-PROC-001", "K-PROC-004"]


def test_model_without_daemon(tmp_path):
    cfg = {"daemon": {"socket": str(tmp_path / "none.sock")}}
    m = tui_model.Model(cfg, start=False)
    m.poll_once()
    s = m.snapshot()
    assert not s.daemon_ok and "unavailable" in s.daemon_error
    assert s.cpu and all(0 <= x <= 100 for x in s.cpu)              # local /proc panels still work
    assert "cycles" in s.deadlock and s.deadlock_at > 0


# ---------------------------------------------------------------- K-PROC-005 false positives
def zombies_under(ppid, n, start=500):
    return {start + i: mk(start + i, state="Z", ppid=ppid) for i in range(n)}


def test_kproc005_never_pid1_or_kernel_thread():
    snap = {1: mk(1, ppid=0, comm="systemd"), 2: mk(2, ppid=0, comm="kthreadd", flags=procfs.PF_KTHREAD),
            40: mk(40, ppid=2, comm="kworker", flags=procfs.PF_KTHREAD, cmdline=[], exe=None)}
    snap.update(zombies_under(1, 5, 500))
    snap.update(zombies_under(40, 5, 600))
    found = processes.indicators(snap, None)
    assert not [f for f in found if f.rule == "K-PROC-005"]
    assert processes.zombie_parents(snap, 3) == {}


def test_kproc005_needs_two_consecutive_samples():
    snap = {20: mk(20, starttime=777)}
    snap.update(zombies_under(20, 3))
    rule = lambda found: [f for f in found if f.rule == "K-PROC-005"]
    assert rule(processes.indicators(snap, None))                                  # CLI: one sample is enough
    assert not rule(processes.indicators(snap, None, prev_zombie_parents=set()))  # daemon, first sample
    prev = set(processes.zombie_parents(snap, 3))
    assert prev == {(20, 777)}
    assert rule(processes.indicators(snap, None, prev_zombie_parents=prev))        # daemon, second sample
    reused = dict(snap)
    reused[20] = mk(20, starttime=999)                                             # PID reused -> start over
    assert not rule(processes.indicators(reused, None, prev_zombie_parents=prev))
    below = {20: mk(20, starttime=777), **zombies_under(20, 2)}
    assert not rule(processes.indicators(below, None, prev_zombie_parents=prev))


# ---------------------------------------------------------------- pty smoke test
def test_top_smoke_in_pty(tmp_path):
    cfgf = tmp_path / "kavix.toml"
    cfgf.write_text(f'[daemon]\nsocket = "{tmp_path}/no-daemon.sock"\ndatabase = "{tmp_path}/events.db"\n')
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), TERM="xterm-256color", KAVIX_CONFIG=str(cfgf),
               HOME=str(tmp_path))
    env.pop("NO_COLOR", None)
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
    p = subprocess.Popen([sys.executable, "-m", "kavix", "top"], stdin=slave, stdout=slave, stderr=slave,
                         env=env, start_new_session=True)
    os.close(slave)
    out = bytearray()

    def pump(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    return
                if not chunk:
                    return
                out.extend(chunk)

    try:
        pump(2.0)
        for key in (b"?", b"\x1b", b"d", b"q"):
            os.write(master, key)
            pump(0.8)
        p.wait(timeout=10)
        pump(0.3)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
        os.close(master)
    text = out.decode("utf-8", "replace")
    assert p.returncode == 0, text[-2000:]
    assert "Traceback" not in text
    assert "KAVIX" in text and "unavailable" in text and "HELP" in text


def test_kproc005_default_ignore_list_covers_systemd_reapers():
    snap = {1: mk(1, ppid=0, comm="systemd"),
            300: mk(300, ppid=1, comm="systemd", cmdline=["/usr/lib/systemd/systemd", "--user"]),
            301: mk(301, ppid=1, comm="(generators)", cmdline=[]),
            302: mk(302, ppid=1, comm="leaky")}
    snap.update(zombies_under(1, 49, 1000))          # the Kali VM case: PID 1 with 49 zombies
    snap.update(zombies_under(300, 5, 2000))
    snap.update(zombies_under(301, 13, 3000))        # the Kali VM case: "(generators)" with 13 zombies
    snap.update(zombies_under(302, 3, 4000))
    assert set(processes.DEFAULT_ZOMBIE_IGNORE) == {"systemd", "(generators)"}
    assert processes.zombie_parents(snap, 3) == {(302, 100): 3}
    hits = [f.pid for f in processes.indicators(snap, None) if f.rule == "K-PROC-005"]
    assert hits == [302]                             # a normal parent still fires


def test_kproc005_ignore_list_is_configurable():
    snap = {302: mk(302, ppid=1, comm="leaky"), 301: mk(301, ppid=1, comm="(generators)")}
    snap.update(zombies_under(302, 3, 4000))
    snap.update(zombies_under(301, 3, 5000))
    rule = lambda **kw: sorted(f.pid for f in processes.indicators(snap, None, **kw) if f.rule == "K-PROC-005")
    assert rule(zombie_ignore=("leaky",)) == [301]   # custom list replaces the default
    assert rule(zombie_ignore=()) == [301, 302]      # empty list: only PID 1 / kernel threads are skipped
    prev = set(processes.zombie_parents(snap, 3, ("leaky",)))
    assert prev == {(301, 100)}


def test_config_zombie_ignore_default_and_override(tmp_path):
    from kavix import config
    assert config.load(str(tmp_path / "missing.toml"))["sentinel"]["zombie_ignore"] == ["systemd", "(generators)"]
    f = tmp_path / "k.toml"
    f.write_text('[sentinel]\nzombie_ignore = ["foo"]\n')
    assert config.load(str(f))["sentinel"]["zombie_ignore"] == ["foo"]
    f.write_text('[sentinel]\nzombie_ignore = "foo"\n')
    import pytest
    with pytest.raises(ValueError):
        config.load(str(f))
