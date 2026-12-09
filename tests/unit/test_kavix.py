import os
import socket
import struct
import subprocess
import sys
import threading
import time

import pytest

from kavix import audit, config, deadlock, procfs, processes, quarantine, sdnotify, watcher
from kavix.engines.clamd import parse_reply
from kavix.engines.hashsig import HashEngine
from kavix.events import Event, EventStore
from kavix.ipc import Client, IPCError, Server
from kavix.scanner import Scanner, Skip, eicar_bytes, safe_open, scan_path

FIX = os.path.join(os.path.dirname(__file__), "..", "fixtures", "proc")
ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
SIGS = os.path.join(ROOT, "packaging", "signatures", "sha256.txt")


# ---------------------------------------------------------------- procfs
def test_parse_stat_weird_comm():
    line = "4242 (a) b (x)) S 1 4242 4242 0 -1 4194304 0 0 0 0 7 3 0 0 20 0 1 0 555 1000 50 " + " ".join(["0"] * 14) + " 1 0 5 0 0 0"
    s = procfs.parse_stat(line)
    assert s["pid"] == 4242 and s["comm"] == "a) b (x)" and s["state"] == "S" and s["ppid"] == 1
    assert s["utime"] == 7 and s["stime"] == 3 and s["starttime"] == 555 and s["policy"] == 5


def test_self_proc_readable():
    p = procfs.read_proc(os.getpid())
    assert p and p.pid == os.getpid() and p.num_threads >= 1


def test_parse_net_listen():
    text = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1\n"
            "   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1\n")
    socks = procfs.parse_net(text, "tcp")
    assert socks[0] == {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "inode": 12345}
    assert socks[1]["addr"] == "127.0.0.1" and socks[1]["port"] == 631


# ---------------------------------------------------------------- deadlock
def test_locks_fixture_cycle():
    with open(os.path.join(FIX, "locks_deadlock.txt")) as fh:
        locks = procfs.parse_locks(fh.read())
    assert any(lk.blocked for lk in locks)
    _, graph = deadlock.build_graph(locks)
    cycles = deadlock.find_cycles(graph)
    assert cycles == [[307, 308]]


@pytest.mark.parametrize("graph,expected", [
    ({1: {2}, 2: {3}}, []),
    ({1: {2}, 2: {1}}, [[1, 2]]),
    ({1: {2}, 2: {3}, 3: {1}}, [[1, 2, 3]]),
    ({1: {2}, 2: {1}, 5: {6}, 6: {5}}, [[1, 2], [5, 6]]),
])
def test_find_cycles(graph, expected):
    assert sorted(deadlock.find_cycles(graph)) == expected


def test_render_no_deadlock():
    assert "No deadlock" in deadlock.render({"cycles": [], "locks": 0, "blocked": 0})


# ---------------------------------------------------------------- engines + scanner
def test_parse_reply():
    assert parse_reply("1: Eicar-Test-Signature FOUND\0") == ("infected", "Eicar-Test-Signature")
    assert parse_reply("1: OK\0") == ("clean", None)
    assert parse_reply("1: lstat() failed ERROR\0")[0] == "error"


def test_eicar_not_in_source():
    for d, _, files in os.walk(os.path.join(ROOT, "src")):
        for f in files:
            if f.endswith(".py"):
                assert b"EICAR-STANDARD" not in open(os.path.join(d, f), "rb").read()
    assert len(eicar_bytes()) == 68


def test_hash_engine_detects_eicar(tmp_path):
    p = tmp_path / "e.com"
    p.write_bytes(eicar_bytes())
    r = scan_path([HashEngine(SIGS)], str(p))
    assert r.status == "infected" and r.detections[0]["signature"] == "Kavix.Test.EICAR"
    (tmp_path / "ok.txt").write_text("hello")
    assert scan_path([HashEngine(SIGS)], str(tmp_path / "ok.txt")).status == "clean"


def test_safe_open_refuses_symlink_and_fifo(tmp_path):
    (tmp_path / "real").write_text("x")
    os.symlink(tmp_path / "real", tmp_path / "link")
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(Skip):
        safe_open(str(tmp_path / "link"))
    with pytest.raises(Skip):
        safe_open(str(tmp_path / "fifo"))   # must not hang


@pytest.mark.parametrize("threads", [1, 4])
def test_scanner_threads(tmp_path, threads):
    for i in range(50):
        (tmp_path / f"f{i}").write_bytes(os.urandom(1000))
    (tmp_path / "bad.com").write_bytes(eicar_bytes())
    res = Scanner([HashEngine(SIGS)], threads=threads).run([str(tmp_path)])
    assert len(res) == 51 and sum(r.status == "infected" for r in res) == 1


# ---------------------------------------------------------------- vault + events
def test_quarantine_roundtrip(tmp_path):
    f = tmp_path / "bad.com"
    f.write_bytes(eicar_bytes())
    os.chmod(f, 0o4755)
    vault = str(tmp_path / "vault")
    meta = quarantine.quarantine(str(f), vault, [{"engine": "hash", "signature": "x"}])
    assert not f.exists()
    assert os.stat(os.path.join(vault, meta["qid"] + ".bin")).st_mode & 0o777 == 0
    assert oct(os.stat(vault).st_mode & 0o777) == "0o700"
    dest = quarantine.restore(meta["qid"], vault)
    assert open(dest, "rb").read() == eicar_bytes()
    assert os.stat(dest).st_mode & 0o7000 == 0          # setuid stripped


def test_event_store(tmp_path):
    st = EventStore(str(tmp_path / "e.db"))
    st.insert(Event("threat.detected", "high", "x", "cli"))
    st.insert(Event("scan.result", "info", "y", "cli"))
    assert len(st.query(min_severity="medium")) == 1
    assert st.get(1)["summary"] == "x"
    assert st.purge_older_than(1) == 0


# ---------------------------------------------------------------- ipc
def test_ipc_roundtrip_and_forbidden(tmp_path):
    path = str(tmp_path / "s.sock")
    stop = threading.Event()

    def handler(peer, op, args):
        if op == "whoami":
            return {"uid": peer[1]}
        raise IPCError("unknown_op")

    srv = Server(path, handler, lambda *a: None, stop)
    srv.bind()
    t = threading.Thread(target=srv.serve, daemon=True)
    t.start()
    c = Client(path)
    assert c.request("whoami")["uid"] == os.getuid()   # SO_PEERCRED
    with pytest.raises(IPCError):
        c.request("nope")
    stop.set()
    t.join(3)


def test_daemon_rejects_non_root_action(tmp_path):
    from kavix.daemon import Kavixd
    cfg = config.load(str(tmp_path / "none.toml"))
    cfg["daemon"]["database"] = str(tmp_path / "e.db")
    d = Kavixd(cfg)
    with pytest.raises(IPCError) as e:
        d.handle((1, 1000, 1000), "action.report", {"type": "action.terminate"})
    assert e.value.code == "forbidden"


# ---------------------------------------------------------------- watcher / sdnotify / config
def test_unpack_inotify_events():
    name = b"eicar.com\0\0\0"
    buf = struct.pack("iIII", 1, watcher.IN_CLOSE_WRITE, 0, len(name)) + name
    assert watcher.unpack_events(buf) == [(1, watcher.IN_CLOSE_WRITE, 0, "eicar.com")]


def test_inotify_live(tmp_path):
    seen = []
    w = watcher.Watcher([str(tmp_path)], [".part"], 10 << 20, seen.append)
    w.refresh()
    (tmp_path / "a.bin").write_bytes(b"x")
    (tmp_path / "b.part").write_bytes(b"x")
    w.poll(1.0)
    w.close()
    assert seen == [str(tmp_path / "a.bin")]


def test_sdnotify_address():
    assert sdnotify.address("@abc") == "\0abc" and sdnotify.address("/run/x") == "/run/x"
    assert sdnotify.address(None) is None


def test_config_validation(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[daemon]\nscan_workers = 2\n')
    assert config.load(str(p))["daemon"]["scan_workers"] == 2
    p.write_text('[daemon]\nscan_workers = "lots"\n')
    with pytest.raises(ValueError):
        config.load(str(p))
    p.write_text('[sentinel]\ncpu_percent = 500\n')
    with pytest.raises(ValueError):
        config.load(str(p))


# ---------------------------------------------------------------- processes / audit
def mk(pid, **kw):
    base = dict(pid=pid, comm="x", state="S", ppid=1, utime=0, stime=0, priority=20, nice=0, num_threads=1,
                starttime=100, vsize=0, rss=0, processor=0, rt_priority=0, policy=0, flags=0, uid=0,
                cmdline=["/usr/bin/x"], exe="/usr/bin/x")
    base.update(kw)
    return procfs.Proc(**base)


def test_indicators():
    snap = {10: mk(10, exe="/tmp/.m", exe_deleted=True, cmdline=["[kworker/0:1]"]),
            11: mk(11), 20: mk(20)}
    for z in (30, 31, 32):
        snap[z] = mk(z, state="Z", ppid=20)
    found = processes.indicators(snap, {10: [95, 99, 100]})
    rules = {(f.pid, f.rule) for f in found}
    assert {(10, "K-PROC-001"), (10, "K-PROC-002"), (10, "K-PROC-003"), (10, "K-PROC-004"), (20, "K-PROC-005")} <= rules
    assert not any(f.pid == 11 for f in found)


def test_kernel_thread_never_flagged():
    snap = {5: mk(5, ppid=2, flags=procfs.PF_KTHREAD, cmdline=[], exe=None)}
    assert processes.indicators(snap, {5: [100, 100, 100]}) == []


def test_terminate_guardrails():
    assert "PID 1" in processes.refuse_reason(1)
    assert "parents" in processes.refuse_reason(os.getpid())


def test_audit_sysctl_and_score(tmp_path):
    for key, val in [("kernel/kptr_restrict", "2"), ("kernel/dmesg_restrict", "0")]:
        (tmp_path / key).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / key).write_text(val + "\n")
    checks = {c.id: c for c in audit.sysctl_checks(str(tmp_path))}
    assert checks["K-AUD-001"].status == "PASS" and checks["K-AUD-002"].status == "FAIL"
    assert checks["K-AUD-003"].status == "SKIP"
    s, label = audit.score([audit.Check("a", "", "PASS", "", 3), audit.Check("b", "", "FAIL", "", 1)])
    assert s == 75 and label == "Hardened"


# ---------------------------------------------------------------- cli
def test_cli_help_and_version():
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    assert subprocess.run([sys.executable, "-m", "kavix", "--version"], env=env, capture_output=True).returncode == 0
    assert subprocess.run([sys.executable, "-m", "kavix", "--help"], env=env, capture_output=True).returncode == 0
