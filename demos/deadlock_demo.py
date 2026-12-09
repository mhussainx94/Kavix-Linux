#!/usr/bin/env python3
"""Deadlock demo (harmless): two processes take two file locks in opposite order.

  python3 deadlock_demo.py            -> DEADLOCK (P1: A then B, P2: B then A)  — detect it with: kavix deadlock
  python3 deadlock_demo.py --ordered  -> prevention: both take A then B (global lock order) -> no deadlock
  python3 deadlock_demo.py --posix    -> same pattern with POSIX fcntl locks: the kernel itself may refuse one
                                         request with EDEADLK (flock() gets no such check)
Every child exits by itself after 120 s (SIGALRM), so nothing hangs forever.
"""
import errno
import fcntl
import os
import sys
import time

DIR = "/tmp/kavix-demo"
MODE = "posix" if "--posix" in sys.argv else "ordered" if "--ordered" in sys.argv else "deadlock"


def lock(fd, name):
    if MODE == "posix":
        fcntl.lockf(fd, fcntl.LOCK_EX)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX)


def set_name(name):
    """Name the process (shows in ps / kavix deadlock) via prctl(PR_SET_NAME)."""
    import ctypes
    try:
        ctypes.CDLL(None).prctl(15, ctypes.c_char_p(name.encode()[:15]), 0, 0, 0)
    except Exception:
        pass


def child(first, second, ready_w, go_r, idx):
    import signal
    signal.alarm(120)
    set_name(f"deadlock-P{idx}")
    a = os.open(os.path.join(DIR, f"{first}.lock"), os.O_RDWR | os.O_CREAT, 0o666)
    b = os.open(os.path.join(DIR, f"{second}.lock"), os.O_RDWR | os.O_CREAT, 0o666)
    lock(a, first)
    print(f"  PID {os.getpid()} holds {first}.lock", flush=True)
    os.write(ready_w, b"x")          # barrier: tell the parent we hold our first lock
    os.read(go_r, 1)                 # ... and wait until the other child holds its first lock too
    print(f"  PID {os.getpid()} now waiting for {second}.lock …", flush=True)
    try:
        lock(b, second)
    except OSError as e:
        if e.errno == errno.EDEADLK:
            print(f"  PID {os.getpid()}: kernel refused with EDEADLK (it detected the deadlock itself)", flush=True)
            os._exit(3)
        raise
    print(f"  PID {os.getpid()} got {second}.lock — finished its work", flush=True)
    time.sleep(1)
    os._exit(0)


def main():
    os.makedirs(DIR, exist_ok=True)
    os.chmod(DIR, 0o777)
    orders = [("A", "B"), ("A", "B")] if MODE == "ordered" else [("A", "B"), ("B", "A")]
    pipes, pids = [], []
    for idx, (first, second) in enumerate(orders, start=1):
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            child(first, second, ready_w, go_r, idx)
        pids.append(pid)
        pipes.append((ready_r, go_w))
    print(f"[{MODE}] children {pids} — P1 takes {orders[0][0]}→{orders[0][1]}, P2 takes {orders[1][0]}→{orders[1][1]}")
    if MODE != "ordered":
        for ready_r, _ in pipes:
            os.read(ready_r, 1)
    for _, go_w in pipes:
        os.write(go_w, b"x")
    if MODE == "deadlock":
        print("Both now wait for each other forever. Run:  kavix deadlock   then   sudo kavix terminate <victim>")
    for pid in pids:
        _, status = os.waitpid(pid, 0)
    print(f"[{MODE}] done")


if __name__ == "__main__":
    main()
