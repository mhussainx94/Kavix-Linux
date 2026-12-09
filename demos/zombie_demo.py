#!/usr/bin/env python3
"""Zombie demo (harmless): a parent forks 5 children that exit at once, but never calls wait().

The children become zombies (state Z): finished, but their exit status still sits in the process table.
Kavix flags the parent (K-PROC-005). Kill the parent and the zombies are re-parented to init (or a
subreaper) and reaped. Auto-exits after 120 s.
"""
import os
import signal
import sys
import time

kids = []
for _ in range(5):
    pid = os.fork()
    if pid == 0:
        os._exit(0)          # child exits immediately
    kids.append(pid)

print(f"parent PID {os.getpid()} created zombie children: {kids}")
print("look:  kavix ps --suspicious   |   kavix ps --tree   |   ps -o pid,ppid,stat,comm --ppid", os.getpid())
print("end:   kill", os.getpid(), " (the zombies disappear once their parent is gone)")
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
time.sleep(120)              # deliberately never calls os.wait()
