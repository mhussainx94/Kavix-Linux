"""Experiments for the report: thread scaling and scheduling-policy impact."""
from __future__ import annotations

import csv
import os
import signal
import statistics
import subprocess
import sys
import time

from kavix.engines.hashsig import HashEngine
from kavix.scanner import Scanner

OUT = os.path.expanduser("~/kavix-bench")


def make_dataset(n_files: int, size_mib: int) -> str:
    d = os.path.join(OUT, f"data-{n_files}x{size_mib}M")
    os.makedirs(d, exist_ok=True)
    have = len(os.listdir(d))
    for i in range(have, n_files):
        with open(os.path.join(d, f"f{i:05d}.bin"), "wb") as fh:
            fh.write(os.urandom(size_mib << 20))
    return d


def _scan_once(d: str, threads: int) -> float:
    eng = [HashEngine("/nonexistent")]
    t0 = time.perf_counter()
    Scanner(eng, threads=threads).run([d])
    return time.perf_counter() - t0


def bench_threads(files: int = 400, size: int = 1, runs: int = 3, log=print) -> list[dict]:
    d = make_dataset(files, size)
    cpus = os.cpu_count() or 1
    counts = [t for t in (1, 2, 4, 8, 16) if t <= max(2, 2 * cpus)]
    _scan_once(d, 2)   # warm the page cache so we measure scanning, not the disk
    rows, base = [], None
    for t in counts:
        med = statistics.median(_scan_once(d, t) for _ in range(runs))
        base = base or med
        rows.append({"threads": t, "median_s": round(med, 3), "files_per_s": round(files / med, 1),
                     "speedup": round(base / med, 2), "vcpus": cpus})
        log(f"  threads={t:<3} {med:7.3f} s   {files / med:8.1f} files/s   speedup ×{base / med:.2f}")
    _write_csv("bench_threads.csv", rows)
    return rows


FG_CODE = "import time,sys\nn=int(sys.argv[1]);t=time.perf_counter();x=0\nfor i in range(n): x+=i*i\nprint(time.perf_counter()-t)"
BG_CODE = ("import os,sys,hashlib\nbuf=os.urandom(1<<20)\nwhile True:\n  hashlib.sha256(buf).digest()")


def _fg(n: int) -> float:
    r = subprocess.run([sys.executable, "-c", FG_CODE, str(n)], capture_output=True, text=True,
                       preexec_fn=lambda: os.sched_setaffinity(0, {0}))
    return float(r.stdout.strip())


def bench_sched(runs: int = 3, log=print) -> list[dict]:
    """Pin a CPU-bound foreground job and a background 'scan' to the SAME CPU; vary the background policy."""
    n = 2_000_000
    while _fg(n) < 1.5:      # calibrate to roughly 1.5-3 s alone
        n *= 2
    cases = [("no background", None), ("background SCHED_OTHER", os.SCHED_OTHER),
             ("background SCHED_BATCH", os.SCHED_BATCH), ("background SCHED_IDLE", os.SCHED_IDLE)]
    rows, base = [], None
    for label, pol in cases:
        times = []
        for _ in range(runs):
            bg = None
            if pol is not None:
                bg = subprocess.Popen([sys.executable, "-c", BG_CODE],
                                      preexec_fn=lambda p=pol: (os.sched_setaffinity(0, {0}),
                                                                os.sched_setscheduler(0, p, os.sched_param(0))))
                time.sleep(0.3)
            try:
                times.append(_fg(n))
            finally:
                if bg:
                    bg.send_signal(signal.SIGKILL)
                    bg.wait()
        med = statistics.median(times)
        base = base or med
        rows.append({"case": label, "foreground_s": round(med, 3), "slowdown_pct": round((med / base - 1) * 100, 1)})
        log(f"  {label:<24} foreground {med:6.2f} s   slowdown {(med / base - 1) * 100:+6.1f} %")
    _write_csv("bench_sched.csv", rows)
    return rows


def _write_csv(name: str, rows: list[dict]):
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"  saved {path}")
