# M4 — Deadlock detector, scheduling inspector, benchmarks

## Goal
Three live demonstrations for the threads, CPU-scheduling and deadlock chapters — each backed by real numbers or real kernel data, not slides alone.

## Read first
ARCHITECTURE §8, §9, §10, §14 (sched, deadlock, bench).

## Part A — Deadlock detector
- `procfs.parse_locks(text)` → entries `(ordinal, blocked, type, mode, pid, dev_major, dev_minor, inode, start, end)`. Major/minor are hex. Handle `->` blocked lines, OFD locks (pid −1), and any extra indentation newer kernels use.
- `deadlock.py`: holders per `(dev, inode)`; edge waiter → each holder ≠ waiter; iterative DFS (white/grey/black) returning every distinct cycle (normalise rotation so a cycle is reported once); enrich with comm, state, starttime, CPU time; resolve the file path by scanning `/proc/<pid>/fd/*` of involved pids and matching `st_dev`/`st_ino`; Coffman checks; victim = least CPU time, tie → youngest. Text renderer as in ARCHITECTURE §10, `--dot FILE`, `--watch` (refresh every 2 s), `--json`. Exit 1 when a cycle exists.
- Cross-check with `lslocks -o +BLOCKER --json` if available and report any disagreement.
- Daemon `kx-deadlock` thread: run every `interval_seconds`; emit `deadlock.detected` (K-DLK-001, high) once per unique cycle (set of (pid, starttime)); answer the `deadlock.check` op.
- **demos/deadlock_demo.py** (harmless): lock files in `/tmp/kavix-demo/`. Default mode forks two children; child 1 `flock(A)` → barrier → `flock(B)`; child 2 `flock(B)` → barrier → `flock(A)` (use pipes as the barrier so the deadlock is deterministic). `--ordered`: both take A then B → completes. `--posix`: same pattern with `fcntl.lockf`/`F_SETLKW` → report whether the kernel returns `EDEADLK` to one child (record what really happens on this kernel and correct ARCHITECTURE §10 wording if needed). Safety: every child calls `signal.alarm(120)` so nothing hangs forever; print PIDs and what each process is waiting for.
- While the demo is deadlocked, capture `/proc/locks` and `lslocks --json` into `tests/fixtures/proc/locks_deadlock.txt` / `lslocks_deadlock.json` and write unit tests from them.

## Part B — Scheduling inspector (`kavix sched`)
- No PID: kernel version + note "fair class: EEVDF on Linux ≥ 6.6 (CFS before)", CPUs online, load averages, `procs_running` / `procs_blocked` and total context switches from `/proc/stat`, count of tasks per policy.
- With PID: policy, nice, priority and RT priority, affinity (`os.sched_getaffinity`), last CPU, voluntary/non-voluntary ctxt switches and their ratio (I/O-bound vs CPU-bound hint), `/proc/PID/sched` highlights if present. `--threads` → same per TID.

## Part C — Benchmarks (`kavix bench`)
Write raw output to `~/kavix-bench/` (gitignored); copy curated CSV into `docs/results/`.
- `bench threads`: create a dataset once (default 400 files × 1 MiB random, `--files/--size` options), warm the cache with one pass, then hash-engine scans with threads 1, 2, 4, 8 (cap at 2 × CPUs), 3 runs each, median → `bench_threads.csv` (threads, median_s, files_per_s, speedup) + table. Note the vCPU count in the output.
- `bench sched`: calibrate a pure-Python CPU loop to ≈3 s alone (foreground, separate process). Background = separate process looping hash scans. Pin **both** to CPU 0 (`os.sched_setaffinity`). Cases: no background, background SCHED_OTHER nice 0, SCHED_BATCH, SCHED_IDLE. 3 runs each, median foreground wall time and slowdown % → `bench_sched.csv` + table. Always clean up child processes, even on Ctrl-C.
- `scripts/plot_bench.py`: if matplotlib is available, render `docs/results/bench_threads.png` and `bench_sched.png` (clear titles, axis labels, vCPU count in subtitle); otherwise print a notice.

## Tests
Unit: lock parsing (all fixtures), graph/cycle detection (no cycle, 2-cycle, 3-cycle, two separate cycles, self-edge ignored), victim selection, Coffman evaluation, sched field formatting, bench median/speedup maths.
Integration: run `deadlock_demo.py` → `kavix deadlock --json` finds exactly one 2-cycle containing both child PIDs within 10 s; `--ordered` finds none; daemon emits K-DLK-001.

## Gate (paste real output)
- [ ] `make lint && make test && make test-kali` pass; reinstall + restart kavixd
- [ ] Deadlock demo → `kavix deadlock` output (with Coffman lines + victim) → `sudo kavix terminate <victim>` → the other child finishes → `--ordered` shows no deadlock; `--posix` result recorded
- [ ] `kavix sched` and `kavix sched $(systemctl show -p MainPID --value kavixd) --threads`
- [ ] `docs/results/bench_threads.csv`, `bench_sched.csv` (+ PNGs if matplotlib) with a 3-line interpretation of each

Stop after the report. Suggested commit: `feat(os): deadlock detector + demo, scheduling inspector, thread/scheduling benchmarks`.
