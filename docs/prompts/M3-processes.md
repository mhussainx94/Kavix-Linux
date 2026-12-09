# M3 — Processes: /proc parsing, ps / inspect / terminate, sentinel indicators, demos

## Goal
Show the processes chapter on live data: PCB fields read straight from `/proc`, process trees, states, zombies, safe termination with signals and pidfds, and a sentinel that flags a simulated cryptominer.

## Read first
ARCHITECTURE §2 (Processes row), §5, §7.3, §14 (ps, inspect, terminate + guardrails).

## Scope
In: `procfs.py` (full), `processes.py`, CLI `ps`, `inspect`, `terminate`; sentinel thread logic in `daemon.py`; `demos/fake_miner.sh`, `demos/zombie_demo.py`.
Out: deadlock, scheduling inspector (`kavix sched` is M4 — but `ps --threads` shows the policy column now).

## Design requirements
- **procfs.py** (no psutil): `list_pids()`; `read_stat(pid)` splitting at the last `)` → pid, comm, state, ppid, pgrp, session, tty_nr, utime, stime, priority, nice, num_threads, starttime, vsize, rss, processor (field 39), rt_priority (40), policy (41); `read_status(pid)` → Uid, Gid, VmRSS, Threads, voluntary/nonvoluntary ctxt switches; `read_cmdline`; `read_exe(pid)` → (path, deleted: bool) or None on EACCES; `list_tasks(pid)` (TIDs + per-task stat/comm); `fd_count(pid)`; boot time (`btime`) and `SC_CLK_TCK` for start time and CPU time; a two-sample CPU% helper. Every function tolerates the process vanishing.
- **processes.py**: tree builder; state letter → meaning (R running, S sleeping, D uninterruptible, Z zombie, T stopped, t traced, I idle kernel thread, X dead); indicator functions for K-PROC-001…005 exactly as ARCHITECTURE §7.3 (pure functions over snapshots, unit-testable); kernel-thread test (ppid 2 or pid 2, no exe).
- **terminate**: guardrails from ARCHITECTURE §14 (refuse PID ≤ 1, kernel threads, kavixd, the CLI and all its ancestors). Show an inspect summary, require typing the PID, re-check `starttime` (PID reuse), `os.pidfd_open` → `signal.pidfd_send_signal(SIGTERM)` → poll up to 5 s → if still alive, offer SIGKILL with a second typed confirmation. Report `action.terminate` via the daemon (root peer). `--yes` skips prompts (still runs guardrails). Permission error → exit 3 "re-run with sudo".
- **CLI**
  - `ps`: columns PID PPID USER S %CPU RSS THR NI COMMAND, coloured by state; `--tree` (ASCII tree); `--user`; `--suspicious` (only processes with indicators + rule IDs); `--threads PID` → TID, comm, state, policy (`os.sched_getscheduler(tid)` → OTHER/BATCH/IDLE/FIFO/RR), nice, CPU time, ctxt switches. Note when run without root that some executables are hidden.
  - `inspect PID [--scan]`: sections Identity, State, Parent chain (up to PID 1), Scheduling summary, Memory (VmRSS, vsize), Threads, Open fds, Executable (path, deleted?, sha256 if readable), Indicators. `--scan` opens `/proc/PID/exe` and runs the engines on that fd (works even if the binary was deleted).
- **Sentinel (daemon)**: sample every `interval_seconds`; CPU% from consecutive samples; dedup per (pid, starttime, rule) with 10-min cooldown; allowlist from config; emit `process.indicator` events with rule IDs; for K-PROC-001/002/003 enqueue a scan job for `/proc/PID/exe`. It must never send signals.
- **demos/fake_miner.sh** (harmless simulation — print that clearly): copy `/usr/bin/yes` to `/tmp/.kx-miner`, start it with `exec -a "[kworker/0:3-kx]"` in a subshell with output to `/dev/null`, print its PID, after 20 s delete `/tmp/.kx-miner` (→ deleted-exe indicator) unless `--keep`; `--stop` kills it; auto-stop after 10 minutes.
- **demos/zombie_demo.py**: parent forks 5 children that exit immediately, parent sleeps 120 s without `wait()`, prints PIDs; explains what to look for; exits on SIGTERM so children get re-parented and reaped.

## Tests
Unit: stat parsing incl. `weird_comm_stat.txt`; status parsing; state meanings; each indicator with synthetic snapshots (positive and negative); guardrails refuse PID 1, a kernel thread, the CLI's own ancestors; tree building with orphaned entries.
Integration: start `fake_miner.sh`, assert the daemon emits K-PROC-002, -003, -004 within 30 s and K-PROC-001 after deletion; `terminate --yes` ends it; zombie demo → K-PROC-005.

## Gate (paste real output)
- [ ] `make lint && make test && make test-kali` pass; reinstall with `sudo make install && sudo systemctl restart kavixd`
- [ ] `kavix ps --tree | head -40`, `kavix ps --threads $(systemctl show -p MainPID --value kavixd)` (IDLE workers visible, thread names `kx-*`)
- [ ] `bash demos/fake_miner.sh` → notifications/events for the indicators → `kavix inspect <pid> --scan` → `sudo kavix terminate <pid>` with typed confirmation
- [ ] `sudo kavix terminate 1` refused; terminating your own shell refused
- [ ] `python3 demos/zombie_demo.py &` → `kavix ps --suspicious` shows K-PROC-005

Stop after the report. Suggested commit: `feat(processes): procfs parser, ps/inspect/terminate with pidfd, sentinel indicators, demos`.
