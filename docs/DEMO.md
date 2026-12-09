# Kavix Linux — Demo Script (≈12 minutes) + Viva Prep

**Setup before you walk in:** Kavix ISO booted in VMware (5 GB RAM) for at least 5 minutes (clamd needs time to load signatures). Two terminals open side by side. Slides open on the host. Font size large. Run once:

```bash
KPID=$(systemctl show -p MainPID --value kavixd)
```

Each step lists **what you type**, **what you say** (the OS concept), and a **fallback** if something misbehaves.

---

### 0. Hook — 30 s (slide)
> "Kali is built for attacking. We asked: what does an operating system need to *defend itself*? Every feature you'll see is built on an OS concept from this course — processes, threads, IPC, scheduling and deadlocks."

### 1. OS structure — 1 min
```bash
cat /etc/kavix-release
systemctl status kavixd --no-pager
kavix status
```
**Say:** layered design (slide diagram): user-space daemon on a monolithic kernel; it talks to the kernel only through system calls and pseudo-filesystems like `/proc`. systemd is PID 1 and supervises our service.
**Fallback:** if clamd shows `loading`, say the signature database is being loaded into memory and continue — the hash engine is active.

### 2. Detection + IPC — 2 min (the wow moment)
```bash
kavix eicar ~/Downloads          # harmless industry-standard test file
# → desktop notification appears
kavix events --limit 5
ss -xp | grep -E 'kavix|clamd'
```
**Say:** walk the path on the slide: the **kernel** raises an inotify event → **watcher thread** → bounded **producer–consumer queue** → a **scan worker thread** opens the file and passes the **file descriptor** to clamd over a Unix socket (SCM_RIGHTS) — clamd never needs permission to read your files → the **db-writer thread** stores the event → the daemon **publishes** it over another Unix socket → `kavix-notify` shows it via D-Bus. Three different IPC mechanisms in one second.
**Fallback:** no popup → run `kavix events --follow` in the second terminal and repeat.

### 3. Fortified — 1.5 min
```bash
sudo kavix quarantine <EVENT_ID>
ls /var/lib/kavix-quarantine          # as normal user → Permission denied
sudo ls -l /var/lib/kavix-quarantine  # payload mode ---------- (0000)
systemd-analyze security kavixd | tail -1
```
**Say:** destructive actions only through sudo with typed confirmation; the daemon runs as an unprivileged user with exactly two Linux capabilities, sandboxed by systemd — show the exposure score.

### 4. Processes — 2 min
```bash
bash demos/fake_miner.sh             # harmless: copies `yes` to /tmp, hides its name, burns CPU
kavix ps --suspicious
kavix inspect <PID>
sudo kavix terminate <PID>           # type the PID to confirm
python3 demos/zombie_demo.py &       # creates zombies
kavix ps --tree | less
```
**Say:** `inspect` shows PCB fields read straight from `/proc/PID/stat` and `status`: state, parent, threads, CPU time, nice. Indicators: binary in `/tmp`, deleted-while-running, kernel-thread name masquerade, CPU hog. Termination uses a **pidfd**, so the PID can't be recycled between confirmation and the signal. Zombies = exited children whose parent never called `wait()`; kill the parent and they are re-parented (to init or the nearest subreaper) and reaped.

### 5. Threads — 1 min
```bash
kavix ps --threads $KPID
```
Slide: `docs/results/bench_threads.png`.
**Say:** each row is a kernel-schedulable thread with its own TID. Workers scale because `hashlib` and socket waits release the GIL — show the measured speedup and where it flattens.

### 6. CPU scheduling — 1.5 min
```bash
kavix sched $KPID --threads
```
Slide: `docs/results/bench_sched.png` table.
**Say:** scan workers switch *themselves* to `SCHED_IDLE` — a priority even lower than nice 19, so normal work almost always wins the CPU — while the IPC thread stays normal so the CLI stays responsive. The kernel's fair scheduler is EEVDF since Linux 6.6. In our experiment, pinning a foreground job and a scan to one CPU, `SCHED_OTHER` scanning slowed the foreground job by X %, `SCHED_IDLE` by only Y % (use your real numbers).

### 7. Deadlock — 2 min
```bash
python3 demos/deadlock_demo.py &      # two processes lock A→B and B→A with flock()
kavix deadlock
sudo kavix terminate <VICTIM_PID>
python3 demos/deadlock_demo.py --ordered   # same work, global lock order → no deadlock
```
**Say:** Kavix reads `/proc/locks`, builds a **wait-for graph**, finds the cycle with DFS, verifies all four **Coffman conditions**, and picks a victim with the least CPU time. `flock()` gets no deadlock check from the kernel (POSIX `fcntl` locks can get `EDEADLK`), so these processes would hang forever. Prevention = break circular wait with lock ordering. Our own daemon is designed deadlock-free (single DB writer, global lock order, no lock held during I/O) and systemd's watchdog restarts it if a thread ever hangs.

### 8. Audit + dashboard — 1 min
```bash
kavix audit
kavix top            # q to quit
```
**Say:** fortification is measurable: sysctl hardening, ASLR, SUID baseline diff, listening sockets.

### 9. Close — 30 s (slide)
Honest limits: signature-based, watched folders only, heuristics flag but don't convict. Future: fanotify on-access blocking, eBPF, AppArmor profile, YARA.

---

## Viva questions you should expect

| Question | Short answer |
|---|---|
| Did you build an antivirus? | No — detection reuses ClamAV's engine and signatures plus our hash list. Our work is the OS integration: daemon, threads, IPC, scheduling, process and deadlock analysis, packaging into a distribution. |
| Is it real-time protection? | It reacts within about a second for watched folders using inotify; it doesn't block file access. True on-access blocking needs fanotify (future work). |
| Why threads and not processes? | Workers share the queue and config cheaply; context switches between threads of one process are cheaper; the GIL is released during hashing and socket waits, so we still get parallelism. We measured it. |
| What is a bounded buffer and why bounded? | A fixed-size queue between producers and consumers; bounded so a flood of file events can't exhaust memory — producers time out and drop instead of blocking forever. |
| How does fd passing keep least privilege? | The kernel checks permission when *our* daemon opens the file; clamd receives an already-open descriptor and never needs read access to user files. |
| Why not run kavixd as root? | A bug would hand an attacker the whole system. It runs as `kavix` with only `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`, cannot write outside its state dir, and the socket offers no privileged operations. |
| How do you stop someone using your socket to kill processes? | The socket has no kill/delete operations at all. Actions run in the CLI under sudo. We identify callers with `SO_PEERCRED`, which the kernel fills in and the client can't fake. |
| What scheduling algorithm does Linux use? | The fair class uses EEVDF (since 6.6; CFS before). Real-time classes FIFO/RR sit above it; IDLE below everything. |
| SCHED_IDLE vs nice 19? | Both are background-friendly, but SCHED_IDLE is lower still: the kernel gives it the smallest possible weight, so any normal task preempts it and it mostly runs on otherwise idle CPU time. Our benchmark shows the difference. |
| How is your detector different from avoidance (Banker's)? | Banker's needs maximum claims in advance and avoids unsafe states; we do detection + recovery on a running system where claims are unknown. |
| How do you avoid deadlock in your own daemon? | Prevention: single SQLite writer, one global lock order, never hold a lock during I/O or queue operations, timeouts everywhere; watchdog as recovery. |
| Zombie vs orphan? | Zombie: dead child not yet reaped by its parent. Orphan: live child whose parent died; it's adopted by init or a subreaper, which reaps it later. |
| What's a pidfd and why use it? | A file descriptor that refers to one specific process; signalling through it can't hit a different process that reused the same PID. |
| Why direct `/proc` parsing instead of psutil? | It's the kernel's own view of the PCB; it shows we understand the data, and keeps the system dependency-free. |
| What happens without internet? | Signatures are baked into the ISO at build time; the hash engine works offline; updates resume when online. |
