# Kavix Linux: speaker guide

Slides: `docs/presentation/Kavix-Linux-OS-PBL.pptx` (15 slides, notes on every slide; opens in WPS Office).
Web version: `docs/presentation/web/index.html` (14 slides, press **S** for notes; no Security Center slide yet).
Team: [team names]. Time limit: [time limit].
The presenter split below assumes three people. Replace `[Member A/B/C]` with names, or give everything to one name if you present alone.
Aim for about 30 seconds per slide, plus the live demo on slide 12.

| Slides | Presenter | Topic |
|---|---|---|
| 1–5 | [Member A] | Intro, problem, architecture, concept map |
| 6–10 | [Member B] | Processes, threads, scheduling, deadlock, protection |
| 11–15 | [Member C] | Security Center, live demo, bug story, limits, questions |

---

### 1. Kavix Linux ([Member A])
- Kali Linux plus a built-in security daemon
- CS 330 project: every feature uses a course concept
- It really runs on our Kali VM; you'll see it live

**Q:** Is Kavix a new operating system? **A:** No. It's a Kali-based distribution: the same kernel, plus our daemon, CLI, settings and packaging.

### 2. Kali attacks. Who defends Kali? ([Member A])
- Kali is built for testing other systems
- Nothing in it watches the machine itself
- Our question: what does an OS need to defend itself?

**Q:** Doesn't Linux already have antivirus? **A:** ClamAV exists, but it isn't wired into Kali. We integrate it with the OS: a daemon, threads, IPC and alerts.

### 3. One daemon, five protections ([Member A])
- One service, `kavixd`, plus the `kavix` command
- Five protections: scan, sentinel, deadlock, audit, alerts
- It only reports; a human acts with sudo

**Q:** Why not delete malware automatically? **A:** Heuristics can be wrong. Deleting or killing the wrong thing is worse than an alert, so a person decides.

### 4. A file's journey in 6 steps ([Member A])
- The kernel's inotify reports a finished file
- Watcher thread → bounded queue → scan threads → DB thread
- A desktop pop-up in about one second

**Q:** Is this real-time protection? **A:** It reacts within about a second for watched folders, but it doesn't block access. Blocking would need fanotify.

### 5. Course chapters inside Kavix ([Member A])
- Six chapters, each with a place in the code
- Each one has a command that shows it
- The next five slides go through them one by one

**Q:** Which part is the OS structure? **A:** A user-space daemon supervised by systemd (PID 1), talking to the kernel only through system calls and `/proc`.

### 6. Processes: reading the PCB from /proc ([Member B])
- `/proc/PID/stat` shows PCB fields: state, parent, CPU time
- 5 rules, K-PROC-001 to 005
- Fake miner: rules 1 to 4 at 102% CPU; zombie demo: rule 5

**Q:** What's a zombie? **A:** A child that has exited but whose parent hasn't called `wait()` yet. It holds only a PID and an exit status.

### 7. Threads: bounded producer–consumer queue ([Member B])
- 1 producer (kx-watch), 4 consumers (kx-scan-1..4)
- The queue holds at most 256 files; when it's full we drop the file, not memory
- One global lock order, so the daemon itself can't deadlock

**Q:** Python has the GIL. Why use threads? **A:** Hashing and socket waits release the GIL, so the scan threads still overlap their work.

### 8. CPU scheduling: SCHED_IDLE ([Member B])
- Scan threads switch themselves to SCHED_IDLE
- Measured: +118.5% slowdown with SCHED_OTHER vs +1.2% with SCHED_IDLE
- Numbers from the development machine, [Kali numbers if collected]

**Q:** SCHED_IDLE vs nice 19? **A:** SCHED_IDLE gets the smallest possible weight, lower than nice 19, so almost any normal task preempts it.

### 9. Deadlock: wait-for graph ([Member B])
- P1 holds A and waits for B; P2 holds B and waits for A
- All 4 Coffman conditions; victim = least CPU time (25883)
- `--ordered` uses one lock order, so no deadlock

**Q:** Detection or avoidance? **A:** Detection and recovery. Banker's algorithm needs maximum claims in advance, which a running system doesn't know.

### 10. Protection: least privilege ([Member B])
- Runs as user `kavix` with only 2 capabilities
- systemd sandbox plus 15 sysctl hardening settings
- `kavix audit`: 100/100 on Kali (the firewall check needs sudo)

**Q:** Why not run as root? **A:** A bug in a root daemon gives away the whole system. Ours can read files and `/proc`, and nothing more.

### 11. Kavix Security Center ([Member C])
- `kavix top`: the whole system on one screen, live
- Threat feed and suspicious processes at the top; scan queue (0/256), IDLE scan threads and deadlock monitor below
- Read-only: to act, a person still runs `sudo kavix …`

**Q:** Can you kill a process from the dashboard? **A:** No, on purpose. It only shows; terminating needs `sudo kavix terminate PID` with a typed confirmation.

### 12. Live demo on Kali ([Member C])
- Status → EICAR pop-up → fake miner → deadlock
- EICAR is a harmless standard test file
- If anything fails, point to the screenshots

**Q:** Is EICAR real malware? **A:** No. It's a harmless text string that every antivirus agrees to detect, so detection can be tested safely.

### 13. What went wrong: AppArmor ([Member C])
- Plan: pass the open file descriptor to clamd
- Our sandbox's mount namespace caused AppArmor to deny it ("disconnected path")
- Fix: send the bytes instead (INSTREAM)

**Q:** What's a mount namespace? **A:** A private view of the filesystem mounts for a process. systemd's sandbox gives one to our daemon.

### 14. Honest limits and next steps ([Member C])
- Signature-based; watched folders only; the rules are heuristics
- ISO build script ready but not built (needs 40 GB); `.deb` installs today
- Next: fanotify, eBPF, AppArmor profile, YARA

**Q:** Do you have a bootable USB? **A:** Not yet. The build script is ready but needs 40 GB of disk; that is the next step.

### 15. Thank you ([Member C])
- Code, tests and docs are on GitHub
- Invite questions; anyone can answer any slide

**Q:** How did you test it? **A:** 48 unit tests run with `make test`, plus integration tests on the Kali VM with `make test-kali`.
