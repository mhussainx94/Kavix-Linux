# Kavix Linux

**A customized Kali-based Linux distribution that defends itself.** A built-in security daemon scans new files for malware, flags suspicious programs such as hidden cryptominers, detects deadlocked processes and raises desktop alerts. Every part is built on a core operating-systems concept: processes, threads, IPC, CPU scheduling and deadlocks.

CS 330 Operating Systems · Project-Based Learning

![Kavix Linux system architecture](docs/images/kavix-architecture.png)

## What it does → which OS concept

| Feature | How it works | OS concept |
|---|---|---|
| Malware alert within ~1 s of a download | the kernel reports finished files via **inotify**; a watcher thread queues them | IPC (kernel events) |
| Multi-threaded scanning | **bounded producer–consumer queue** feeding N worker threads | Threads |
| Scans never slow you down | each scan thread switches itself to **SCHED_IDLE** | CPU scheduling |
| ClamAV without giving it your files | the daemon opens the file and passes the **file descriptor** over a Unix socket (SCM_RIGHTS) | IPC |
| Process sentinel | reads the **process table from `/proc`** (no libraries): deleted binaries, fake kernel-thread names, CPU hogs, zombies | Processes |
| Safe termination | **pidfd** + typed confirmation, never kills PID 1, kernel threads or your shell | Processes, signals |
| Deadlock detector | `/proc/locks` → **wait-for graph** → DFS cycle detection → Coffman check → victim | Deadlocks |
| Daemon that can't deadlock itself | single DB-writer thread, global lock order, timeouts, systemd **watchdog** | Deadlocks, threads |
| Least privilege | runs as user `kavix` with 2 Linux capabilities in a systemd sandbox | OS structure / security |
| Fortified | kernel hardening sysctls + `kavix audit` score + root-only quarantine vault | Security |

## Quick start (Kali VM)

```bash
sudo apt install -y clamav clamav-daemon clamav-freshclam libnotify-bin python3-pytest
sudo freshclam && sudo systemctl enable --now clamav-daemon
git clone <this repo> && cd Kavix-Linux
make test                        # unit tests
sudo make install && sudo make postinst
kavix status
kavix-notify &                   # desktop alerts (starts automatically at next login)
```

## Demo in 2 minutes

```bash
kavix eicar ~/Downloads                          # harmless test file → desktop alert
kavix events
sudo kavix quarantine <EVENT_ID>                 # into the root-only vault
bash /usr/share/kavix/demos/fake_miner.sh        # harmless simulated cryptominer
kavix ps --suspicious && sudo kavix terminate <PID>
python3 /usr/share/kavix/demos/deadlock_demo.py &
kavix deadlock                                   # cycle, Coffman conditions, suggested victim
kavix sched $(systemctl show -p MainPID --value kavixd) --threads
kavix audit
kavix top                                        # Kavix Security Center (curses, read-only)
```

## All commands

| Command | Does |
|---|---|
| `kavix status` | daemon, engines, signatures, threads (with scheduling policy), event counts |
| `kavix scan PATH… [--threads N] [--engine hash\|clamd\|clamscan]` | multi-threaded scan |
| `kavix eicar [DIR]` | writes the harmless EICAR test file |
| `kavix events [-f] [--severity S]` | history / live feed |
| `sudo kavix quarantine ID\|PATH` · `sudo kavix restore QID` · `sudo kavix vault` | quarantine vault |
| `kavix ps [--tree\|--suspicious\|--threads PID]` · `kavix inspect PID [--scan]` | processes from `/proc` |
| `sudo kavix terminate PID` | guarded termination |
| `kavix sched [PID] [--threads]` | scheduling inspector |
| `kavix deadlock [--watch] [--dot FILE]` | deadlock detection |
| `kavix audit` | hardening posture score |
| `kavix bench threads\|sched` | experiments for the report (CSV in `~/kavix-bench`) |
| `kavix top` | dashboard |

## Build the bootable ISO / USB

```bash
sudo apt install -y git live-build cdebootstrap curl
iso/build-iso.sh --smoke         # first: plain Kali build to prove the pipeline
iso/build-iso.sh                 # then: the Kavix ISO (+ .sha256)
```
No 40 GB for the ISO build? Run `make deb` and install `dist/kavix_<version>_all.deb` with `sudo apt install ./dist/kavix_*_all.deb` (see [docs/ISO.md](docs/ISO.md)).

Write the ISO to a USB stick (8 GB+) with balenaEtcher or Rufus in DD mode, or boot it in VMware with 5 GB RAM.

## Report and demo

- [docs/DEMO.md](docs/DEMO.md): the 12-minute demo script and viva questions
- [docs/ISO.md](docs/ISO.md): how to build, test and write the bootable ISO to USB
- `scripts/collect-results.sh`: run on Kali after install to save real results in `docs/results/kali/`

## Develop

```bash
make dev-config && scripts/kxd --config dev/kavix-dev.toml   # daemon in the foreground, everything under ./dev
KAVIX_CONFIG=dev/kavix-dev.toml scripts/kx status             # CLI from the repo
make test && KAVIX_INTEGRATION=1 make test-kali
```
Python 3.11+ standard library only. Layout: `src/kavix` (code) · `packaging/` (systemd, desktop, sysctl, signatures) · `iso/` (live-build) · `demos/` · `tests/` · `docs/` (architecture, plan, demo script).

## Honest limits

Signature-based detection (ClamAV + a hash list) misses brand-new malware. The watcher covers configured folders (non-recursive) and alerts after a file is written; it does not block access. Process indicators are heuristics: they flag, a human decides. Kavix never deletes files or kills processes on its own.

## Authors · License

_To be filled in by the team._
