# Kavix Linux — Delivery Plan (Tue 8 Dec → Sat 12 Dec 2026)

**Assumption:** final demo/submission on **Sat 12 Dec**. If yours is **Friday**, use the compressed plan at the bottom.

Two tracks run in parallel from tonight:
- **Track A — Code** (Claude Code inside the Kali VM, milestones M0–M5, M7)
- **Track B — ISO pipeline** (M6). Start a plain test build tonight so the slow, network-heavy part is proven early, not discovered on Friday night.

## Day 0 — Tue 8 Dec (tonight, ~3 h)

**VM setup (you):**
- Kali VM (dev + build): 4 vCPU, 8 GB RAM (6 GB minimum), **80 GB disk**, NAT network. Take a VMware snapshot named `clean-base`.
- `sudo apt update && sudo apt full-upgrade -y`, then `sudo apt install -y git make python3-pytest clamav clamav-daemon clamav-freshclam clamdscan libnotify-bin strace sqlite3`
- `sudo freshclam` (first signature download takes a while), then `sudo systemctl enable --now clamav-daemon`
- Install Claude Code **inside Kali** and sign in. Create the repo (`~/Kavix-Linux`), unzip this kit into it, `git init`, first commit, push to your private GitHub repo.

**Claude Code:** run `docs/prompts/M0-bootstrap.md`.
**Before bed:** run **Phase A** of `docs/prompts/M6-iso.md` (plain Kali snapshot build in `~/kavix-build`). Let it download overnight.

✅ **Gate D0:** `make test` runs (0 tests is fine), `PYTHONPATH=src python3 -m kavix --help` prints help, ISO Phase A is running.

## Day 1 — Wed 9 Dec
- Morning: check Phase A ISO. Boot it in a new VMware VM for 5 minutes. If it failed, paste the log tail to Claude Code and fix the pipeline **today**.
- **M1 — core + scanner** (`M1-core-scanner.md`).

✅ **Gate D1** (before install, use the dev wrapper `scripts/kx`): `scripts/kx eicar /tmp/kt && scripts/kx scan /tmp/kt` reports infected via **hash and clamd**; `--threads 1` and `--threads 4` both work; `sudo scripts/kx quarantine /tmp/kt/eicar-test.com` moves it into the vault and `ls /var/lib/kavix-quarantine` as normal user → *Permission denied*.

## Day 2 — Thu 10 Dec  (MVP day)
- **M2 — daemon, IPC, watcher, notifications, systemd** (`M2-daemon-ipc-notify.md`).
- **M3 — processes** (`M3-processes.md`).

✅ **Gate D2 = MVP (the project is now passable even if everything else fails):**
- `sudo make install && sudo make postinst` on the VM; `systemctl status kavixd` active.
- `kavix eicar` into `~/Downloads` → desktop notification within ~3 s → `kavix events` shows it.
- `kavix ps --threads $(systemctl show -p MainPID --value kavixd)` shows worker threads with policy `IDLE`.
- `demos/fake_miner.sh` → sentinel flags K-PROC-002/003/004 (and 001 after the binary is deleted) → `sudo kavix terminate PID` works with typed confirmation.
- `systemd-analyze security kavixd` score recorded.
- **Take a VMware snapshot `mvp-green` and commit + push.**

## Day 3 — Fri 11 Dec
- Morning: **M4 — deadlock, scheduling, benchmarks** (`M4-deadlock-sched-bench.md`).
- Afternoon: **M5 — audit, hardening, `kavix top`** (`M5-fortify-dashboard.md`). If behind, do audit only; skip `top`.
- **18:00 code freeze.** Run **Phase B** of `M6-iso.md` (Kavix ISO). Builds reuse the package cache from Phase A, so this one is faster.

✅ **Gate D3:** deadlock demo detected with the correct cycle; `bench threads` and `bench sched` CSVs in `docs/results/`; `kavix audit` prints a score; Kavix ISO build started (or done).

## Day 4 — Sat 12 Dec
- Morning: boot the Kavix ISO in a **fresh** VM (5 GB RAM) and run the acceptance checklist below. Fix only blockers; rebuild if needed.
- **M7 — evidence + README** (`M7-evidence-readme.md`): screenshots, strace table, bench charts, README.
- Afternoon: slides, then rehearse `docs/DEMO.md` **twice** with a timer. Restore VMs to their snapshots before the real demo.

---

## Priority and cut order (if behind, cut from the bottom)
1. Scanner + daemon + watcher + notifications + systemd (MVP)
2. Processes: ps/inspect/terminate + sentinel + fake miner demo
3. ISO with Kavix inside (Plan B below if it fails)
4. Deadlock detector + demo
5. `kavix sched` + `bench sched` + `bench threads`
6. `kavix audit` + sysctl hardening
7. `kavix top` dashboard
8. Branding beyond wallpaper/motd, `--dot` graphs, extra hardening directives
9. Stretch: YARA engine, `.deb` package

## Plan B per risk
| Risk | Early warning | Plan B |
|---|---|---|
| ISO build fails / too slow | Phase A not done by Wed noon | Smaller package list (`kali-linux-core`), local apt cache (`apt-cacher-ng`), build overnight. Last resort: demo on the installed VM ("Kavix installed on Kali") + show Phase A ISO and build logs — say so honestly. |
| clamd not ready in demo (RAM, slow load) | `kavix status` shows `loading` > 2 min | Hash engine still detects EICAR offline. Give the VM more RAM. Start the VM 5 min before the demo. |
| No internet in lab | freshclam fails | Signatures are baked into the ISO at build time; hash engine works offline. |
| Notifications don't appear | no popup in live session | Run `kavix events --follow` in a side terminal; the IPC story still holds. |
| `Type=notify` restart loops | unit flaps in `journalctl -u kavixd` | Switch to `Type=simple`, remove `WatchdogSec`. |
| Hardening directive breaks daemon | tests fail after adding it | Remove that one directive, record it as "tested, not compatible". |

## Acceptance checklist (run on VM after `make install`, then again on the booted ISO)
- [ ] `kavix --help`, `kavix status` (daemon active, clamd ready, signatures dated)
- [ ] `systemctl is-enabled kavixd clamav-daemon` → enabled; `systemctl status kavixd` → active
- [ ] Clean file scan → clean; EICAR scan → infected (hash + clamd), event recorded
- [ ] EICAR into `~/Downloads` → notification + `kavix events` entry
- [ ] `sudo kavix quarantine` / `kavix vault` / `sudo kavix restore` work; normal user cannot list the vault
- [ ] `kavix ps --tree`, `kavix inspect`, `kavix ps --threads $(systemctl show -p MainPID --value kavixd)` (IDLE workers)
- [ ] `demos/fake_miner.sh` flagged; `sudo kavix terminate` with typed confirmation; refuses PID 1
- [ ] `demos/zombie_demo.py` flagged K-PROC-005
- [ ] `demos/deadlock_demo.py` → `kavix deadlock` shows the cycle; `--ordered` shows none
- [ ] `kavix sched <pid>`; `kavix audit` score; `sysctl kernel.dmesg_restrict` = 1
- [ ] `systemd-analyze security kavixd` exposure recorded
- [ ] ISO only: boots with no access to the repo or build host; Kavix menu entries + wallpaper present
- [ ] ISO only: `sha256sum -c` passes for the ISO checksum file

## If you are a team
- Member 1: drives Claude Code (Track A).
- Member 2: VMs, ISO pipeline, acceptance testing (Track B).
- Member 3: report, slides, evidence capture, demo rehearsal.

## Compressed plan for a Friday deadline
- Wed: M1 + M2. Thu: M3 + M4 (deadlock only) and **code freeze 16:00 → Phase B ISO overnight**. Fri morning: ISO acceptance + slides. Skip M5 except the sysctl drop-in; skip `bench sched` if needed (keep `bench threads`).
