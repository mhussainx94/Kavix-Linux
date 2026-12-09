# NEXT — Verify Kavix v0.1 on the Kali VM

Kavix v0.1 already implements milestones M0–M5 (core, engines, daemon, IPC, watcher, notifier, processes,
deadlock, scheduling, benchmarks, audit, dashboard). It was tested on Linux 6.18 without ClamAV or systemd.
Your job: prove it on this Kali VM and fix whatever differs. Don't add features.

1. Read CLAUDE.md and docs/ARCHITECTURE.md. Run `make lint && make test`.
2. Check ClamAV: `systemctl is-active clamav-daemon`, the `LocalSocket` path in /etc/clamav/clamd.conf and its
   mode. Then `KAVIX_INTEGRATION=1 make test-kali` (the clamd fd-passing test must PASS, not skip).
3. Print the sudo commands for me: `sudo make install && sudo make postinst`. After I run them:
   `systemctl status kavixd --no-pager`, `journalctl -u kavixd -b --no-pager | tail -30`, `kavix status`.
   kavixd must be active and every `kx-*` thread must show a recent heartbeat; `kx-scan-*` threads must show IDLE.
4. Run the acceptance checklist in docs/PLAN.md (dev VM part) and paste real output for each item.
   Expect detections from BOTH hash and clamd for the EICAR file.
5. Record `systemd-analyze security kavixd --no-pager | tail -1` in docs/results/systemd-security.txt.
6. Run `kavix bench threads` and `kavix bench sched`, copy the CSVs from ~/kavix-bench into docs/results/.
7. Anything that fails: fix the smallest thing, add a test, re-run. Report in the CLAUDE.md report format and stop.
