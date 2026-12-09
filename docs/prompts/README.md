# Claude Code milestone prompts

Run Claude Code **inside the Kali VM**, from the repo root. `CLAUDE.md` loads automatically every session.

For each milestone, start a fresh session (or `/clear`) and type:

```
Execute docs/prompts/M1-core-scanner.md
```

Claude Code plans, builds, tests, and stops at the gate with a report. Check the gate yourself, commit, push, then move to the next file.

> **Status:** Kavix v0.1 already implements M0–M5 and passed its tests. Start with
> `NEXT-verify-on-kali.md`, then `M6-iso.md` (or just run `iso/build-iso.sh --smoke`, then `iso/build-iso.sh`),
> then `M7-evidence-readme.md`. The M0–M5 files stay as the design record and for fixes.

| File | Day | Outcome |
|---|---|---|
| `M0-bootstrap.md` | Tue night | Environment report, repo skeleton, CLI stub, fixtures |
| `M6-iso.md` — Phase A | Tue night | Plain Kali snapshot ISO building overnight (pipeline proof) |
| `M1-core-scanner.md` | Wed | Engines (hash, clamd fd-passing, clamscan), threaded scanner, EICAR, vault |
| `M2-daemon-ipc-notify.md` | Thu | kavixd, Unix-socket IPC, inotify watcher, notifications, systemd, `make install` |
| `M3-processes.md` | Thu | `/proc` parsing, ps/inspect/terminate, sentinel indicators, demos |
| `M4-deadlock-sched-bench.md` | Fri AM | Deadlock detector + demo, scheduling inspector, benchmarks |
| `M5-fortify-dashboard.md` | Fri PM | sysctl hardening, `kavix audit`, `kavix top` |
| `M6-iso.md` — Phase B | Fri 18:00 | Kavix ISO |
| `M7-evidence-readme.md` | Sat | Evidence, charts, portfolio README |

If a session runs long, say: "Summarise progress against the gate, then continue." If it drifts out of scope, say: "Stop. Re-read CLAUDE.md rules and the milestone scope."
