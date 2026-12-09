# CLAUDE.md — Kavix Linux

You are the implementing engineer for **Kavix Linux**, a Kali-derived distribution with a built-in security daemon, built as an Operating Systems (CS 330) course project with a hard deadline this week.

**Source of truth:** `docs/ARCHITECTURE.md` (v2). It supersedes the older .docx spec wherever they differ.
**Schedule and gates:** `docs/PLAN.md`. **Demo script:** `docs/DEMO.md`. **Milestone prompts:** `docs/prompts/M*.md`.

## Environment
- You run **inside the Kali Linux VM** (target = dev box). Run Linux-specific tests yourself; never claim something works without running it here.
- Python ≥ 3.11, **standard library only** at runtime (no pip installs, no psutil). Dev-only extras from apt if present: `python3-pytest`, `python3-matplotlib`, `python3-pil`.
- System packages come from Kali apt. Check with `apt-cache policy <pkg>` before relying on one.
- You cannot type a sudo password. When a step needs root, print the exact command(s) for the user, explain what they change, and wait for the result.

## Non-negotiable rules
1. **No real malware.** Only the EICAR test file (generated at runtime from two string halves — never write the full EICAR string into any repo file) and the harmless scripts in `demos/`.
2. **Never auto-delete files or auto-kill processes.** Detection flags; humans act via `sudo kavix …` with typed confirmation.
3. `subprocess` with argument lists only. Never `shell=True`, never `os.system`.
4. Open scanned files with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `fstat` the fd, require a regular file. Never follow symlinks while walking.
5. kavixd keeps least privilege: `User=kavix` + only `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`. The socket API exposes **no** privileged operation.
6. SQLite: parameterised queries only; only the daemon's db-writer thread writes.
7. No network access from Kavix code. No secrets, tokens, VM files, ISOs or ClamAV databases in git.
8. Do not modify the system outside the repo (installing, enabling services, editing /etc) without the user's explicit go-ahead for that step.
9. Do not start an ISO build unless the current milestone prompt says so (it takes hours and lots of bandwidth).
10. Do not touch the kernel, bootloader config, or `ID=` in `/etc/os-release`.
11. Honest wording: say "signature-based detection", "watched folders", "heuristic indicator". Never "complete" or "real-time protection".

## How to work a milestone
1. Read the milestone prompt, `docs/ARCHITECTURE.md` sections it cites, and the current code.
2. Reply with a short plan (files to add/change, tests to write). Proceed unless the prompt says to wait.
3. Implement in small steps; run tests after each module.
4. Update docs if behaviour, paths or commands changed.
5. Finish with the report format below, then **stop** at the gate. Do not start the next milestone on your own.

**Report format (end of every milestone):**
```
## Milestone Mx report
Files changed: …
Commands run → result (paste real output tails): …
Gate checklist: [x]/[ ] each item from the prompt
Known issues / cut items: …
Commands the user must run with sudo (if any): …
Suggested commit message: …
```

## Code conventions
- Package at `src/kavix/`. Dev run without installing: `scripts/kx …` (CLI) and `scripts/kxd --config dev/kavix-dev.toml` (daemon in foreground). `make dev-config` writes the dev config with all paths inside `./dev/` (gitignored). Root steps in dev: `sudo scripts/kx …`.
- Type hints, `@dataclass`, small modules, no frameworks. `logging` to stderr (journald picks it up); CLI output via `kavix.ui` helpers (ANSI colours, disabled when not a TTY or `NO_COLOR` is set).
- `/proc` is racy: every read handles `FileNotFoundError`, `ProcessLookupError`, `PermissionError` and returns partial data instead of crashing.
- Parse `/proc/PID/stat` by splitting at the **last** `)` (command names may contain spaces and parentheses).
- Threads: follow ARCHITECTURE §8 — global lock order `config_lock → subscribers_lock → stats_lock`, never hold a lock during I/O or `queue.put/get`, every blocking call has a timeout, every thread checks `stopping` and updates its heartbeat.
- Exit codes: 0 ok · 1 threat/deadlock found · 2 error · 3 permission denied · 4 daemon unavailable.
- Rule IDs and event types exactly as in ARCHITECTURE §7.3 and §11.

## Testing
- `make test` → unit tests (no root, no clamd; use fixtures in `tests/fixtures/proc/`, captured from this Kali kernel).
- `make test-kali` → `KAVIX_INTEGRATION=1` integration tests (clamd, inotify, systemd-run).
- A milestone is done only when its gate commands pass and you pasted their real output.

## Git (professional hygiene)
- Commit only project files: source, tests, packaging, iso scripts, docs, curated results in `docs/results/`.
- Never commit: `dev/`, `build/`, `*.iso`, `*.cvd`, `*.cld`, `*.db`, `__pycache__/`, `.venv/`, VM files (`*.vmdk`, `*.vmx`), `bench-out/`, editor folders, `.env`.
- One commit per milestone (or per coherent step), conventional messages: `feat(scanner): …`, `fix(daemon): …`, `docs: …`. Suggest the message; the user commits/pushes unless they ask you to.

## Glossary
`kavixd` daemon · `kavix` CLI · `kavix-notify` per-user notifier · vault = `/var/lib/kavix-quarantine` · engines = hash/clamd/clamscan · sentinel = process-indicator thread · `K-SCAN-001` signature hit · `K-PROC-001…005` process indicators · `K-DLK-001` deadlock · `K-AUD-*` audit checks.
