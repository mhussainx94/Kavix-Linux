# M0 — Bootstrap (no features yet)

## Goal
Know the exact environment, then create a clean, testable skeleton that later milestones fill in.

## Read first
`CLAUDE.md`, `docs/ARCHITECTURE.md` (§12, §14, §15, §17), `docs/PLAN.md`.

## Step 1 — Environment report (read-only, run these and summarise in a table)
- `uname -r`, `cat /etc/os-release`, `python3 --version`, `systemd --version | head -1`, `nproc`, `free -h`, `df -h ~`
- `python3 -c "import tomllib, socket, os, signal; print(hasattr(socket,'send_fds'), hasattr(os,'pidfd_open'), hasattr(signal,'pidfd_send_signal'), hasattr(os,'SCHED_IDLE'))"`
- `systemctl is-active clamav-daemon`; from `/etc/clamav/clamd.conf`: `LocalSocket`, `LocalSocketMode`, `ConcurrentDatabaseReload`; `ls -l` of the socket; `ls -l /var/lib/clamav`
- `apt-cache policy clamav clamav-daemon clamav-freshclam clamdscan libnotify-bin strace sqlite3 python3-pytest python3-matplotlib python3-pil python3-yara` (installed? candidate?)
- `test -e /proc/self/sched && echo has_sched_debug`; `head -5 /proc/locks`; `lslocks --help | grep -i blocker`
- `id`; does `sudo -n true` work without a password?

Flag anything that contradicts `docs/ARCHITECTURE.md` (e.g. missing `send_fds`, different clamd socket path, socket mode not 666).

## Step 2 — Skeleton
Create the layout from ARCHITECTURE §17 with empty-but-importable modules. Specifically:
- `src/kavix/__init__.py` (`__version__ = "0.1.0"`), `__main__.py`, `cli.py`: argparse with **every** subcommand and flag from ARCHITECTURE §14 registered; unimplemented ones print `not implemented yet (Mx)` and exit 2. `kavix --version` works.
- `src/kavix/ui.py`: colour helpers (off when not a TTY or `NO_COLOR` set), `table(rows, headers)`, `banner()` with an **original** ASCII "KAVIX" logo and tagline "OS-level defence for Kali".
- `src/kavix/config.py`: defaults exactly as ARCHITECTURE §15; load TOML if the file exists; `KAVIX_CONFIG` env override; type/range validation; unknown keys → warning.
- `scripts/kx`: dev wrapper that runs the CLI from `<repo>/src` (repo path resolved from the script's own location). Note `python3 -I` ignores `PYTHONPATH`, so insert the src path into `sys.path` explicitly (e.g. via `-c`) if you keep `-I`. Must work as `scripts/kx …` and `sudo scripts/kx …`. Add `scripts/kxd` the same way for running the daemon in the foreground (used from M2).
- `make dev-config` → writes `dev/kavix-dev.toml` with every path pointed into `./dev/` (socket, db, vault, watch dir `./dev/watch`).
- `Makefile` targets: `test`, `test-kali`, `lint` (`python3 -m compileall -q src tests`), `dev-config`, `clean`; stubs for `install`, `uninstall`, `postinst`, `iso-stage` that print "implemented in M2/M6".
- `pyproject.toml`: project metadata + `[tool.pytest.ini_options]` (testpaths, `integration` marker).
- `.gitignore` covering everything listed in CLAUDE.md → Git.
- `README.md` placeholder (title, one-line pitch, "work in progress").

## Step 3 — Fixtures from this kernel
Save into `tests/fixtures/proc/`:
- `self_stat.txt`, `self_status.txt` from a normal process.
- `weird_comm_stat.txt`: a process whose comm contains a space and `)` (copy `/bin/sleep` to a temp file named `a) b`, run it, capture its stat, kill it).
- `locks_sample.txt`: current `/proc/locks`.
- `net_tcp.txt`: current `/proc/net/tcp`.

## Step 4 — Tests
- `tests/unit/test_cli.py`: `--help` and `--version` exit 0; an unimplemented command exits 2.
- `tests/unit/test_config.py`: defaults load; a bad value is rejected; `KAVIX_CONFIG` override works.

## Gate (paste real output)
- [ ] `make lint && make test` pass
- [ ] `scripts/kx --version` and `scripts/kx --help` work; `sudo scripts/kx --version` works
- [ ] `git status --short` shows only intended project files (no `dev/`, no caches)
- [ ] Environment table delivered, with any contradictions flagged

Stop after the report. Suggested commit: `chore: bootstrap Kavix skeleton, config, CLI stubs, fixtures`.
