# M7 — Evidence pack and portfolio README

## Goal
Turn the working system into material for the report, the slides and a GitHub portfolio — using only real outputs.

## Part A — Evidence
- `scripts/collect_evidence.sh` (run on the installed VM or the live ISO; no sudo unless the user runs it with sudo) saves to `docs/results/evidence-<YYYYMMDD>/`:
  `kavix --version`, `kavix status`, `systemctl status kavixd --no-pager`, `systemd-analyze security kavixd --no-pager`, `kavix ps --threads <kavixd pid>`, `kavix sched <kavixd pid> --threads`, `kavix audit`, `kavix events --limit 50 --json` (paths only, no file contents), `strace -c -f -o strace_scan.txt kavix scan ~/Downloads`, `uname -a`, `/etc/kavix-release`. Each file starts with the exact command and a timestamp.
- Re-run `scripts/plot_bench.py` so the charts match the final CSVs.
- `docs/results/README.md`: index of every evidence file → which syllabus chapter it supports.
- Screenshot list for the user to capture (Claude Code can't): boot menu, desktop with wallpaper + Kavix menu, EICAR notification, `kavix top`, deadlock output, audit score.

## Part B — `docs/REPORT_NOTES.md`
For each chapter in ARCHITECTURE §2: what Kavix does, why that design, the OS mechanism involved, the evidence file. Plus: the security model in 5 bullets, honest limitations, future work, and a short "how AI tooling was used" note (Claude Code implemented milestones from our architecture; we reviewed, tested and integrated).

## Part C — README.md (portfolio grade)
Sections: title + one-line pitch + badges (only real ones, e.g. Python version, license); screenshot/GIF placeholders with exact filenames; **Features mapped to OS concepts** (table); architecture diagram as Mermaid (render-checked on GitHub syntax); quick start (install on Kali: `make install` + `postinst`; build the ISO: `iso/build-iso.sh`); CLI reference (short table); security model; benchmark charts; limitations; project structure; authors; license (**ask the user which license and who the authors are — do not decide**).

## Repo hygiene check (paste output)
- `git ls-files | grep -Ei '\.(iso|cvd|cld|db|sqlite|vmdk|vmx|log)$'` → empty
- `git ls-files | xargs -d '\n' du -ch | tail -1` → small
- `grep -rniE '(password|token|secret|api[_-]?key)\s*=' --include='*.py' --include='*.sh' --include='*.toml' .` → nothing real
- README renders: check Mermaid syntax and relative image paths

## Gate
- [ ] Evidence folder populated, charts present, `docs/results/README.md` index complete
- [ ] README and REPORT_NOTES done (license/authors filled in by the user)
- [ ] Hygiene checks clean

Suggested commit: `docs: evidence pack, report notes, portfolio README`.
