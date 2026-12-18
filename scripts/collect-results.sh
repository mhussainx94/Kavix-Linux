#!/bin/sh
# Collect real Kavix results on the Kali VM after install, into docs/results/kali/.
#
#   scripts/collect-results.sh          (run from anywhere inside the repo, as your normal user)
#
# What it does: read-only status commands plus `kavix bench sched`. Uses no network and installs nothing.
# The only thing it changes outside docs/results/kali/ is the benchmark's own output in ~/kavix-bench.
# Only one step uses sudo: `sudo kavix audit` (read-only; it needs root to read every SUID file and socket).
# It announces that step first. Press Ctrl-C at the password prompt to skip it.
set -u

KAVIX=${KAVIX:-kavix}
REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT="$REPO/docs/results/kali"
BENCH_CSV="$HOME/kavix-bench/bench_sched.csv"

command -v "$KAVIX" >/dev/null 2>&1 || { echo "collect-results: '$KAVIX' not found; install Kavix first (sudo make install)" >&2; exit 2; }
mkdir -p "$OUT"

SAVED=""
# run NAME CMD... : save stdout+stderr to $OUT/NAME, record the exit code, never abort the script
run() {
  name=$1; shift
  echo "==> $*"
  {
    echo "\$ $*"
    echo "# $(date -Is)"
    "$@" 2>&1
    echo "# exit code: $?"
  } > "$OUT/$name"
  tail -n 3 "$OUT/$name" | sed 's/^/    /'
  SAVED="$SAVED $name"
}

export NO_COLOR=1     # plain text in the saved files

run uname.txt        uname -a
run version.txt      "$KAVIX" --version
run status.txt       "$KAVIX" status
run events.txt       "$KAVIX" events --limit 30

echo
echo "*** Next step uses sudo: 'sudo kavix audit' (read-only hardening check). You may be asked for your password. ***"
run audit.txt        sudo "$KAVIX" audit

echo
echo "==> kavix bench sched (pins work to CPU 0; takes a few minutes; keep the VM otherwise idle)"
rm -f "$BENCH_CSV"
run bench_sched.txt  "$KAVIX" bench sched
if [ -s "$BENCH_CSV" ]; then
  cp "$BENCH_CSV" "$OUT/bench_sched.csv"
  SAVED="$SAVED bench_sched.csv"
else
  echo "    WARNING: $BENCH_CSV was not written; see $OUT/bench_sched.txt" >&2
fi

echo
echo "Saved in $OUT:"
for f in $SAVED; do
  printf '  %-18s %6s bytes\n' "$f" "$(wc -c < "$OUT/$f")"
done
echo "Review them (for example, look for usernames or paths you don't want published) before committing."
