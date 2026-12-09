#!/bin/bash
# HARMLESS SIMULATION of a hidden cryptominer, for the Kavix demo.
# It copies the standard `yes` program to /tmp, disguises its name as a kernel thread and burns CPU.
# Kavix should flag: K-PROC-002 (runs from /tmp), K-PROC-003 (fake kernel-thread name),
# K-PROC-004 (sustained CPU), and K-PROC-001 once the binary is deleted while running.
#   bash fake_miner.sh          start (auto-stops after 10 minutes)
#   bash fake_miner.sh --keep   don't delete the binary after 20 s
#   bash fake_miner.sh --stop   stop it
set -u
BIN=/tmp/.kx-miner
PIDFILE=/tmp/.kx-miner.pid
NAME="[kworker/0:3-kx]"

if [ "${1:-}" = "--stop" ]; then
  # stop ONLY the PID we started (never pattern-match: the brackets would act as a regex class)
  P=$(cat "$PIDFILE" 2>/dev/null || true)
  # only signal it if that PID is still our fake miner (PIDs get reused)
  if [ -n "$P" ] && tr '\0' ' ' < "/proc/$P/cmdline" 2>/dev/null | grep -qF "kworker/0:3-kx"; then
    kill "$P" && echo "stopped"
  else
    echo "not running"
  fi
  rm -f "$BIN" "$PIDFILE"
  exit 0
fi

echo "=== SIMULATION — harmless (it only runs the 'yes' command) ==="
cp /usr/bin/yes "$BIN"
chmod 700 "$BIN"
( exec -a "$NAME" "$BIN" > /dev/null ) &
PID=$!
echo "$PID" > "$PIDFILE"
echo "fake miner started: PID $PID, shows up as '$NAME', binary $BIN"
echo "watch it: kavix ps --suspicious   |   kavix inspect $PID   |   stop: sudo kavix terminate $PID"
( sleep 600; kill "$PID" 2>/dev/null; rm -f "$BIN" "$PIDFILE" ) >/dev/null 2>&1 &
if [ "${1:-}" != "--keep" ]; then
  ( sleep 20; rm -f "$BIN" ) >/dev/null 2>&1 &
  echo "in 20 s its binary will be deleted while it keeps running (fileless-malware trick)"
fi
