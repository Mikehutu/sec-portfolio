#!/usr/bin/env bash
# Overnight slice loop for sec-portfolio.
# One slice per cycle, auto-merge at dial level 3, hard stop after three consecutive failures.
# Usage: bash --norc --noprofile /home/mikehutu/projects/sec-portfolio/run-all.sh
set -u
export PATH="$HOME/.local/bin:$PATH"
export HOME=/home/mikehutu
unset PYTHONPATH VIRTUAL_ENV
cd /home/mikehutu/projects/sec-portfolio || exit 1

SDD=/home/mikehutu/projects/sdd-factory/.venv/bin/sdd-factory
LOG=/tmp/sec-portfolio-$(date +%Y%m%d).log
DEADLINE=$(( $(date +%s) + 6*3600 ))
FAILS=0

if [[ "${SECPF_DETACHED:-0}" != "1" ]] && command -v setsid >/dev/null 2>&1; then
  export SECPF_DETACHED=1
  setsid nohup bash --norc --noprofile "$0" "$@" >>"$LOG" 2>&1 </dev/null &
  exit 0
fi

echo "=== run started $(date -Is) ===" >>"$LOG"
for i in $(seq 1 12); do
  [ "$(date +%s)" -ge "$DEADLINE" ] && { echo "deadline reached" >>"$LOG"; break; }
  echo "--- cycle $i $(date -Is) ---" >>"$LOG"
  "$SDD" --project . run --yes --max-tasks 1 >>"$LOG" 2>&1
  rc=$?
  if [ $rc -ne 0 ]; then
    FAILS=$((FAILS + 1))
    echo "cycle $i exited $rc (consecutive failures: $FAILS)" >>"$LOG"
    [ $FAILS -ge 3 ] && { echo "three consecutive failures, stopping" >>"$LOG"; break; }
  else
    FAILS=0
  fi
  if "$SDD" --project . queue 2>&1 | grep -qi "no immediate\|0 immediate"; then
    echo "queue exhausted" >>"$LOG"; break
  fi
done
echo "=== run finished $(date -Is) ===" >>"$LOG"
