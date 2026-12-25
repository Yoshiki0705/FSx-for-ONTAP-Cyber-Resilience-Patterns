#!/bin/bash
# Monthly check that no Target_Repository ruleset has an unexpected bypass actor (task 19.12 (2)).
# Installed beside watchdog-weekly.sh: ~/.local/share/supply-chain-watchdog/bin/. GET requests only.
# Usage: bypass-monthly.sh [monthly | overdue | enforcement | enforcement-overdue]   (no argument = monthly)
#   overdue: daily, reads the saved report only and notifies when it is late, missing or bad.
#   enforcement: daily, one GET per Target_Repository; notifies when a ruleset is not "active" or cannot be read.
#     No allowlist. Writes enforcement-report.json.
#   enforcement-overdue: reads enforcement-report.json only; notifies when it is late, missing or bad.
# Env: SC_SRC_OVERRIDE  use this checkout instead of the read-only clone (before the module is on main).
set -u
export PATH=/opt/homebrew/bin:/usr/bin:/bin
BASE="$HOME/.local/share/supply-chain-watchdog"
SRC="${SC_SRC_OVERRIDE:-$BASE/cyber-resilience}"      # same read-only clone the weekly check uses
ALLOWLIST="$BASE/bypass-allowlist.json"               # real actor IDs; never committed
REPORT="$BASE/bypass-report.json"
ENF_REPORT="$BASE/enforcement-report.json"
MODE="${1:-monthly}"
mkdir -p "$BASE/log"
notify() {
  /usr/bin/osascript -e "display notification \"$1\" with title \"bypass_actors check\" sound name \"Basso\""
}
case "$MODE" in
  monthly) ;;
  overdue)
    [ -f "$SRC/solutions/supply-chain/supply_chain/bypass_check.py" ] \
      || { notify "daily check: the monthly bypass check has never run"; exit 1; }
    cd "$SRC" || exit 1
    PYTHONPATH=solutions/supply-chain python3 -m supply_chain.bypass_check --overdue-check "$REPORT"
    rc=$?
    [ $rc -eq 0 ] || notify "the monthly bypass check is overdue, missing or failed. Read $REPORT"
    exit $rc
    ;;
  enforcement) ;;
  enforcement-overdue)
    [ -f "$SRC/solutions/supply-chain/supply_chain/bypass_check.py" ] \
      || { notify "daily check: the enforcement check has never run"; exit 1; }
    cd "$SRC" || exit 1
    PYTHONPATH=solutions/supply-chain python3 -m supply_chain.bypass_check --enforcement-overdue-check "$ENF_REPORT"
    rc=$?
    [ $rc -eq 0 ] || notify "the ruleset enforcement check is overdue, missing or failed. Read $ENF_REPORT"
    exit $rc
    ;;
  *) echo "usage: $0 [monthly|overdue|enforcement|enforcement-overdue]" >&2; exit 2 ;;
esac
if [ -z "${SC_SRC_OVERRIDE:-}" ]; then
  if [ ! -d "$SRC/.git" ]; then
    git clone -q --no-checkout --single-branch --branch main \
      https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns.git "$SRC" \
      || { notify "monthly bypass check: cannot clone"; exit 1; }
  fi
  git -C "$SRC" fetch -q origin main && git -C "$SRC" checkout -q --detach FETCH_HEAD \
    || { notify "monthly bypass check: cannot update the clone"; exit 1; }
fi
[ -f "$SRC/solutions/supply-chain/supply_chain/bypass_check.py" ] \
  || { notify "monthly bypass check: module is not on main yet"; exit 1; }
cd "$SRC" || exit 1
if [ "$MODE" = enforcement ]; then
  PYTHONPATH=solutions/supply-chain python3 -m supply_chain.bypass_check \
    --enforcement-check --report-file "$ENF_REPORT"
  rc=$?
  [ $rc -eq 0 ] || notify "a ruleset is not enforced (disabled or evaluate) or cannot be read. Read $ENF_REPORT"
  exit $rc
fi
PYTHONPATH=solutions/supply-chain python3 -m supply_chain.bypass_check \
  --allowlist "$ALLOWLIST" --report-file "$REPORT"
rc=$?
if [ $rc -ne 0 ]; then
  notify "monthly bypass check FAILED (exit $rc). Read $REPORT"
elif grep -q '"state": "pending"' "$REPORT"; then
  notify "monthly bypass check: pending exceptions need a decision. Read $REPORT"
fi
exit $rc
