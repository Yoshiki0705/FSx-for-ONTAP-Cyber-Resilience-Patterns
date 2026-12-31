#!/bin/bash
# Weekly local run of `pqc_watch.py check --probe`: the GitHub workflow cannot run the TLS probe because the
# runner's OpenSSL is older than 3.5. Needs OpenSSL 3.5 or later on this Mac (Homebrew openssl@3 is 3.6 or later).
# Notifies when the report lists a change, a read failure, or a probe result that moved. GET requests only.
# Install: copy beside bypass-monthly.sh under ~/.local/share/supply-chain-watchdog/bin/ and load
# local.pqc-watch-weekly.plist (replace __HOME__). Env: PQC_SRC_OVERRIDE uses this checkout instead of the clone.
set -u
export PATH=/opt/homebrew/opt/openssl@3/bin:/opt/homebrew/bin:/usr/bin:/bin
BASE="$HOME/.local/share/supply-chain-watchdog"
SRC="${PQC_SRC_OVERRIDE:-$BASE/cyber-resilience}"
REPORT="$BASE/pqc-report.md"
mkdir -p "$BASE/log"
notify() {
  /usr/bin/osascript -e "display notification \"$1\" with title \"PQC watch\" sound name \"Basso\""
}
if [ -z "${PQC_SRC_OVERRIDE:-}" ]; then
  if [ ! -d "$SRC/.git" ]; then
    git clone -q --no-checkout --single-branch --branch main \
      https://github.com/Yoshiki0705/FSx-for-ONTAP-Cyber-Resilience-Patterns.git "$SRC" \
      || { notify "cannot clone"; exit 1; }
  fi
  git -C "$SRC" fetch -q origin main && git -C "$SRC" checkout -q --detach FETCH_HEAD \
    || { notify "cannot update the clone"; exit 1; }
fi
[ -f "$SRC/scripts/pqc_watch.py" ] || { notify "pqc_watch.py is not on main yet"; exit 1; }
cd "$SRC" || exit 1
python3 scripts/pqc_watch.py check --probe --report "$REPORT"
rc=$?
case $rc in
  0) ;;
  1) notify "changes to review. Read $REPORT" ;;
  2) notify "a source could not be read. Read $REPORT" ;;
  *) notify "the check crashed (exit $rc)" ;;
esac
exit $rc
