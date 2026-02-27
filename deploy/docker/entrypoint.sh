#!/bin/sh
set -eu

SCAN_PATH="${FEDGUARD_SCAN_PATH:-/workspace}"
CONFIG_PATH="${FEDGUARD_CONFIG_PATH:-/etc/fedguard/config.yaml}"
FAIL_ON="${FEDGUARD_FAIL_ON:-high}"
SEVERITY="${FEDGUARD_SEVERITY:-medium}"
REPORT_FILE="${FEDGUARD_REPORT_FILE:-/var/lib/fedguard/reports/latest.json}"
SCAN_INTERVAL="${FEDGUARD_SCAN_INTERVAL:-300}"
QUIET="${FEDGUARD_QUIET:-true}"
NO_NETWORK="${FEDGUARD_NO_NETWORK:-true}"

mkdir -p "$(dirname "$REPORT_FILE")"

while true; do
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  OUT_FILE="${REPORT_FILE%.json}-${TS}.json"

  ARGS="scan ${SCAN_PATH} --json --config ${CONFIG_PATH} --severity ${SEVERITY} --fail-on ${FAIL_ON}"
  if [ "$QUIET" = "true" ]; then
    ARGS="$ARGS --quiet"
  fi
  if [ "$NO_NETWORK" = "true" ]; then
    ARGS="$ARGS --no-network"
  fi

  # shellcheck disable=SC2086
  if /usr/local/bin/fedguard $ARGS > "$OUT_FILE"; then
    ln -sf "$OUT_FILE" "$REPORT_FILE"
  else
    # Keep container healthy and retry; failures are captured in timestamped reports.
    ln -sf "$OUT_FILE" "$REPORT_FILE" 2>/dev/null || true
  fi

  sleep "$SCAN_INTERVAL"
done
