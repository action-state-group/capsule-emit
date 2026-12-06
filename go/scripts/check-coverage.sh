#!/usr/bin/env bash
# check-coverage.sh [THRESHOLD [STORE_THRESHOLD]]
# Fails when statement coverage of the module without the store core (go/store) is below
# THRESHOLD (default 90.0), or when the store core's own coverage is below STORE_THRESHOLD
# (default 83.0; it measured 83.8% when it moved in from evidencebook, #537, counting its 0%-covered interop programs). The store core
# keeps its own floor so that moving it in neither lowers the bar for the rest of the
# module nor hides a drop in the store; raise STORE_THRESHOLD as its tests grow.
set -euo pipefail

threshold="${1:-90.0}"
store_threshold="${2:-83.0}"
profile="$(mktemp "${TMPDIR:-/tmp}/capsule-emit-coverage.XXXXXX")"
rest="$(mktemp "${TMPDIR:-/tmp}/capsule-emit-coverage.XXXXXX")"
store="$(mktemp "${TMPDIR:-/tmp}/capsule-emit-coverage.XXXXXX")"
trap 'rm -f -- "${profile}" "${rest}" "${store}"' EXIT

go test ./... -covermode=atomic -coverprofile="${profile}"

# A profile line is "<import path>/<file>.go:<range> <statements> <count>"; split on the store core's path.
mode="$(head -n 1 "${profile}")"
{ echo "${mode}"; tail -n +2 "${profile}" | grep -v '/go/store/' || true; } > "${rest}"
{ echo "${mode}"; tail -n +2 "${profile}" | grep '/go/store/' || true; } > "${store}"

total() { go tool cover -func="$1" | awk '/^total:/ {gsub("%", "", $3); print $3}'; }
check() {
  awk -v name="$1" -v total="$2" -v threshold="$3" 'BEGIN {
      if (total + 0 < threshold + 0) {
          printf "%s coverage %.1f%% is below required %.1f%%\n", name, total, threshold > "/dev/stderr"
          exit 1
      }
      printf "%s coverage %.1f%% meets required %.1f%%\n", name, total, threshold
  }'
}

status=0
check "module without go/store" "$(total "${rest}")" "${threshold}" || status=1
check "go/store" "$(total "${store}")" "${store_threshold}" || status=1
exit "${status}"
