#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Compares the OTel Collector's pins with the published release set that
# release-set.pin names, and fails on any difference:
#
#   - `pins`: go/otelcollector/go.mod requires the set's versions
#     (release-set-pins.json lists them), and release-set.pin carries the set's
#     digest;
#   - `artifacts`: the Collector and its record verifier, built from the
#     versions go.mod requires (GOWORK=off, not this checkout), link the set's
#     versions;
#   - both binaries link the producer module at the set's version, because
#     `artifacts` accepts a binary that links any one module of the set.
#
# The checker and its schema are read at one commit, and the manifest from the
# set's release, whose digest `pins` compares. Anything that cannot be read
# fails. Format: https://github.com/action-state-group/evidencebook/blob/main/docs/RELEASE-SET.md
# Needs go, curl and python3.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
checker_repo=action-state-group/evidencebook
checker_commit=746a480d377a54bdc4e04070c0c788a29b0e83f8
producer=github.com/action-state-group/capsule-emit/go
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The checker reads the first match of each line, so a second one would be ignored.
for key in release_set manifest_sha256; do
  [[ $(grep -c "^$key=" "$repo/release-set.pin") == 1 ]] ||
    { echo "release-set.pin needs exactly one $key line" >&2; exit 1; }
done
number=$(sed -n 's/^release_set=\([0-9][0-9]*\)$/\1/p' "$repo/release-set.pin")
[[ -n "$number" ]] || { echo "release-set.pin names no release_set number" >&2; exit 1; }

fetch() { curl -fsSL --retry 3 --max-time 120 -o "$2" "$1"; }
mkdir "$tmp/scripts" "$tmp/release-set"
raw=https://raw.githubusercontent.com/$checker_repo/$checker_commit
fetch "$raw/scripts/release_set_drift.py" "$tmp/scripts/release_set_drift.py"
fetch "$raw/release-set/schema.json" "$tmp/release-set/schema.json"
set_file=$tmp/release-set.json
fetch "https://github.com/$checker_repo/releases/download/release-set/v$number/release-set.json" "$set_file"
check() { python3 -I "$tmp/scripts/release_set_drift.py" "$@"; }

check manifest "$set_file"
check pins "$set_file" "$repo/release-set-pins.json" --root "$repo"

export GOWORK=off
cd "$repo/go/otelcollector"
# -mod=readonly: a vendor directory would otherwise be built under the version
# its modules.txt claims.
go build -mod=readonly -o "$tmp/otelcol-capsule" ./cmd/otelcol-capsule
go build -mod=readonly -o "$tmp/capsule-verify-records" ./cmd/capsule-verify-records
check artifacts "$set_file" "$tmp/otelcol-capsule" "$tmp/capsule-verify-records"

want=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["components"]["capsule-emit-go"]["go_version"])' "$set_file")
for binary in otelcol-capsule capsule-verify-records; do
  got=$(go version -m "$tmp/$binary" | awk -F'\t' -v m="$producer" '$2 == "dep" && $3 == m { print $4 }')
  [[ "$got" == "$want" ]] || { echo "drift: $binary links $producer ${got:-not at all}, the set carries $want" >&2; exit 1; }
done
echo "both binaries link $producer $want"
