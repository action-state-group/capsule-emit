#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The store core's shelf storage interlock: the scripted shelf written by one process
# and continued, migrated, handed over or recovered by another, in every pair of Go,
# Python and Rust, each dump equal to go/store/testdata/shelf. store-interlock.yml and
# scripts/check.sh run this one script from the repository root; the caller has Go,
# Python 3.10+ with pip, git and Rust. agent-action-capsule is taken from its main
# at this moment (the commit is printed); checkpointed-local-log is the version the
# packages require, and cbor2 is pinned.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${RUNNER_TEMP:=$(mktemp -d)}"
export RUNNER_TEMP

echo "==> Build the Rust side"
(
cargo build --locked --manifest-path rust/Cargo.toml -p capsule-emit-store-interop --bin shelf
cp rust/target/debug/shelf "$RUNNER_TEMP/shelf-rs"
)

echo "==> Build the Go side and install the Python side"
(
go -C go/store build -o "$RUNNER_TEMP/shelf-go" ./interop/shelf
resolved=$(bash scripts/check.sh --resolve-main agent-action-capsule)
aac=${resolved#*=}
echo "used  python: action-state-group/agent-action-capsule main $aac"
python -m pip install ./python ./python-store \
  "agent-action-capsule @ git+https://github.com/action-state-group/agent-action-capsule.git@$aac#subdirectory=python" \
  "cbor2==6.1.5"
printf '#!/bin/sh\nexec python "%s/python-store/interop/shelf.py" "$@"\n' "$PWD" > "$RUNNER_TEMP/shelf-py"
chmod +x "$RUNNER_TEMP/shelf-py"
)

echo "==> Write, continue and compare, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for writer in $langs; do
  for continuer in $langs; do
    dir="$work/$writer-$continuer"
    "$RUNNER_TEMP/shelf-$writer" write "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-write.$reader.json" < /dev/null
      cmp go/store/testdata/shelf/after-write.json "$dir/after-write.$reader.json"
    done
    "$RUNNER_TEMP/shelf-$continuer" continue "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-continue.$reader.json" < /dev/null
      cmp go/store/testdata/shelf/after-continue.json "$dir/after-continue.$reader.json"
    done
    echo "written by $writer, continued by $continuer: every dump is the vector's"
  done
done
)

echo "==> Continue a shelf Go pruned, in every language, and check no writer regrows the copies"
(
# Go writes and continues the scripted shelf (its cadence store pruned); each
# other language then cuts and witnesses a tick, and every language imports a
# legacy cadence into it. After each write no tree tick holds a statement copy of a checkpoint
# a newer witnessed tick names (prune-state), every language dumps the shelf to
# the same bytes, and Go reopens the file with pruning still in effect.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for continuer in go py rs; do
  dir="$work/go-$continuer"
  "$RUNNER_TEMP/shelf-go" write "$dir" < /dev/null
  "$RUNNER_TEMP/shelf-go" continue "$dir" < /dev/null
  "$RUNNER_TEMP/shelf-$continuer" prune-state "$dir" < /dev/null
  # Go's own writes are the continue above.
  if [ "$continuer" != go ]; then
    "$RUNNER_TEMP/shelf-$continuer" prune-writes "$dir" < /dev/null
    for reader in go py rs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-prune.$reader.json" < /dev/null
    done
    cmp "$dir/after-prune.go.json" "$dir/after-prune.py.json"
    cmp "$dir/after-prune.go.json" "$dir/after-prune.rs.json"
  fi
  "$RUNNER_TEMP/shelf-$continuer" prune-import "$dir" < /dev/null
  "$RUNNER_TEMP/shelf-go" prune-state "$dir" < /dev/null
  "$RUNNER_TEMP/shelf-$continuer" prune-state "$dir" < /dev/null
  echo "pruned by go, continued by $continuer: no regrown copy"
done
)

echo "==> Run the subject phase on a shelf another language wrote, and compare, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for writer in $langs; do
  for runner in $langs; do
    dir="$work/$writer-$runner"
    "$RUNNER_TEMP/shelf-$writer" write "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$writer" continue "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$runner" subject "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-subject.$reader.json" < /dev/null
      cmp go/store/testdata/shelf/after-subject.json "$dir/after-subject.$reader.json"
    done
    echo "written by $writer, subjects by $runner: every dump is the vector's"
  done
done
)

echo "==> Migrate a shelf another language wrote, and compare, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for writer in $langs; do
  for migrator in $langs; do
    dir="$work/$writer-$migrator"
    "$RUNNER_TEMP/shelf-$writer" write "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$writer" continue "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$migrator" migrate "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-migrate.$reader.json" < /dev/null
      cmp go/store/testdata/shelf/after-migrate.json "$dir/after-migrate.$reader.json"
    done
    echo "written by $writer, migrated by $migrator: every dump is the vector's"
  done
done
)

echo "==> Hand over a migrated shelf, and replay every language's handover, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
dir="$work/s"
"$RUNNER_TEMP/shelf-go" write "$dir" < /dev/null
"$RUNNER_TEMP/shelf-go" continue "$dir" < /dev/null
"$RUNNER_TEMP/shelf-go" migrate "$dir" < /dev/null
for holder in $langs; do
  "$RUNNER_TEMP/shelf-$holder" handover "$dir" > "$work/handover.$holder.json" < /dev/null
  cmp go/store/testdata/shelf/handover.json "$work/handover.$holder.json"
  for reader in $langs; do
    "$RUNNER_TEMP/shelf-$reader" verify-handover "$work/handover.$holder.json" > "$work/result.$holder.$reader.json" < /dev/null
    cmp go/store/testdata/shelf/handover-result.json "$work/result.$holder.$reader.json"
  done
  echo "handed over by $holder: every replay is the vector's"
done
)

echo "==> Run the record time phase on a shelf another language migrated, and compare, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for migrator in $langs; do
  for runner in $langs; do
    dir="$work/$migrator-$runner"
    "$RUNNER_TEMP/shelf-$migrator" write "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$migrator" continue "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$migrator" migrate "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$runner" record-time "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after-record-time.$reader.json" < /dev/null
      cmp go/store/testdata/shelf/after-record-time.json "$dir/after-record-time.$reader.json"
    done
    echo "migrated by $migrator, record time run by $runner: every outcome and dump is the vector's"
  done
done
)

echo "==> Finish a crash Go planted, in every language"
(
langs="go py rs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# A migration stopped after its checkpoint is cut recovers to the same
# shelf as one stopped after two appends.
for scenario in tick:tick migration:migration migration-checkpointed:migration; do
  plant="${scenario%%:*}" vector="${scenario##*:}"
  for recoverer in $langs; do
    dir="$work/$plant-$recoverer"
    "$RUNNER_TEMP/shelf-go" write "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-go" continue "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-go" "plant-$plant" "$dir" < /dev/null
    "$RUNNER_TEMP/shelf-$recoverer" recover "$dir" < /dev/null
    for reader in $langs; do
      "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir/after.$reader.json" < /dev/null
      cmp "go/store/testdata/shelf/after-recover-$vector.json" "$dir/after.$reader.json"
    done
    echo "$plant planted by go, recovered by $recoverer: every dump is the vector's"
  done
done
)

echo "==> A record with a field and no payload, every dump Go's"
(
langs="go py rs"
dir=$(mktemp -d)/s
"$RUNNER_TEMP/shelf-go" write "$dir" < /dev/null
"$RUNNER_TEMP/shelf-go" continue "$dir" < /dev/null
"$RUNNER_TEMP/shelf-go" plant-fields "$dir" < /dev/null
for reader in $langs; do
  "$RUNNER_TEMP/shelf-$reader" dump "$dir" > "$dir.$reader.json" < /dev/null
  cmp "$dir.go.json" "$dir.$reader.json"
done
python -c 'import json, sys; r = [x for x in json.load(open(sys.argv[1]))["records"]["records"] if x["book_id"] == "fields/a"]; assert [x["retention"] for x in r] == ["AVAILABLE"], r' "$dir.go.json"
echo "a field-only record: every dump is Go's"
)

echo "==> Two writers of one file exclude each other, in every pair of languages"
(
langs="go py rs"
work=$(mktemp -d)
pid=
# A failed step must not leave a holder running with the shelf's lock.
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
"$RUNNER_TEMP/shelf-go" write "$work/s"
for holder in $langs; do
  for trier in $langs; do
    rm -f "$work/held"
    "$RUNNER_TEMP/shelf-$holder" hold "$work/s" 20 > "$work/held" < /dev/null &
    pid=$!
    for _ in $(seq 100); do grep -q held "$work/held" && break; sleep 0.1; done
    grep -q held "$work/held"
    code=0
    "$RUNNER_TEMP/shelf-$trier" try "$work/s" 500 < /dev/null || code=$?
    test "$code" -eq 3
    kill "$pid"
    wait "$pid" || true
    pid=
    "$RUNNER_TEMP/shelf-$trier" try "$work/s" 5000 < /dev/null
    echo "$holder holds, $trier waits"
  done
done
)

echo "==> The checkpoint reader, Python's against Go's, on every one-field departure"
(
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python python-store/interop/checkpoint_parity.py cases "$work/cases.json"
go -C go/store run ./interop/checkpoint-parity < "$work/cases.json" > "$work/go.json"
python python-store/interop/checkpoint_parity.py compare "$work/cases.json" "$work/go.json"
)
