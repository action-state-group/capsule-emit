#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Cross-language artifact store interlock (docs/artifact-store.md), for one
# storage format: jsonl, sqlite, mysql or postgres. LANGUAGES (set by
# .github/workflows/artifact-interlock.yml) lists the languages that take part.
#
# Every language's adapter runs the phases of
# test-vectors/artifact-store/interlock.json:
#
# 1. write: each language writes the sequence (admissions, retries, conflicts,
#    rejections with their error codes, purges) to its own store. Every report
#    must equal interlock-write.txt.
# 2. storage: the JSONL files, or the SQL schema and rows
#    (artifact_store_rows.py), must be byte-identical across languages, and
#    hold the expected number of records.
# 3. read, strict, check: every language works on fresh copies of every
#    language's store (all pairs). read reports each record's outcome,
#    StorageChecksum and JSONL line, then retries, a conflict and purges of
#    retained content. On a second copy, strict trusts fewer keys, so another
#    signer's record is untrusted_signer and must still be purged, which check
#    then confirms with the default keys. Every report must equal its golden
#    (interlock-<phase>.txt), every copy must end in the same state, and
#    existing SQL rows must keep their exact created_at.
# 4. record classes, in a store of its own per language: classes-write writes
#    every class (stores must be byte-identical), then every language runs
#    classes-read, and classes-closed (a store that admits no other class), on
#    fresh copies of every language's store.
#
# A language joins by adding its adapter (il_<lang>, and setup_<lang> if it
# needs a build) below, and its name and toolchain to the workflow, in the pull
# request that adds its backend.
#
# MySQL needs CAPSULE_STORAGE_TEST_MYSQL=host:port of a disposable server where
# root may create databases; each language gets its own database. PostgreSQL
# needs CAPSULE_STORAGE_TEST_POSTGRES=host:port of a disposable server where the
# user postgres, without a password, may create databases.
#
# INTERLOCK_INJECT=report|storage|read|classes runs a negative control: it
# corrupts the last language's write report, stored data, read report, or record
# class read report, and the run must then fail.
set -euo pipefail

format=${1:?usage: artifact-store-interlock.sh <jsonl|sqlite|mysql|postgres>}
repo=$(cd "$(dirname "$0")/../.." && pwd)
vectors="$repo/test-vectors/artifact-store"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python_bin=${PYTHON:-python3}
inject=${INTERLOCK_INJECT:-}
read -r -a languages <<< "${LANGUAGES:?set LANGUAGES, for example LANGUAGES=\"go ts\"}"
expected_records=5
expected_class_records=4

# Each language: an optional setup_<lang> (build once) and its adapter il_<lang>.
setup_go() { (cd "$repo/go" && go build -o "$work/go-interlock" ./artifact/internal/interlock); }
il_go() { "$work/go-interlock" "$@"; }
il_ts() { node "$repo/ts/scripts/artifact-interlock.mjs" "$@"; }
il_python() { "$python_bin" "$repo/python/scripts/artifact_interlock.py" "$@"; }
setup_rust() {
  cargo build --quiet --locked --manifest-path "$repo/rust/Cargo.toml" \
    -p capsule-emit-artifact --features sqlite,mysql,postgres --example interlock
}
il_rust() { "$repo/rust/target/debug/examples/interlock" "$@"; }

for lang in "${languages[@]}"; do
  if declare -F "setup_$lang" > /dev/null; then "setup_$lang"; fi
done

rows() { "$python_bin" "$repo/.github/scripts/artifact_store_rows.py" "$@"; }

# A store is a file per store for jsonl and sqlite, and a database per writing
# language for mysql and postgres. Pair copies live next to their writer's store.
target() {
  case "$format" in
    jsonl) echo "$work/$1.jsonl" ;;
    sqlite) echo "$work/$1.db" ;;
    mysql) echo "${CAPSULE_STORAGE_TEST_MYSQL:?set CAPSULE_STORAGE_TEST_MYSQL}/capsule_interlock_$2" ;;
    postgres) echo "${CAPSULE_STORAGE_TEST_POSTGRES:?set CAPSULE_STORAGE_TEST_POSTGRES}/capsule_interlock_$2" ;;
    *) echo "unknown format $format" >&2; exit 2 ;;
  esac
}

dump() {
  if test "$format" = jsonl; then cat "$1"; else rows dump "$format" "$1" "$2"; fi
}

same() {
  if ! cmp -s "$1" "$2"; then
    echo "FAIL: $3" >&2
    diff "$1" "$2" | head -20 >&2 || true
    exit 1
  fi
}

last=${languages[${#languages[@]}-1]}
first=${languages[0]}

# 1. write
for lang in "${languages[@]}"; do
  store=$(target "$lang" "$lang")
  case "$format" in mysql | postgres) rows createdb "$format" "$store" ;; esac
  "il_$lang" write "$format" "$store" interlock "$vectors" > "$work/write-$lang.txt"
  if test "$inject" = report && test "$lang" = "$last"; then echo tampered >> "$work/write-$lang.txt"; fi
  same "$vectors/interlock-write.txt" "$work/write-$lang.txt" "$lang write report ($format)"
done
echo "write: ${languages[*]} produce the expected report ($format)"

# 2. storage
if test "$inject" = storage; then
  store=$(target "$last" "$last")
  if test "$format" = jsonl; then printf '\n' >> "$store"; else rows tamper "$format" "$store" interlock; fi
fi
for lang in "${languages[@]}"; do
  store=$(target "$lang" "$lang")
  dump "$store" interlock > "$work/storage-$lang.txt"
  if test "$format" != jsonl; then rows schema "$format" "$store" >> "$work/storage-$lang.txt"; fi
  same "$work/storage-$first.txt" "$work/storage-$lang.txt" "$lang storage differs from $first ($format)"
done
if test "$format" = jsonl; then
  count=$(grep -c . "$work/storage-$first.txt" || true)
else
  count=$(grep -c '^capsule' "$work/storage-$first.txt" || true)
fi
if test "$count" != "$expected_records"; then
  echo "FAIL: $first stored $count records, expected $expected_records ($format)" >&2
  exit 1
fi
echo "storage: ${languages[*]} wrote identical $format data ($count records)"

# 3. read, then strict and check, each on a fresh copy of the writer's store,
# for every pair
copy_store() { # <writer> <copy-name>: prints the copy's target and namespace
  local source
  source=$(target "$1" "$1")
  case "$format" in
    jsonl | sqlite)
      cp "$source" "$(target "$2" "$1")"
      printf '%s\n%s\n' "$(target "$2" "$1")" interlock
      ;;
    mysql | postgres)
      rows copy "$format" "$source" interlock "$2"
      printf '%s\n%s\n' "$source" "$2"
      ;;
  esac
}

for reader in "${languages[@]}"; do
  for writer in "${languages[@]}"; do
    pair="$reader-$writer"
    for run in read strict; do
      { read -r copy; read -r ns; } < <(copy_store "$writer" "$run-$pair")
      if test "$format" != jsonl; then rows created "$format" "$copy" "$ns" > "$work/created-before-$run-$pair.txt"; fi
      phases=$run
      if test "$run" = strict; then phases="strict check"; fi
      for phase in $phases; do
        "il_$reader" "$phase" "$format" "$copy" "$ns" "$vectors" > "$work/$phase-$pair.txt"
        if test "$inject" = read && test "$pair" = "$last-$first"; then echo tampered >> "$work/$phase-$pair.txt"; fi
        same "$vectors/interlock-$phase.txt" "$work/$phase-$pair.txt" "$reader $phase on $writer's $format store"
      done
      dump "$copy" "$ns" > "$work/after-$run-$pair.txt"
      same "$work/after-$run-$first-$first.txt" "$work/after-$run-$pair.txt" "$reader left $writer's $format store differently from $first ($run)"
      if test "$format" != jsonl; then
        rows created "$format" "$copy" "$ns" > "$work/created-after-$run-$pair.txt"
        same "$work/created-before-$run-$pair.txt" "$work/created-after-$run-$pair.txt" "$reader rewrote existing rows in $writer's $format store ($run)"
      fi
    done
  done
done
echo "read: every pair of ${languages[*]} reads, retries and purges the other's $format store alike"

# 4. record classes
for lang in "${languages[@]}"; do
  store=$(target "classes_$lang" "classes_$lang")
  case "$format" in mysql | postgres) rows createdb "$format" "$store" ;; esac
  "il_$lang" classes-write "$format" "$store" interlock "$vectors" > "$work/classes-write-$lang.txt"
  same "$vectors/interlock-classes-write.txt" "$work/classes-write-$lang.txt" "$lang classes-write report ($format)"
  dump "$store" interlock > "$work/classes-storage-$lang.txt"
  same "$work/classes-storage-$first.txt" "$work/classes-storage-$lang.txt" "$lang record class storage differs from $first ($format)"
done
if test "$format" = jsonl; then
  count=$(grep -c . "$work/classes-storage-$first.txt" || true)
else
  count=$(grep -c '^capsule' "$work/classes-storage-$first.txt" || true)
fi
if test "$count" != "$expected_class_records"; then
  echo "FAIL: $first stored $count class records, expected $expected_class_records ($format)" >&2
  exit 1
fi
for reader in "${languages[@]}"; do
  for writer in "${languages[@]}"; do
    pair="$reader-$writer"
    for phase in classes-read classes-closed; do
      { read -r copy; read -r ns; } < <(copy_store "classes_$writer" "$phase-$pair")
      "il_$reader" "$phase" "$format" "$copy" "$ns" "$vectors" > "$work/$phase-$pair.txt"
      if test "$inject" = classes && test "$pair" = "$last-$first"; then echo tampered >> "$work/$phase-$pair.txt"; fi
      same "$vectors/interlock-$phase.txt" "$work/$phase-$pair.txt" "$reader $phase on $writer's $format store"
      dump "$copy" "$ns" > "$work/after-$phase-$pair.txt"
      same "$work/after-$phase-$first-$first.txt" "$work/after-$phase-$pair.txt" "$reader left $writer's $format store differently from $first ($phase)"
    done
  done
done
echo "classes: ${languages[*]} write identical $format records of every class and read each other's"
