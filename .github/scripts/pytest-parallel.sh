#!/usr/bin/env bash
# python.yml's test job, run from python/. The files that use the shared MySQL
# or PostgreSQL server share one database each, so they run in one serial
# process; every other file runs under pytest-xdist beside it, without the
# servers' addresses. scripts/check.sh picks its database files with the same
# pattern. PYTEST_REPORTS=DIR also writes DIR/database.xml and DIR/rest.xml.
set -euo pipefail

# grep exits 1 for no match, reported below; any other failure stops here.
found=$(grep -rlE 'CAPSULE_STORAGE_TEST_|(from|import) test_(artifact_store|sql_ledger)' tests --include='test_*.py') || (($? == 1))
found=$(sort <<<"$found")
[[ -n "$found" ]] || { echo "pytest-parallel.sh: found no database test files" >&2; exit 1; }
database=() ignore=()
while IFS= read -r file; do
  database+=("$file")
  ignore+=("--ignore=$file")
done <<<"$found"

database_report=() rest_report=()
if [[ -n "${PYTEST_REPORTS:-}" ]]; then
  database_report=("--junitxml=$PYTEST_REPORTS/database.xml")
  rest_report=("--junitxml=$PYTEST_REPORTS/rest.xml")
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
python -m pytest -q ${database_report[@]+"${database_report[@]}"} "${database[@]}" >"$log" 2>&1 &
database_pid=$!

rest=0
env -u CAPSULE_STORAGE_TEST_MYSQL -u CAPSULE_STORAGE_TEST_POSTGRES \
  python -m pytest -q -n auto ${rest_report[@]+"${rest_report[@]}"} "${ignore[@]}" || rest=$?

status=0
wait "$database_pid" || status=$?
echo "== database test files (serial)"
cat "$log"
((rest == 0 && status == 0)) || exit 1
