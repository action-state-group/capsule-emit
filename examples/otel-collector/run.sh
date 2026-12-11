#!/usr/bin/env bash
# The one entry for the OTel Collector component, used by scripts/check.sh and
# .github/workflows/otel-collector.yml alike:
#
#   1. go/otelcollector: gofmt, go mod tidy (against the root module version
#      its go.mod requires, GOWORK=off), then, in a temporary workspace that
#      swaps this checkout's go/ in for that requirement, go vet, go test -race (which
#      includes the shared vectors in test-vectors/otel and the leak tests),
#      then, uncached, the drift check of the generated Python table
#      (python/capsule_emit/_otel_table.py against capsuleexporter/table.go)
#      and the shared vectors;
#   2. builds otelcol-capsule, starts it with config.yaml on a loopback port,
#      posts test-vectors/otel/fixture.json over OTLP/HTTP (with a baggage
#      header), scrapes the exporter's five metrics, and stops it;
#   3. verifies every record with the Go verifier (capsule-verify-records);
#   4. runs test-vectors/otel/check_python.py: both Python ports,
#      seal_otlp_file and the live CapsuleOTelSpanExporter, over the same
#      fixture, every producer's blocks at the same path against the
#      reference, the exact set of sealed spans, provenance "collector", and
#      the never-enters leak scan.
#
# The workspace is a go.work in a temporary directory outside the repository,
# made here and removed on exit; none is committed. It makes the checks and the
# build test the producer in this checkout, so a change to go/ and to the
# Collector that needs it are checked together before the producer is released.
# The require in go/otelcollector/go.mod follows the release set that
# release-set.pin names (scripts/check-release-set.sh checks it).
#
# Needs go, curl, shasum, an openssl with Ed25519 (OpenSSL 1.1.1 or later; the LibreSSL
# that ships with macOS cannot make Ed25519 keys, and Homebrew's OpenSSL is
# found, or set OPENSSL), and PYTHON (default python3) with capsule-emit
# installed from this checkout.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
python=${PYTHON:-python3}
tmp=$(mktemp -d)
collector_pid=
cleanup() {
  if [[ -n "$collector_pid" ]] && kill -0 "$collector_pid" 2> /dev/null; then
    kill "$collector_pid" 2> /dev/null || true
    wait "$collector_pid" 2> /dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# Making the key is the test of an OpenSSL, done first so a machine without one
# fails before the Go checks. Homebrew's is asked for only if the first fails.
new_key() { "$1" genpkey -algorithm ed25519 -out "$tmp/key.pem" 2> /dev/null; }
openssl_bin=${OPENSSL:-openssl}
if ! new_key "$openssl_bin"; then
  if prefix=$(brew --prefix openssl 2> /dev/null) && [[ -n "$prefix" ]] && new_key "$prefix/bin/openssl"; then
    openssl_bin=$prefix/bin/openssl
  else
    echo "$openssl_bin cannot make an Ed25519 key: an openssl with Ed25519 is needed (OpenSSL 1.1.1 or later; the LibreSSL that ships with macOS cannot make Ed25519 keys). Run 'brew install openssl', or set OPENSSL to such an openssl." >&2
    exit 1
  fi
fi
# Both keys are made here, before any cd, so a relative OPENSSL still resolves.
"$openssl_bin" pkey -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem"

echo "==> go/otelcollector: format, tidy, vet, test -race"
cd "$repo/go/otelcollector"
# The tidy check runs without the workspace: it must resolve the version
# go.mod requires. Every other command below uses the workspace.
export GOWORK=off
test -z "$(gofmt -l .)" || { gofmt -l .; echo "run gofmt" >&2; exit 1; }
cp go.mod "$tmp/go.mod" && cp go.sum "$tmp/go.sum"
go mod tidy
if ! cmp -s go.mod "$tmp/go.mod" || ! cmp -s go.sum "$tmp/go.sum"; then
  cp "$tmp/go.mod" go.mod && cp "$tmp/go.sum" go.sum
  echo "go/otelcollector: go.mod or go.sum is not tidy: run go mod tidy" >&2
  exit 1
fi
mkdir "$tmp/ws"
(cd "$tmp/ws" && go work init "$repo/go" "$repo/go/otelcollector")
export GOWORK="$tmp/ws/go.work"
# Without this the checks would silently fall back to the released module.
resolved=$(go list -m -f '{{.Dir}}' github.com/action-state-group/capsule-emit/go)
[[ "$resolved" == "$repo/go" ]] || { echo "go/otelcollector: the workspace resolved the producer to $resolved, not $repo/go" >&2; exit 1; }
go vet ./...
go test -race ./...
# Go's test cache does not recheck files outside the module, so a change to
# only the generated Python table, the vectors or the Python join test's Go
# Collector fixture could reuse a cached pass.
go test -count=1 -run 'TestPythonTable|TestSharedVectors|TestGoCollectorFixture' ./capsuleexporter
(cd "$repo/test-vectors/otel" && shasum -a 256 -c SHA256SUMS)

echo "==> build"
go build -o "$tmp/otelcol-capsule" ./cmd/otelcol-capsule
go build -o "$tmp/capsule-verify-records" ./cmd/capsule-verify-records

# Both sockets stay open until both ports are known, so the two differ.
ports=$("$python" -c 'import socket; s = [socket.socket(), socket.socket()]; [x.bind(("127.0.0.1", 0)) for x in s]; print(*(x.getsockname()[1] for x in s))')
read -r port metrics_port <<< "$ports"
export CAPSULE_METRICS_PORT=$metrics_port
export OTLP_HTTP_ENDPOINT="127.0.0.1:$port"
export CAPSULE_SIGNING_KEY_FILE="$tmp/key.pem"
export CAPSULE_OUTPUT_PATH="$tmp/records.jsonl"

echo "==> collector on $OTLP_HTTP_ENDPOINT"
"$tmp/otelcol-capsule" --config "$repo/examples/otel-collector/config.yaml" > "$tmp/collector.log" 2>&1 &
collector_pid=$!
ready=0
for _ in $(seq 1 150); do
  if ! kill -0 "$collector_pid" 2> /dev/null; then break; fi
  if curl -s -o /dev/null --max-time 1 "http://$OTLP_HTTP_ENDPOINT/v1/traces"; then ready=1; break; fi
  sleep 0.2
done
if ((!ready)); then
  cat "$tmp/collector.log" >&2
  echo "collector did not start" >&2
  exit 1
fi

curl -sS -f --max-time 30 -X POST "http://$OTLP_HTTP_ENDPOINT/v1/traces" \
  -H "Content-Type: application/json" \
  -H "baggage: customer_id=SENTINEL-baggage" \
  --data-binary "@$repo/test-vectors/otel/fixture.json" > /dev/null

# The exporter writes from its own queue, so the sealed count can trail the
# request: scrape until it reaches the fixture's effects, then compare every
# metric with the totals the exporter logs when it stops.
echo "==> scrape the exporter's metrics"
effects=$("$python" -c 'import json, sys; print(sum(s["classification"] == "EFFECT" for s in json.load(open(sys.argv[1]))["configs"][0]["spans"]))' "$repo/test-vectors/otel/expected.json")
for _ in $(seq 1 50); do
  curl -sS -f --max-time 5 "http://127.0.0.1:$CAPSULE_METRICS_PORT/metrics" > "$tmp/metrics.txt"
  grep -Eq "^otelcol_exporter_capsule_sealed_spans\{.*\} ${effects}\$" "$tmp/metrics.txt" && break
  sleep 0.2
done
grep '^otelcol_exporter_capsule_' "$tmp/metrics.txt"

# Stopping the Collector writes what is queued and closes the file.
kill "$collector_pid"
wait "$collector_pid" || { cat "$tmp/collector.log" >&2; echo "collector exited non-zero" >&2; exit 1; }
collector_pid=
grep "capsule exporter totals" "$tmp/collector.log" || { cat "$tmp/collector.log" >&2; exit 1; }
for name in sealed observed invalid failed dropped; do
  total=$(sed -n "s/.*capsule exporter totals.*\"$name\": \([0-9]*\).*/\1/p" "$tmp/collector.log")
  grep -Eq "^otelcol_exporter_capsule_${name}_spans\{exporter=\"capsule\"[^}]*\} ${total:?}\$" "$tmp/metrics.txt" ||
    { echo "metric otelcol_exporter_capsule_${name}_spans does not match the logged total $total" >&2; exit 1; }
done

echo "==> verify records (Go verifier)"
"$tmp/capsule-verify-records" -public-key-file "$tmp/pub.pem" "$tmp/records.jsonl"

echo "==> parity with the Python port, and leak scan"
CAPSULE_WITNESS=off "$python" "$repo/test-vectors/otel/check_python.py" --records "$tmp/records.jsonl"
