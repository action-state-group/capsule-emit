# OTel Collector example

A Collector that receives OTLP over HTTP and seals each effect span with the
`capsule` exporter. What the exporter does and how to configure it:
[docs/extensions/otel-collector.md](../../docs/extensions/otel-collector.md).

Run the whole example, with its checks, from the repository root:

```bash
python -m pip install -e "./python[otel]"
bash examples/otel-collector/run.sh
```

It builds `otelcol-capsule` from `go/otelcollector`, starts it with
[`config.yaml`](config.yaml) on a free loopback port, posts
`test-vectors/otel/fixture.json`, verifies every record with
`capsule-verify-records`, and compares the blocks with both Python ports'
(`seal_otlp_file` and `CapsuleOTelSpanExporter`) over the same fixture. It needs Go, curl, openssl and a Python with
capsule-emit installed (`PYTHON` picks it; default `python3`).

To run the Collector by hand:

```bash
openssl genpkey -algorithm ed25519 -out key.pem
export OTLP_HTTP_ENDPOINT=127.0.0.1:4318
export CAPSULE_SIGNING_KEY_FILE=$PWD/key.pem
export CAPSULE_OUTPUT_PATH=$PWD/records.jsonl
(cd go/otelcollector && go run ./cmd/otelcol-capsule --config ../../examples/otel-collector/config.yaml)
```

In a second terminal, from the repository root, send the test spans, read the
metrics and verify the records. Records are written from a queue, so verify
once `sealed` has stopped rising; the verifier's record count then equals it:

```bash
curl -sSf -X POST http://127.0.0.1:4318/v1/traces -H 'Content-Type: application/json' --data-binary @test-vectors/otel/fixture.json
curl -sS http://127.0.0.1:8888/metrics | grep '^otelcol_exporter_capsule'
openssl pkey -in key.pem -pubout -out pub.pem
(cd go/otelcollector && go run ./cmd/capsule-verify-records -public-key-file ../../pub.pem ../../records.jsonl)
```

Records are appended to `records.jsonl`, one per effect span. Each says it
came from the telemetry pipeline (`provenance: "collector"`). While it runs,
the exporter's sealed, observed, invalid, failed and dropped counts are at
`http://127.0.0.1:8888/metrics` ([Metrics](../../docs/extensions/otel-collector.md#metrics));
it also logs the totals when the Collector stops.
A span the pipeline delivers twice is sealed twice.
