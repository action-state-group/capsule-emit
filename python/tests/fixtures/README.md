# Test fixtures

## go_collector_record.json

A record the Go Collector exporter sealed (`capsuleexporter.Sealer.Seal`),
which `test_agentgateway_join.py` joins as `GO_COLLECTOR_RECORD`. The Go test
`TestGoCollectorFixture` in `go/otelcollector/capsuleexporter/record_test.go`
seals the same input and fails when the sealer's record no longer matches this
file. It compares every member exactly, except the three derived from the
random UUID in `action_id` (the UUID suffix, `capsule_id` and `signature`),
which it checks for form, and it verifies both records' signatures.

After a deliberate change to the record, regenerate the file from
`go/otelcollector` and rerun the Python join tests:

```bash
go test ./capsuleexporter -run TestGoCollectorFixture -update
(cd ../../python && python -m pytest -q tests/test_agentgateway_join.py)
```
