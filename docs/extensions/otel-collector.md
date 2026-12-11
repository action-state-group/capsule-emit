# OpenTelemetry Collector exporter: seal effect spans in the tracing pipeline

The `capsule` exporter (`go/otelcollector/capsuleexporter`) runs in an
OpenTelemetry Collector. For each span that classifies as an effect, it writes
one signed Agent Action Capsule carrying the
`org.agentactioncapsule.otel` block described in
[otel-correlation.md](otel-correlation.md) and defined in
[draft-palanisamy-scitt-aac-otel-01](https://datatracker.ietf.org/doc/draft-palanisamy-scitt-aac-otel/01/). An operator with one tracing
pipeline can seal without changing applications.

It is the reference implementation of the span classification, the
default-deny allow-list and the block. The Python `CapsuleOTelSpanExporter`
and `seal_otlp_file` are ports of those three: both pass the shared vectors in
[`test-vectors/otel`](../../test-vectors/otel), which compare the block and the
record's `effect` (absent), `provenance` (`collector`) and `agent_output_digest`
members. Their `runtime` is `"otel"`, not `"otel-collector"`, which names this
component ([#545](https://github.com/action-state-group/capsule-evidence/issues/545)).
Records they sealed before that change keep their `effect` member.
One block member can differ: the Python SDK keeps no raw `tracestate` header,
so the live exporter digests the SDK's re-serialization of it, and its
`tracestate_digest` equals the Collector's only when the header was already in
that form.

The allow-list table was transcribed against
[draft-palanisamy-scitt-aac-otel-00](https://datatracker.ietf.org/doc/draft-palanisamy-scitt-aac-otel/00/),
which the code and [otel-correlation.md](otel-correlation.md) cite.

Released as the Go module `github.com/action-state-group/capsule-emit/go/otelcollector` v0.1.0, which requires the root module `github.com/action-state-group/capsule-emit/go` v0.6.0.

## What it does

- **Observes only.** It is an exporter: it reads the spans the pipeline hands
  it and cannot change what any other component receives. It seals each
  effect span as it arrives and hands the signed record to its own writer, so
  a slow disk never delays the exporters after it or the OTLP response, and
  it never returns an error to the pipeline, so a failed seal never causes a retry or a refused request
  upstream.
- **Seals effects, not reads.** Each span is classified from its own
  attributes: a model inference span (`gen_ai.operation.name` `chat`,
  `text_completion`, `generate_content` or `embeddings`, with no
  `gen_ai.tool.name`, or a blank one) is an observation; then `http.request.method`
  (`GET`, `HEAD`, `OPTIONS` are reads); then `db.operation.name`,
  `messaging.operation.type` and `rpc.method`; a span none of these decides is
  an effect, the fail-safe default. Only effects are sealed. The
  attribute names, the values each rule recognizes and the allow-list are one
  table, `capsuleexporter/table.go`; the Python port's
  `python/capsule_emit/_otel_table.py` is generated from it (in
  `go/otelcollector`: `go test ./capsuleexporter -run TestPythonTable -update`)
  and `TestPythonTable` fails when the two differ.
- **Default-deny.** Only allow-listed attributes reach the block. Trace, span
  and parent ids are SHA-256 digests unless `clear_trace_context` is set;
  `tracestate` is only ever a digest; the span name is carried in clear only
  with `clear_trace_context`. The digests are unsalted SHA-256, so they hide
  only values that cannot be guessed: anyone can test a guess such as the span
  name `POST /refunds` against the record's `action_id` and
  `agent_input_digest`. A float value is carried as its RFC 8785 decimal
  string (`0.7` becomes `"0.7"`); a value with no such form (NaN, an infinity,
  an integer beyond ±(2^53−1)), a map or bytes is left out. Prompt and
  completion content, tool arguments and results, baggage and end-user ids
  never enter a record.
- **Says where it came from.** Every record has `provenance: "collector"` and
  `compute_attestation.runtime: "otel-collector"`: it was sealed from the
  telemetry pipeline, not by the application at the action. It has no
  `effect` member, because a tap sees that a span ended and its status, never
  the effect's response. `agent_output_digest` commits only whether the span
  reported an error: OTLP status `ERROR` as `"ERROR"`, `OK` and `UNSET` both
  as `"OK"`.

## Record

One JSON object per line in `output_path`, a flat records file rather than a
ledger store: the Capsule's members plus `signature` (the Producer Envelope,
hex) and `key_id` (the Ed25519 public key, hex). The block is at
`model_attestation.compute_attestation["org.agentactioncapsule.otel"]`, the
same path as the Python producer's.

Verify a file with:

```bash
capsule-verify-records -public-key-file pub.pem records.jsonl
```

(Installed as under "Building it into a Collector"; from a checkout of this
repository, run
`go run ./cmd/capsule-verify-records -public-key-file pub.pem records.jsonl` in
`go/otelcollector` instead.)

It checks AAC Class 1, the envelope over the recomputed `capsule_id`, and that
the envelope's key is both the record's `key_id` and the key you trust. Each
line names the `provenance` the record declares (quoted, or `not declared`),
and the totals are split by it, so records this exporter sealed
(`"collector"`) are never counted with records from another producer tier:

```
ok   3f9c…e1 [provenance "collector"]
ok   a07b…54 [provenance "collector"]
2 records, 0 failed
by declared provenance:
  "collector": 2 records, 0 failed
```

A record whose `org.agentactioncapsule.otel` block is not one a producer could
have sealed ([Verification](otel-correlation.md#verification)) gets one more
line after its verdict, naming its line, its capsule id when it verified, and
the problems as codes, never the malformed value. The verdict, the totals and
the exit status do not change:

```
ok   5b1d…9a [provenance "collector"]
warn line 3 5b1d…9a: trace context (org.agentactioncapsule.otel block) is malformed (tracestate_in_clear); it is not used, and the verdict above is unchanged
```

## Configuration

```yaml
exporters:
  capsule:
    operator: acme-co                  # required
    developer: my-agent@v1             # required
    signing_key_file: /etc/capsule/key.pem   # required, PEM PKCS #8 Ed25519
    output_path: /var/lib/capsule/records.jsonl  # required, appended to; mode 0600
    clear_trace_context: false
    admit_conditional: []              # e.g. [gen_ai.workflow.name]
```

`operator`, `developer`, `clear_trace_context` and `admit_conditional` match
the Python exporter's parameters of the same names; `signing_key_file` and
`output_path` are the Collector's own. Any other key is refused when the
Collector loads its configuration. A record has a `semconv` member only when
its span carries an allow-listed attribute, and that member's `source` always
names the conventions commit the allow-list table was drawn from
(`open-telemetry/semantic-conventions-genai@8c1b98a`) and cannot be set. `admit_conditional` accepts
only the allow-list's conditional rows (`gen_ai.workflow.name`,
`gen_ai.tool.call.id`, `gen_ai.data_source.id`, `gen_ai.memory.store.id`,
`gen_ai.prompt.name`, `gen_ai.prompt.version`); name one only after checking
its condition. Turn on `clear_trace_context` only after the privacy assessment
the draft requires.

The exporter creates `output_path` with mode 0600 and refuses to start on an
existing file that group or others can access, or one that ends in a partial
line (see Operating notes).

Create a key with `openssl genpkey -algorithm ed25519 -out key.pem` and its
public key with `openssl pkey -in key.pem -pubout -out pub.pem`. Both need
an openssl with Ed25519 (OpenSSL 1.1.1 or later). The LibreSSL that ships with
macOS cannot make Ed25519 keys, so there run `brew install openssl` and use
`$(brew --prefix openssl)/bin/openssl`.

## Building it into a Collector

The metrics under [Metrics](#metrics) are not in v0.1.0: they are on `main`
and in the next `go/otelcollector` release. To have them before that release,
run the Collector from a checkout as the example's
[README](../../examples/otel-collector/README.md) shows. The `config.yaml`
beside it sets the metrics endpoint's port from `CAPSULE_METRICS_PORT`
(default 8888).

`go/otelcollector/cmd/otelcol-capsule` is a minimal Collector (OTLP receiver
and this exporter) for trying it out. Install it, and the verifier for its
records, with Go 1.27 or later; the binaries land in `GOBIN`, or `$(go env GOPATH)/bin`:

```bash
go install github.com/action-state-group/capsule-emit/go/otelcollector/cmd/otelcol-capsule@latest
go install github.com/action-state-group/capsule-emit/go/otelcollector/cmd/capsule-verify-records@latest
```

Run the installed Collector with the `config.yaml` of the same release
([`examples/otel-collector/config.yaml`](../../examples/otel-collector/config.yaml)
at its tag), which reads three environment variables. In an empty directory,
fetch it and make a signing key (see [Configuration](#configuration) for which
`openssl`):

```bash
VERSION=$(go list -m -f '{{.Version}}' github.com/action-state-group/capsule-emit/go/otelcollector@latest)
curl -sSfO "https://raw.githubusercontent.com/action-state-group/capsule-evidence/refs/tags/go/otelcollector/$VERSION/examples/otel-collector/config.yaml"
openssl genpkey -algorithm ed25519 -out key.pem
openssl pkey -in key.pem -pubout -out pub.pem
export OTLP_HTTP_ENDPOINT=127.0.0.1:4318
export CAPSULE_SIGNING_KEY_FILE=$PWD/key.pem
export CAPSULE_OUTPUT_PATH=$PWD/records.jsonl
otelcol-capsule --config config.yaml
```

To add the exporter to your own distribution, import
`github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter`,
run `go get github.com/action-state-group/capsule-emit/go/otelcollector@latest`
and then `go mod tidy` (the module requires
`github.com/action-state-group/capsule-emit/go` v0.6.0, and is built against
Collector v1.72.0 / v0.166.0, so `go mod tidy` raises an older distribution to
those), add `capsuleexporter.NewFactory()` to its exporters and put `capsule`
in a traces pipeline beside your other exporters.

## Metrics

The exporter reports its counts as the Collector's internal telemetry, while it
runs. All five are monotonic counters of unit `{spans}` with one attribute,
`exporter`, the component's id (`capsule`, or `capsule/<name>`).

| Metric | Counts |
|---|---|
| `otelcol_exporter_capsule_sealed_spans` | effect spans sealed and written to `output_path` |
| `otelcol_exporter_capsule_observed_spans` | spans classified as observations, which are not sealed by design (model inference and reads) |
| `otelcol_exporter_capsule_invalid_spans` | effect spans not sealed for a malformed or all-zero id |
| `otelcol_exporter_capsule_failed_spans` | effect spans that failed to seal, or whose record was not written |
| `otelcol_exporter_capsule_dropped_spans` | effect spans whose record the writer's queue could not take |

Each starts at 0 when the Collector starts. The Collector's own
`otelcol_exporter_sent_spans` counts every span as sent to this exporter,
because it never returns an error to the pipeline: do not use it to tell
whether records were written.

`service.telemetry.metrics` decides where they go; `level: none` turns them off.

- **Prometheus scrape.** With nothing configured, the Collector serves
  `http://localhost:8888/metrics` with the names above. A `prometheus` reader
  of your own, such as the one in the example's
  [`config.yaml`](../../examples/otel-collector/config.yaml), keeps them unless
  it sets `without_type_suffix: false` or `without_units: false`, which add
  suffixes (`_total`, and `_seconds` on the uptime the alerts below use).
  Check the names in a scrape before you rely on a rule.
- **OTLP push.** A periodic reader sends them to an OTLP endpoint:

  ```yaml
  service:
    telemetry:
      metrics:
        readers:
          - periodic:
              interval: 60000   # milliseconds
              exporter:
                otlp:
                  protocol: http/protobuf
                  endpoint: https://metrics.example.com:4318
  ```

## Operating notes

- Signed records wait for the writer in a queue of at most 4096 records and
  64 MiB; a record that does not fit is dropped and counted, never waited for.
  There is no retry. At shutdown the exporter writes what is queued, until the
  Collector's shutdown deadline, and logs its totals: `sealed`, `observed`,
  `invalid`, `failed` and `dropped`.
  Its logs never include a span name, id or attribute.
- After a failed write the file may end in a partial line, so the exporter
  stops writing and counts every later effect span as failed until it is restarted.
  At the next start it refuses a file that ends in a partial line; follow
  [Recovering from a failed write](#recovering-from-a-failed-write).
- A span delivered twice (a client or Collector retry) is sealed twice, as two
  records with different `capsule_id`s.

### Alerts

Alert on `dropped` and `failed`: each is an effect span with no record.
`invalid` spans have no record either; they point at the ids the producer sends
rather than at this exporter, so watch that count too. These Prometheus rules
use the names above:

```yaml
groups:
  - name: capsule-exporter
    rules:
      - alert: CapsuleExporterDropped
        expr: >-
          increase(otelcol_exporter_capsule_dropped_spans[5m]) > 0
          or (otelcol_exporter_capsule_dropped_spans > 0
              and on (job, instance) otelcol_process_uptime < 300)
        annotations:
          summary: The capsule exporter dropped effect spans (queue full or not running); they have no record.
      - alert: CapsuleExporterFailed
        expr: >-
          increase(otelcol_exporter_capsule_failed_spans[5m]) > 0
          or (otelcol_exporter_capsule_failed_spans > 0
              and on (job, instance) otelcol_process_uptime < 300)
        annotations:
          summary: The capsule exporter failed to seal or write; check its output file.
      - alert: CapsuleExporterFailedSinceStart
        expr: otelcol_exporter_capsule_failed_spans > 0
        annotations:
          summary: The capsule exporter has failed spans since it started; after a failed write it writes nothing until restarted.
```

`increase` sees a counter that rises between two scrapes in the window. The
`or` part covers a restart: it fires for a count above 0 in the Collector's
first 5 minutes (`otelcol_process_uptime`, in seconds), which `increase` misses
when the first scrape is already above 0. Neither sees what is counted after
the last scrape of a process, or a rise that falls wholly in a scrape outage
longer than the window; the shutdown totals line, if it was logged, still has
them.

`failed` rises only while effect spans arrive: after a failed write on a quiet
pipeline it stays at 1, and `CapsuleExporterFailed` clears after the window
although nothing more can be written until the restart.
`CapsuleExporterFailedSinceStart` stays on until that restart. It also stays on
after a failure to seal, which does not stop writing.

### Recovering from a failed write

1. Stop the Collector. Its `capsule exporter totals` log line gives the final
   `failed` and `dropped` counts of this run; note them, because they start
   again at 0 on the next start. If the Collector's shutdown deadline passed
   before the writer finished, there is no totals line: note the last scraped
   values, which may undercount.
2. Move the output file aside, under a name no file has, and keep it
   unchanged. A rename needs no free space on a full disk:

   ```bash
   faulty=records.jsonl.faulty-$(date -u +%Y%m%dT%H%M%SZ)
   mv -n records.jsonl "$faulty" && test ! -e records.jsonl && echo "$faulty"
   ```

   Go on only when it prints the new name. `mv -n` replaces no file: if it
   prints nothing and reports no error, the name was taken, so run both lines
   again. If the disk is too full even to rename, free some space on it first,
   leaving `records.jsonl` as it is.

3. Count its complete lines with `wc -l < "$faulty"`. If that is 0, it holds
   no complete record: go to step 5. Otherwise copy those lines, leaving out a
   partial last line, to a disk with room for them (not a full output disk):

   ```bash
   copy=$(mktemp /path/with/room/records.jsonl.complete.XXXXXX) &&   # choose the directory
   head -n "$(wc -l < "$faulty")" "$faulty" > "$copy" &&
   wc -l < "$faulty" && wc -l < "$copy"
   ```

   Go on only when it prints two equal counts: a copy cut short at the end of a
   record would also verify.
4. Verify the copy, not the original: the verifier also checks a partial last
   line and reports it as a failure. (From a checkout, run it as under
   [Record](#record), with absolute paths.)

   ```bash
   capsule-verify-records -public-key-file pub.pem "$copy"
   ```

5. Fix what made the write fail (a full disk, for example), then start the
   Collector. With the file moved, it creates a new one at `output_path`.
6. Account for the gap with the counts from step 1: each is an effect span of
   that run that has no record. `failed` holds the one whose write failed,
   every one after it and any that failed to seal; `dropped` holds those the
   queue refused. `invalid` spans, in the same totals line, have no record
   either. All count from the Collector's start, so they can include
   losses from before this fault; your scraped history shows when each rose.
   The exporter keeps nothing else about these spans: find them, if you need
   them, in the other backends the same pipeline exports to. Spans sent while
   the Collector was stopped are in neither count.

## Tests

`examples/otel-collector/run.sh` is the one entry that `scripts/check.sh` and
the `OTel Collector component` workflow run: the module's checks and race
tests (shared vectors, leak tests with a clear and a digest mutant), an
uncached run of the generated-table drift check and the shared vectors, a real
Collector run over the fixture, Go verification of every record, and
`test-vectors/otel/check_python.py`, which runs the Python ports
(`seal_otlp_file`, and `CapsuleOTelSpanExporter` over SDK spans built from the
fixture) and compares every producer's blocks with the reference, field by
field, and scans all records for never-enters values in clear and as their
SHA-256.
