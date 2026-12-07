# `org.agentactioncapsule.otel` — OpenTelemetry correlation (v0, digests-only)

**Namespaced payload extension**, per draft-palanisamy-scitt-aac-otel-00. Lives in
`model_attestation.compute_attestation["org.agentactioncapsule.otel"]` — see
[Where the block lives in v0](#where-the-block-lives-in-v0) for why, not the draft's own
top-level-payload-member framing.

This page is the block's reference. For the ways to produce capsules from an OpenTelemetry
setup, and which to choose, see [Capsules for OpenTelemetry users](../otel/README.md).

## Why

Agent runtimes already emit OpenTelemetry spans for tool calls, model invocations, and
handoffs. A Capsule seals a signed, content-addressed record of the same actions at the
effect boundary. Without this extension the two are joinable only by convention — matching
timestamps, hoping nothing raced. This extension makes the join explicit and cheap to
verify: a Capsule carries digests of the trace/span identifiers that observed the action,
and (best-effort — see below) the span carries the Capsule's own id.

## What ships in v0

`capsule_emit.otel.CapsuleOTelSpanExporter` — an OpenTelemetry Python SDK `SpanExporter`
(`pip install "capsule-emit[otel]"`):

```python
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from capsule_emit.otel import CapsuleOTelSpanExporter

provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(
    CapsuleOTelSpanExporter(operator="acme-co", developer="my-agent@v1")
))
```

Every span it sees is classified `observation`/`effect` via the two-signal taxonomy
(`docs/whats-consequential.md`, "Reading Signal 1 off an OpenTelemetry span" —
`capsule_emit.otel.classify_span_signal_1`). Only `effect` spans are sealed — the same
"why reads are not sealed by default" posture every other capsule-emit adapter takes.

**GenAI model calls are not sealed.** A span whose `gen_ai.operation.name` is a model
inference call (`chat`, `generate_content`, `text_completion` or `embeddings`) is an
`observation` and seals nothing, even when it also carries `http.request.method: POST`. A
model call is not an action done. A tool span (`execute_tool`, or any span with a non-empty
`gen_ai.tool.name`) is classified as before, and a span with no deciding attribute is still
classified as an effect span, and sealed, by the fail-safe default. `seal_otlp_file` applies the same rule.
A record sealed from a span carries no `effect` member, because a span's end and status are
not an observed response (the -05 confirmed-effect invariant); it carries `provenance:
"collector"` and `runtime: "otel"`, and commits the span status only in
`agent_output_digest`. Records sealed before this change
([#545](https://github.com/action-state-group/capsule-emit/issues/545)) keep their
`effect` member.

**The Go Collector component is the reference.** Span classification, the allow-list
and this block are owned by capsule-emit's Go OpenTelemetry Collector component
([#519](https://github.com/action-state-group/capsule-emit/issues/519)), with the Python
exporter and `seal_otlp_file` as its ports. The classification's attribute names and values
and the allow-list are one table in the Go component; the Python port reads a module generated
from it, and a check fails when the two differ. Python matches
Go exactly: `db.operation.name` and `messaging.operation.type` are trimmed of ASCII whitespace
only and folded in ASCII case only, so a value with any non-ASCII character (`ſelect`,
`receİve`, a value padded with U+00A0) or padded with a control separator (U+001C to U+001F)
is not recognized: that rule decides nothing, and the span seals by the fail-safe default
unless a later rule decides it. When the HTTP method decides the span (no GenAI inference
operation came first), an `http.request.method` with a non-ASCII character is an effect.
The exporter composes at the OpenTelemetry Python SDK
level, the same way every other adapter here plugs into its host framework's own seam.
The Go component is documented in [otel-collector.md](otel-collector.md).

## The block

Every field below is **digest-only by default** — v0's own conservative choice on top of the
draft (see [Why v0 defaults every ID to a digest](#why-v0-defaults-every-id-to-a-digest)):

| Field | v0 default | Opt-in clear (`clear_trace_context=True`) |
|---|---|---|
| `trace_id` | `SHA-256(trace_id)` | raw 32-hex |
| `span_id` | `SHA-256(span_id)` | raw 16-hex |
| `parent_span_id` | `SHA-256(parent_span_id)` | raw 16-hex |
| `span_name` | omitted (the mapping profile defines no digest form for it) | raw string; omitted when the span name is empty |
| `trace_flags` | raw 2-hex (no privacy concern named in the draft); omitted when `00` | — |
| `tracestate_digest` | always `SHA-256(tracestate)`, over the value as received (see below) | never clear — the draft is unconditional here |
| `resource.*` | only `service.name`/`service.version`/`service.namespace`/`deployment.environment.name`/`telemetry.sdk.{name,version}`, clear | — |
| `semconv.*` | per-attribute tier (read-only view: `capsule_emit.otel.allowlist.SEMCONV_ATTRS`); conditional rows omitted | conditional rows: see below |

**Values.** A clear value that is a float, also inside an array, is carried as its RFC 8785
decimal string (`0.7` as `"0.7"`, `1.0` as `"1"`), because a capsule refuses JSON floats. A
value with no such form (NaN, an infinity, or an integer outside ±(2^53−1), also inside an
array) is omitted, and the span still seals. A `digest_only` row digests a string value's
UTF-8 bytes and omits any other value. `trace_flags` of `00` is omitted, since OTLP cannot tell
an explicit zero from an absent field. These rules match the Go Collector component
([#519](https://github.com/action-state-group/capsule-emit/issues/519)).

**Allow-list, default-deny.** Any attribute not in the semconv table (`SEMCONV_ATTRS` is its read-only view) — including everything the
draft marks `never-enters` (prompt/completion content, tool arguments/results, memory/retrieval
text, session/end-user identifiers) — is silently dropped. It is never read into a digest,
never touched, full stop. `python/tests/test_otel_processor.py`'s
`test_LEAK_MUTANT_never_enters_key_promoted_to_clear_safe_leaks_through_real_builder` proves
this by running the REAL block builder against a deliberately-poisoned allow-list and showing
the leak, then the same call against the real table showing none.

**The public tables are read-only.** `RESOURCE_ATTRS` and `SEMCONV_ATTRS` are read-only views
(`types.MappingProxyType`) over copies of the private tables the block builder reads, so assigning
into them raises `TypeError`, and neither assigning into nor rebinding a public table name changes
a later block or its `semconv.source`. The Go exporter's `ResourceAttributes` and
`SemconvAttributes` are deprecated copies that `BuildBlock` and config validation never read, so
writing to or rebinding them has no effect either
([#586](https://github.com/action-state-group/capsule-emit/issues/586)).

**Conditional attributes are opt-in by name.** Six semconv rows are clear-safe only under a
condition this library cannot check: `gen_ai.workflow.name` (fixed names only, never
user-derived), `gen_ai.tool.call.id` (only if non-identifying), `gen_ai.data_source.id` and
`gen_ai.memory.store.id` (only a deployment constant naming a store), and
`gen_ai.prompt.name`/`gen_ai.prompt.version` (small value spaces). They are omitted unless the
deployment admits each one it has checked:

```python
CapsuleOTelSpanExporter(
    operator="acme-co", developer="my-agent@v1",
    admit_conditional=frozenset({"gen_ai.workflow.name", "gen_ai.tool.call.id"}),
)
```

The semconv table is pinned to `open-telemetry/semantic-conventions-genai@8c1b98a`, and
`semconv.source` always names that commit: no option sets another. Attribute names that do not
exist at that commit are not in the table, and registry attributes the mapping does not
classify are dropped.

`tracestate_digest` is SHA-256 over the `tracestate` value as received, as the Go Collector
component and `seal_otlp_file` read it from OTLP. The OpenTelemetry Python SDK parses the
header and keeps no raw bytes, so `CapsuleOTelSpanExporter` and `seal(..., trace_context="current")`
digest the SDK's serialization (`TraceState.to_header()`): the same digest whenever the
header is already in that form (`a=1,b=2`), a different one when it carries optional
whitespace around its members (`a=1 , b=2`).

## Where the block lives in v0

The draft frames `org.agentactioncapsule.otel` as a **top-level payload member**, parallel to
`action_id`/`operator`/etc. Nothing in the currently-released `agent_action_capsule.emit()`
(spec -04, format_version `"4"`) accepts an arbitrary top-level member yet — only
`compute_attestation` (nested under `model_attestation`) is extensible today, the same
container [`ext.mcp`](mcp-toolset-digest.md) already uses. v0 places this block there too. If
the base profile later names a top-level extension container, only the JSON path moves; the field
names, tiers, and shape do not.

## Why v0 defaults every ID to a digest

The draft leaves `trace_id`/`span_id`/`parent_span_id`/`span_name` clear-safe *conditional* on
a producer privacy assessment this library cannot perform mechanically: "Producers MUST
classify trace and span IDs as clear-safe only when the observability systems they index do
not themselves hold end-user identity ... Otherwise the IDs MUST be carried as digests." v0
takes the safe branch as the default and makes the clear-text branch an explicit,
per-deployment opt-in (`clear_trace_context=True`) — never a default a deployment falls into
without deciding.

## Outcome-context tagging — wired to a real Baggage read, empty allow-list by design

`org.agentactioncapsule.otel` can never carry OpenTelemetry Baggage entries — the draft is
unconditional: "no field of `org.agentactioncapsule.otel` MAY carry: ... OpenTelemetry baggage
entries ... clear or as a digest." Outcome-context tagging (tagging a sealed span with a
baggage-carried exchange/reconciliation state) is therefore a **sibling** compute_attestation
key, `ext.otel.outcome_context`, never nested inside the block above.

`CapsuleOTelSpanExporter.export()` reads `opentelemetry.baggage.get_all()` once per export call
and threads it through to `build_outcome_context_block`. This is reliable under synchronous
export (`SimpleSpanProcessor`, where the originating Context is still attached) and empty under
async/batched export — the same "current context at export time" limitation that keeps the
exporter from stamping spans, but a missed tag rather than a wrong one, since this function only ever adds
allow-listed keys, never invents values.

`outcome_context_baggage_keys` is an explicit, caller-supplied allow-list — **empty by
default**, so even with baggage flowing correctly, v0 tags nothing until a deployment opts in.
No design note naming the real baggage keys exists yet, so v0 does not guess them. Configuring
the real keys once they exist is a one-line change:

```python
CapsuleOTelSpanExporter(
    operator="acme-co", developer="my-agent@v1",
    outcome_context_baggage_keys=frozenset({"the.real.key.once.it.exists"}),
)
```

Values are always digested — baggage is unstructured, caller-supplied string data with no
allow-list of its own, unlike `semconv`.

## The span reference: `receipt.digest`, `action.verb`, `decision`

A span points at a capsule in the field names of the AAC
[telemetry-binding profile](https://github.com/action-state-group/agent-action-capsule/blob/main/docs/telemetry-binding-profile.md):
a reference, never a copy.

| Span attribute | Value | Profile |
|---|---|---|
| `receipt.digest` | the capsule's `capsule_id`, 64 lowercase hex | MUST |
| `action.verb` | the mediated action's verb | MUST |
| `decision` | the guard's verdict: `ALLOW`, `DENY`, `MODIFY`, `STEP_UP` or `DEFER` | MUST |

`capsule_emit.otel.stamp_capsule_reference` sets them on a live span, before that span's own
`span.end()`:

```python
from capsule_emit.holds import Action, HoldEngine
from capsule_emit.otel import stamp_capsule_reference

engine = HoldEngine(cap_minor={"money.transfer": 10_000_000})
with tracer.start_as_current_span("execute_tool transfer_funds") as span:
    action = Action(verb="transfer_funds", operator="acme-co", developer="my-agent@v1",
                    action_class="money.transfer", amount_minor=500_000)
    verdict = engine.evaluate_and_reserve(action)  # the guard seals its decision capsule
    if verdict.capsule is not None:
        stamp_capsule_reference(
            span,
            verdict.capsule["capsule_id"],
            action_verb=action.verb,
            decision={"allow": "ALLOW", "deny": "DENY"}[verdict.outcome],
        )
```

`action_verb` is required. `decision` is set only when the caller has one, never as an empty
or null placeholder. Without a capsule id (no capsule was sealed) it sets nothing, as the
profile asks, so a span with no reference may mean no capsule was sealed for that decision. It refuses
a malformed capsule id, an empty verb, a `decision` outside the five values, and a second,
different capsule on a span that already references one. **A span stamped without `decision`
carries a partial reference:** it still finds the capsule, but the profile lists `decision` as
MUST, so the span conforms to the profile only when `decision` is given. Pass it whenever a
guard decided the action.

The capsule id, verb and decision come from the same guard result; never pass a `decision`
the guard did not return. A tracer configured with a span attribute limit may drop or truncate
these attributes like any other (the SDK default allows 128 attributes), so a missing reference
can also mean the tracer dropped it; the ledger, not the span, says whether a capsule exists.

The attributes are advisory: a verifier recomputes `capsule_id` from the capsule itself, and a
span that disagrees with the capsule is a defect in the span, not in the capsule.

**`CapsuleOTelSpanExporter` never stamps the span it exports, and that is an OpenTelemetry SDK
constraint, not a missing feature.** `SpanExporter.export()` receives already-ended, immutable
`ReadableSpan` objects, and the SDK's `Span.set_attribute()` silently no-ops once `end()` has
been called. "The current span at export time" is not the exported span: under a synchronous
`SimpleSpanProcessor` it is typically the *parent*, and under batched export often nothing at
all. Stamping it would join the wrong span, which is worse than no join.

## Sealing with the active span's trace context

`seal(payload, trace_context="current")` adds the active span's `org.agentactioncapsule.otel`
block to the capsule: the same block, with the same digest-only defaults, that
`CapsuleOTelSpanExporter` builds for that span.

```python
with tracer.start_as_current_span("execute_tool book_flight"):
    capsule = seal(booking, operator="acme-co", developer="my-agent@v1", trace_context="current")
```

- With no active span, or without `opentelemetry` installed, the capsule has no block and no
  error is raised.
- Once the seal succeeds, `CapsuleOTelSpanExporter` in the same process skips that span, so it
  is not sealed twice. A seal that fails leaves the span to the exporter. A span-reference stamp
  alone never makes the exporter skip a span. The mark lives in the process only: a span
  exported to a file and backfilled later, or sealed by a Collector, is not covered.
- The block reflects the span's attributes when `seal()` runs; attributes set later are not in
  it.
- In the slot form, `seal(can(...), did(...), trace_context="current")`, the block goes on the
  composition only, never on its members.
- `seal(received(...), trace_context="current")` is refused, like every other outer option on
  an already-carried capsule.

## Verification

This extension defines no verification behavior beyond the base profile's. The block's
presence, absence, or content never changes a Capsule's Class 1/2 verdict — a verifier that
does not implement this extension ignores it entirely.

capsule-emit's readers also check that a block is one a producer could have sealed
(`capsule_emit.otel.block.block_problems`, Go `capsuleexporter.BlockProblems`): each id is
lowercase hex of its W3C length and not all zeros, or a 64-character SHA-256 digest, and the
ids are all clear or all digest (`span_name` only with clear ids); `trace_flags` is 2
lowercase hex characters and `tracestate_digest` 64; `tracestate` never appears in clear and no member outside
the field set above appears; `semconv` names its `source` and holds at least one attribute,
each a row of the allow-list (any conditional row, since a reader cannot see which ones the
deployment admitted), a digest-only row holding a digest and any other a clear value;
`resource` holds only its clear-safe rows with clear values. A clear value is what a producer
writes: a string, a boolean, an integer within ±(2^53−1), or an array of those. A
block that fails is not used: the trace join shows the record as **malformed trace context**,
and `capsule-emit verify --store` and `capsule-verify-records` print a warning under the
record's verdict line; the verdict does not change. `capsule-verify-records` also
[leaves such a record out of its span groups](#grouping-the-records-of-one-span). Each names the problems as stable codes, such as
`trace_id_malformed` or `tracestate_in_clear`, never the malformed value.
[`test-vectors/otel/malformed`](../../test-vectors/otel/malformed) holds signed records around
malformed blocks and the codes both ports report.

## Grouping the records of one span

A deployment can seal one span twice: the application with
[`seal(..., trace_context="current")`](#sealing-with-the-active-spans-trace-context), and a
[Collector](otel-collector.md) that receives the same span. `capsule-verify-records` lists the
two records together.

It takes several files and several public keys. Get each producer's records as JSON Lines, and
its public key. You need `jq` and OpenSSL 1.1.1 or later: the `openssl` that ships with macOS is
LibreSSL, which cannot read Ed25519 keys, so there set `OPENSSL` to Homebrew's, as below.
`CAPSULE_SIGNING_KEY_FILE` and `CAPSULE_OUTPUT_PATH` are the exporter's key and output file, as [the example](../../examples/otel-collector) sets them.

```bash
OPENSSL=openssl   # on macOS: OPENSSL="$(brew --prefix openssl)/bin/openssl"

# The application's records, from its seal() ledger. `ledger view --json` prints
# only the capsules, as one JSON array.
# mktemp makes a new file that only you can read.
app=$(mktemp app.jsonl.XXXXXX)
capsule-emit ledger view ./capsule-ledger --json | jq -c '.[]' > "$app"

# The application's public key, from the key seal() created beside that ledger. If you
# configured another signing key, use that one.
"$OPENSSL" pkey -in capsule-ledger.signing_key.pem -pubout -out app.pub.pem

# The Collector's public key, from the key its exporter signs with. Its records are already
# JSON Lines: the file the exporter writes.
"$OPENSSL" pkey -in "$CAPSULE_SIGNING_KEY_FILE" -pubout -out collector.pub.pem

capsule-verify-records -public-key-file app.pub.pem -public-key-file collector.pub.pem \
  "$app" "$CAPSULE_OUTPUT_PATH"
```

Several files and keys need a `capsule-verify-records` newer than `go/otelcollector` v0.1.0.
Until that release, build it from a checkout of this repository, with Go 1.27 or later, and run
the binary it writes at the checkout's root in place of `capsule-verify-records`:

```bash
(cd go/otelcollector && go build -o ../../capsule-verify-records ./cmd/capsule-verify-records)
```

Every record is verified as before, and its signing key must be one of the keys you passed. The
keys are not tied to files: any of them may sign any record. A producer whose key changed signed
its older records with the old one; pass that key too, with another `-public-key-file`, or they
fail. With several files, each `FAIL`
and `warn` line names the file and line. After the totals, the report lists the verified records
by the span their block names. In this example the digests are shortened; the command prints
them in full:

```
ok   b86f…12 [provenance not declared]
ok   c761…cd [provenance "collector"]
ok   f7a8…94 [provenance "collector"]
3 records, 0 failed
by declared provenance:
  "collector": 2 records, 0 failed
  not declared: 1 record, 0 failed
by span (trace and span id digests; records listed together name the same span, and none is evidence for another):
  trace 4853…29 span 1664…d4: 2 records
    app.jsonl.k3Vq1x:1 b86f…12 [provenance not declared]
    records.jsonl:1 c761…cd [provenance "collector"]
  trace 006a…47 span 647a…a8: 1 record
    records.jsonl:2 f7a8…94 [provenance "collector"]
```

- Records are listed together when their blocks name the same trace id and the same span id,
  compared as SHA-256 digests. A block with clear ids
  (`clear_trace_context`) is digested first, so it groups with a block that holds digests.
- Every span is listed, those with the most records first, including a span with one record.
- **Being listed together confirms nothing.** Each record was verified on its own. The block is
  what its producer wrote, and one record of a span is not evidence for another. The provenance
  shown is what each record declares; an application's `seal()` record declares none unless you
  pass one.
- A record that fails verification (a bad signature, or a key you did not pass), has
  [malformed trace context](#verification) (its `org.agentactioncapsule.otel` block), or has no
  trace context is in no group. When a record is left out, a closing `not grouped: …` line
  counts them by reason.
- With one input file, the list is printed only when some span has two or more records.
- The export holds the records `ledger view` can read. Records in an archived ledger segment are
  not in it, so the report covers only what the files hold.

The command exits `0` when every record verified, `1` when a record failed or a file holds no
record, and `2` when it cannot run (a key or file it cannot read).

## Backfill — sealing spans from an exported OTLP trace file

`capsule_emit.otel.seal_otlp_file(path, operator=..., developer=..., ledger=...)` seals the
spans of an OTLP/JSON export (one document, or one per line) that were recorded before
capsule-emit was installed. It runs each span through the same classification, allow-list and
sealing as the live exporter, so only `effect` spans are sealed. The live exporter's behavior
is unchanged.

Each record is marked `provenance_mode: {mode: "backfilled"}` with `time_rung: "self_attested"`:

| Field | Value |
|---|---|
| `source_ref` | `{type: "otel-span", digest_alg: "SHA-256", digest}` over the raw trace ID and span ID bytes |
| `source_asserted_at` | the span's start time, to the microsecond |
| `import_batch` | SHA-256 of the file's bytes |
| `imported_at` | the time of sealing, never the span's time |
| `compute_attestation["ext.otel.span_time"]` | `{start, end, asserted_by: "source"}` (`end` only when the span has one), beside the `org.agentactioncapsule.otel` block, not inside it |

**What this does not prove.** The span start and end times are what the source file says
(`asserted_by: "source"`, rung `self_attested`); nothing attests them, and the record is not
evidence that the span ran at that time. The time a backfilled record can show is when it was
sealed: `imported_at`, and, with witnessing on, the witness receipt on the checkpoint that
includes the record, which shows the record existed by then. Only live sealing records the time
of capture. The rung could be `witnessed` only with a `corroborates_source_time` reference from
a witness, which a file import cannot supply.

**Re-running.** `imported_at` changes on every run, so capsule IDs differ. Before sealing a
span the importer looks for its `source_ref` in the target ledger and skips it if found, so
running the same file twice adds nothing. A span the live exporter already sealed has no
`source_ref` and is not detected, so do not backfill a trace that was also exported live.
