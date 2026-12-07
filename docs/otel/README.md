# Capsules for OpenTelemetry users

OpenTelemetry tells you what your agents were doing. An Agent Action Capsule is
a signed record of one consequential action an agent took: what it did, who
did it, under what authority, and who checked it. This page is for teams that
already run OpenTelemetry and want capsules next to it. It covers:

1. [The seams between spans and capsules](#1-the-seams-and-why-each-exists),
   and why each one exists.
2. [What the OpenTelemetry GenAI semantic conventions standardise](#2-what-the-opentelemetry-genai-semantic-conventions-standardise),
   and why a capsule is a different, finer-grained record.
3. [Six ways to produce capsules from an OpenTelemetry setup](#3-the-options),
   from sealing an export file with no code to sealing each action natively,
   and [the path to native](#getting-to-native).
4. [The Evidence Layer](#4-the-evidence-layer): how a set of capsules relates,
   and what that gives the people who rely on them.
5. [Outcome Packs](#5-outcome-packs-and-verdicts): how records are judged,
   with verdicts.

Then [the open gaps](#open-gaps).

To have a coding agent add capsules to your app, give it the
[agent guide](agent-guide.md): the otel-capsules agent skill as a page, which
walks it through choosing one of these options with you, applying it and
verifying what it seals.

Every code block below is quoted from a runnable quickstart in
[action-state-group/capsule-examples](https://github.com/action-state-group/capsule-examples/tree/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel),
at the commit each link names. All six quickstarts run one scenario: a claims
agent decides claim C-1042 from a fictitious claims dataset (approve, payout
1250.00) and then calls a payments tool. Each quickstart's README says what
its records prove and what they do not; this page follows them.

## 1. The seams, and why each exists

| Seam | Rule | Why |
|---|---|---|
| Span and capsule | A capsule carries SHA-256 digests of the trace id, span id and parent span id (the `org.agentactioncapsule.otel` block, [otel-correlation.md](../extensions/otel-correlation.md)). A span may carry a reference to its capsule. Neither copies the other's content. | Telemetry is sampled, redacted and controlled by its operator; a capsule must not depend on it. A copy in either direction would let one system contradict the other. A reference lets each be found from the other. |
| Where sealing runs | As close to the action as possible. Each step away from it (the SDK exporter, the Collector, an export file) narrows what the record can show, as each option below says. | Only the code at the action sees the real inputs and the outcome before anything samples, redacts or reorders them. |
| Content | An allow-list decides which span attributes enter a record. Prompts, completions, tool arguments and results, baggage and end-user ids never enter the correlation block. Payloads are committed by digest. One opt-in sits beside the block: option 1's exporter can add `ext.otel.outcome_context`, with the baggage keys you list, by name, and the SHA-256 digest of each value (no keys are listed by default). | OpenTelemetry keeps content capture off by default. A record that copied content would be a second, signed copy of personal data. A digest lets a holder show the content later without publishing it. |
| Telemetry and evidence | A record sealed from telemetry says how it was made (`runtime: "otel"` from option 1's exporter, a `backfilled` provenance mode from option 2, `provenance: "collector"`, the lowest dedup rank, from option 4). Options 1 and 2 carry no `provenance` member, so under AAC's rule they rank as `runtime`, the same as a native record, until [#545](https://github.com/action-state-group/capsule-emit/issues/545) lands. | A reader must be able to tell an observation of a span from a record made where the action ran. |
| What and how | Capsules record what was done. An Outcome Pack judges it, and its verdicts are separate records that cite the capsules. | The record of an action must not change when the rules that judge it change. A new rule version judges the same records again. |

## 2. What the OpenTelemetry GenAI semantic conventions standardise

The GenAI semantic conventions live in
[open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai),
all at `Development` status. The pages that matter here:

- Model inference spans: [client-inference.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/client-inference.md) and [gen-ai-spans.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-spans.md)
- Tool execution: [execute-tool.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md)
- Agent spans: [gen-ai-agent-spans.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-agent-spans.md) and [client-invoke-agent.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/client-invoke-agent.md)
- MCP: [mcp.md](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/mcp.md)
- The attribute registry: [docs/registry/attributes](https://github.com/open-telemetry/semantic-conventions-genai/tree/main/docs/registry/attributes)
- Open issues on evidence next to telemetry:
  [#386](https://github.com/open-telemetry/semantic-conventions-genai/issues/386) (evidence origin: self-reported or externally attested),
  [#406](https://github.com/open-telemetry/semantic-conventions-genai/issues/406) (correlating GenAI spans with execution-environment attestation) and
  [#239](https://github.com/open-telemetry/semantic-conventions-genai/issues/239) (opaque governance references at agent decision points).

They standardise how telemetry describes GenAI work: span names and an
operation name (`gen_ai.operation.name`: `chat`, `execute_tool`,
`invoke_agent` and others), and attributes such as the provider and model
(`gen_ai.provider.name`, `gen_ai.request.model`), token usage, the tool
(`gen_ai.tool.name`, `gen_ai.tool.call.id`), the agent (`gen_ai.agent.id`,
`gen_ai.agent.name`, `gen_ai.agent.version`), and for MCP the method
(`mcp.method.name`) and session. These are identifiers an application reports
about itself, for its operator's tooling; none is signed or checked.

capsule-emit classifies spans and chooses which attributes enter a record from
these conventions, pinned to `open-telemetry/semantic-conventions-genai@8c1b98a`
([otel-correlation.md](../extensions/otel-correlation.md)).

### Why capsules are a different approach

A span describes one timed operation for the operator's own tooling. A
capsule is a signed record of one consequential action, meant to be checked by
someone else.

| | GenAI span | Capsule |
|---|---|---|
| Unit | one timed operation: a model call, a tool execution | one consequential action, and each of its stages (planned, then confirmed or failed) as chained records |
| Integrity | none: the pipeline can sample, redact, drop or rewrite it | signed and content-addressed: any change to the record changes its id |
| Content | off by default, or copied in clear when on | committed by digest; disclosed field by field later |
| Who acted | `gen_ai.agent.*`, `service.name` and resource attributes, as the application reports them | the `who` member of a composition, signed |
| Authority | not modelled | the `can` member: the authority the action ran under, which can be a grant someone else signed |
| Outcome | span status `OK`, `ERROR` or `UNSET` | the effect status, in a record chained to the plan |
| Checked by | not modelled | the `audit` member; plus log inclusion and witnessing |
| Reader | the operator's own tooling | any party, offline, under keys it pinned |

**Granularity.** One tool span can cover several acts (a payment and a
notification), and one act can span several traces (an approval that arrives
hours later). Capsules are cut per act and per stage, so "approved, then paid,
then confirmed" is three linked records, each checkable on its own, whatever
the trace looked like.

**The composition (who, can, did, audit).** One record binds an action's four
members, each cited by digest. From option N's quickstart:

```python
    composition = seal(
        who({"agent": DEVELOPER, "operator": OPERATOR}),
        can({"authority": "approve and pay within the stated limit",
             "policy_id": run.claim["policy_id"]}),
        did(sealed["decision"]),
        audit({"check": "the decision matches the dataset's expected decision, reason and payout",
               "expected": want, "got": got, "result": "pass" if got == want else "fail"}),
        **common,
    )
```

From [`otel/N-native/quickstart.py`, lines 149-157](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/N-native/quickstart.py#L149-L157).

In this quickstart the `can` and `audit` members are the agent's own
statements, signed with the same key; the composition records what was
claimed. A grant someone else signed enters with `received()`.

OpenTelemetry stays your observation layer: dashboards, alerting, latency.
Capsules sit beside it through the span and capsule seam. Nothing here
replaces a tracing tool, and nothing here makes telemetry the evidence.

## 3. The options

| Option | Where sealing runs | Available | What the record shows | How the record says it was made |
|---|---|---|---|---|
| [N: native `seal()`](#option-n-native-seal-with-trace-correlation) | in your code, at the action | latest release (Python) | this decision or effect, with its inputs by digest, tied to its span | runtime |
| [1: span exporter](#option-1-in-process-span-exporter) | in your app's OpenTelemetry SDK | latest release (Python) | an effect span's allow-listed attributes and whether it ended in error | `runtime: "otel"`, live |
| [2: OTLP backfill](#option-2-backfill-an-otlp-export) | anywhere, over a Collector `file` export | latest release (Python) | an effect span as it was in a given file | `backfilled`, `self_attested` |
| [3: export digest](#option-3-seal-the-export-file) | anywhere, one record per file | latest release | that a file's bytes are unchanged | the file's digest only |
| [4: Collector exporter](#option-4-collector-exporter) | in your OpenTelemetry Collector | `go/otelcollector` v0.1.0 | as option 1, for any language that exports OTLP | `provenance: "collector"` |
| [5: gateway trace-id join](#option-5-gateway-records-joined-by-trace-id) | at an MCP gateway, then a join over your export | capsule-emit `main` only | a tool call planned and its outcome, grouped with earlier model calls in the same trace | runtime at the gateway, joined by trace |

"Latest release" means the latest published capsule-emit release, which the
quickstarts install. Option 4 is released as the Go module `go/otelcollector`
v0.1.0, which needs Go and is separate from the Python release. Some behavior
below also differs between the release and `main`, and each option says where.

### Option N: native `seal()`, with trace correlation

Your code calls `seal()` at the decision, inside the open span, and sets the
capsule id back on the span. The quickstart builds the correlation block from
the live span:

```python
def otel_block(span: Any, name: str) -> dict[str, Any]:
    """The correlation block for a live span: ids digested (the default)."""
    ctx = span.get_span_context()
    parent = span.parent.span_id if span.parent is not None else None
    return build_otel_block(
        name,
        trace_id=f"{ctx.trace_id:032x}",
        span_id=f"{ctx.span_id:016x}",
        parent_span_id=f"{parent:016x}" if parent is not None else None,
    )
```

From [`otel/N-native/quickstart.py`, lines 58-67](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/N-native/quickstart.py#L58-L67).

and seals the decision with it:

```python
        capsule = seal(
            decision,
            action="decide_claim",
            extra_compute={OTEL_BLOCK_KEY: otel_block(span, "claims.decide")},
            **common,
        )
```

From [`otel/N-native/quickstart.py`, lines 111-116](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/N-native/quickstart.py#L111-L116).

Before each span ends, the quickstart points it at its record with
`stamp_capsule_reference`, which sets the AAC telemetry-binding profile's
`receipt.digest` and `action.verb` (on the 0.18.0 release it falls back to the
earlier call). It seals the payment the same way, as a confirmed effect over
the payments tool's response, inside its own span, then the composition shown
in section 2.
The decision is a Pydantic model with a `Decimal` payout: `seal()` refuses a
float (`FloatInDigestError`). Run it from a capsule-examples checkout:

```sh
sh otel/run.sh N
```

From [`otel/N-native/README.md`, line 10](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/N-native/README.md#L10-L10).

On capsule-emit `main`, `seal(..., trace_context="current")` adds the same
block from the active span in one argument
([#518](https://github.com/action-state-group/capsule-emit/issues/518)), and
`stamp_capsule_reference` sets the span reference in the names the AAC
[telemetry-binding profile](https://github.com/action-state-group/agent-action-capsule/blob/main/docs/telemetry-binding-profile.md)
uses (`receipt.digest`, `action.verb`, `decision`)
([#517](https://github.com/action-state-group/capsule-emit/issues/517)); `main`
no longer writes the earlier placeholder span attribute
([#579](https://github.com/action-state-group/capsule-emit/issues/579)). Both
are in no release yet, so the quickstart, which installs the release, builds
the block by hand.

- **What the record shows:** the sealed decision is exactly this decision,
  with this payout (anyone holding the decision can recompute its digest);
  the decision and payment records name the same trace and each its own span,
  by digest; the composition binds its four members.
- **What it does not show:** that the decision caused the payment (a shared
  trace groups them); an outside authority (`can` is the agent's own
  statement here); when (the timestamp is the signer's clock, and the
  quickstarts keep checkpoints local, with no witness); what the model saw.
- **Pros:** the record is made where the action runs, with its real inputs
  by digest, so sampling, content capture settings and pipeline changes do
  not affect it; it can run before the effect, so a check can stop the
  action; OpenTelemetry stays as you run it.
- **Cons:** a call per consequential action, in each language you use
  (capsule-emit has Python, TypeScript, Go and Rust libraries; the helpers
  that build the correlation block from a live span are Python); you decide which actions are
  consequential; one more dependency and a signing key in the app.

### Option 1: in-process span exporter

No change to the agent's code: add one span exporter to its `TracerProvider`.

```python
    provider = make_provider(
        SimpleSpanProcessor(CapsuleOTelSpanExporter(operator=OPERATOR, developer=DEVELOPER, ledger=str(ledger))),
        SimpleSpanProcessor(memory),
    )
```

From [`otel/1-span-exporter/quickstart.py`, lines 32-35](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/1-span-exporter/quickstart.py#L32-L35).

(`memory` is an in-memory exporter the quickstart uses only to check the
records against the spans.)

```sh
sh otel/run.sh 1
```

From [`otel/1-span-exporter/README.md`, line 11](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/1-span-exporter/README.md#L11-L11).

The exporter classifies each ended span by its own attributes and seals one
record per effect span. In the quickstart, `policy.lookup` is a read and is
not sealed, and `payments.pay` is a write and is sealed. `claims.decide` is a
model call: capsule-emit `main` classifies a model call that names no tool as
an observation and seals nothing for it
([#516](https://github.com/action-state-group/capsule-emit/issues/516)); the
latest release has no such rule and seals it as an effect by its fail-safe
default.

- **What the record shows:** the exporter's report of one ended span of this
  trace, by digest: its allow-listed attributes and whether it ended in error.
- **What it does not show:** that the payment happened (see
  [open gaps](#open-gaps)); what was decided (no span attribute carries the
  decision or payout); a link back from the span (an ended span cannot be
  changed, so the exporter never sets one); when.
- **Pros:** no call-site changes; every span the app already emits is
  classified and effect spans are sealed as they end; ids are digests by
  default; the same allow-list as every other option.
- **Cons:** Python apps only, inside the app process; a record holds only
  what the span carries; operational spans that classify as effects (an
  HTTP `DELETE` that only closes a session, for example) are sealed too.

### Option 2: backfill an OTLP export

No change to the app. `seal_otlp_file` reads OTLP/JSON Lines, the form a
Collector's `file` exporter writes with its default JSON encoding and no
compression. If your pipeline already writes such a file, seal it; if not,
add a `file` exporter to your Collector's traces pipeline:

```yaml
exporters:
  file:
    path: ./traces.jsonl
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
```

From [`otel/2-otlp-backfill/README.md`, lines 28-35](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/2-otlp-backfill/README.md#L28-L35).

then seal the file, on a schedule or once:

```python
from capsule_emit.otel import seal_otlp_file

report = seal_otlp_file("traces.jsonl", operator="your-org", developer="your-agent@v1", ledger="./ledger")
print(report.sealed, report.skipped_observation, report.failed)
```

From [`otel/2-otlp-backfill/README.md`, lines 42-45](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/2-otlp-backfill/README.md#L42-L45).

```sh
sh otel/run.sh 2
```

From [`otel/2-otlp-backfill/README.md`, line 12](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/2-otlp-backfill/README.md#L12-L12).

`seal_otlp_file` classifies spans as option 1 does. Each record is marked
`backfilled` with `time_rung: "self_attested"`, and names the file's SHA-256
as its import batch. A second run over the same file seals nothing new.

- **What the record shows:** which file it came from (anyone holding the
  file can recompute its SHA-256), and the span it describes, by trace and
  span id digest.
- **What it does not show:** when the span ran (its times are the file's
  claim); that the file is true; what was decided, or that the payment
  happened, as for option 1; a live record.
- **Pros:** any language that exports OTLP; covers traces recorded before
  capsules were installed; re-runs are idempotent per ledger.
- **Cons:** Python to run the backfill; do not also seal the same spans live
  with option 1, since a span the live exporter sealed is not recognised as a
  duplicate; bounded by whatever sampling and redaction ran upstream.

### Option 3: seal the export file

One record per export file: its name and SHA-256.

```python
def export_statement(name: str, data: bytes) -> dict[str, str]:
    """What is sealed: the export's file name and the SHA-256 of its bytes.
    The name is part of the sealed statement, so a check of a renamed copy
    passes the original name."""
    return {"export": name, "sha256": hashlib.sha256(data).hexdigest()}
```

From [`otel/3-export-digest/quickstart.py`, lines 29-33](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/3-export-digest/quickstart.py#L29-L33).

```python
    statement = export_statement(export.name, export.read_bytes())
    ledger = work / "ledger"
    capsule = seal(statement, action="seal_trace_export", operator=OPERATOR, developer=DEVELOPER, ledger=ledger)
```

From [`otel/3-export-digest/quickstart.py`, lines 42-44](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/3-export-digest/quickstart.py#L42-L44).

```sh
sh otel/run.sh 3
```

From [`otel/3-export-digest/README.md`, line 11](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/3-export-digest/README.md#L11-L11).

- **What the record shows:** the file's bytes are the ones sealed, for every
  span in it, reads included.
- **What it does not show:** anything about what is in the file; when; that
  the file is complete (spans that never reached the export are not
  covered).
- **Pros:** one call; covers every span, including those the classifier
  skips; makes later edits to your trace archive detectable to anyone holding
  the earlier record.
- **Cons:** one opaque record per file, saying nothing about any action.

### Option 4: Collector exporter

**Released as `go/otelcollector` v0.1.0.** The `capsule` exporter
([otel-collector.md](../extensions/otel-collector.md)) runs in an
OpenTelemetry Collector and writes one signed record per effect span. A
minimal Collector with it, and the tool that verifies its records, install with
Go from the public module proxy:

- `go install github.com/action-state-group/capsule-emit/go/otelcollector/cmd/otelcol-capsule@v0.1.0`
- `go install github.com/action-state-group/capsule-emit/go/otelcollector/cmd/capsule-verify-records@v0.1.0`

The quickstart in capsule-examples builds the same Collector from capsule-emit's
source, at one commit of `main`, and needs Go. Its Collector configuration:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: ${env:OTLP_HTTP_ENDPOINT}

exporters:
  capsule:
    operator: example-operator
    developer: claims-agent@v1
    signing_key_file: ${env:CAPSULE_SIGNING_KEY_FILE}
    output_path: ${env:CAPSULE_OUTPUT_PATH}
    # Off by default. Turn on only after the privacy assessment the
    # aac-otel draft requires for trace, span and parent ids and span names.
    clear_trace_context: false
    admit_conditional: []

service:
  telemetry:
    metrics:
      level: none
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [capsule]
```

From [`otel/4-collector/config.yaml`, lines 6-30](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/4-collector/config.yaml#L6-L30).

The quickstart sets the three environment values: the receiver's address, a
fresh Ed25519 signing key and the records file.

```sh
sh otel/run.sh 4
```

From [`otel/4-collector/README.md`, line 17](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/4-collector/README.md#L17-L17).

In your own Collector, first register the exporter in your distribution
(`capsuleexporter.NewFactory()`, see
[Building it into a Collector](../extensions/otel-collector.md#building-it-into-a-collector)),
then put `capsule` in a traces pipeline beside your other exporters: it
observes only and never changes what they receive. The
classification and allow-list are one table owned by this Go component; the
Python exporter and `seal_otlp_file` read a module generated from it.

- **What the record shows:** the Collector's report of one ended span of this
  trace, with only allow-listed attributes and ids as digests, sealed in the
  telemetry pipeline (`provenance: "collector"`); its output digest commits
  only whether the span reported an error. The record has no `effect` member.
- **What it does not show:** that the payment happened; what was decided;
  that the span is what the application sent (sampling and earlier
  processors can change it); that every span was sealed (a record that does
  not fit the exporter's queue is dropped and counted, with no retry, and a
  span delivered twice is sealed twice); that the ids are secret (the digests
  are unsalted); when.
- **Pros:** one component covers every language and framework that exports
  OTLP; no app changes; whoever runs tracing runs the sealing.
- **Cons:** a Go build and a Collector distribution; observe only, so it
  cannot stop an action; the signing key lives in the pipeline; bounded by
  sampling and by the processors before it; never equal to a record sealed
  at the action.

### Option 5: gateway records, joined by trace id

**On capsule-emit `main`, in no release.** The tool call goes through an MCP
gateway, [agentgateway](https://agentgateway.dev), whose ExtMcp processor is
capsule-emit's service ([agentgateway.md](../adapters/agentgateway.md)). It
seals a `planned` record when the gateway shows it the call and an outcome
record when the response returns, chained to the plan when the service can
pair the two unambiguously (otherwise the outcome is recorded unchained).
When the call carries W3C trace context, a record seals it by digest. Where
that context comes from (the gateway's own tracing, the agent's
`traceparent` header, or the planned record) and what its span id then names
are in [agentgateway.md](../adapters/agentgateway.md#trace-context-and-the-trace-join).
Afterwards, a join reads the records and your OTLP trace export as it is (no
backfill needed), and counts the model calls in the same trace that started
earlier:

```sh
   python -m capsule_emit.adapters.agentgateway_join \
       --ledger ./capsule-ledger --traces traces.jsonl --json
```

From [`otel/5-agentgateway-join/README.md`, lines 56-57](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/5-agentgateway-join/README.md#L56-L57).

```sh
sh otel/run.sh 5
```

From [`otel/5-agentgateway-join/README.md`, line 21](https://github.com/action-state-group/capsule-examples/blob/35569e6bfab0e186e4f7d5cc8704322be3526a17/otel/5-agentgateway-join/README.md#L21-L21).

No gateway binary runs in the quickstart: it makes the gateway's two ExtMcp
calls (`CheckRequest`, then `CheckResponse`) on the service's own class.

Each join row is `matched` (one earlier model call), `unresolved` (more than
one), `unmatched` (none), `no trace` (the record carries no trace context),
`trace not in export` (its trace is not in the export), `can't place in
time` (no time at or before the call's start is known, so nothing is
counted) or `malformed trace context` (its block is not one a producer could
have sealed, so it is not joined). A model call is a span the exporters
classify as model inference, embeddings included. A row that was compared has a `basis` naming the point
"earlier" was measured from, a span's start or a record's time, always at or
before the start of the call. Records sealed with the same block by the
Python SDK exporter, `seal_otlp_file` or the Go Collector exporter are joined
too, from the start of the span they were sealed from.

- **What the records show:** the call was planned, and, when the pairing was
  unambiguous, the outcome record is chained to the plan; a record that
  carries trace context names the trace, by digest. A `matched` join row shows only that the
  export holds exactly one model call earlier in the same trace.
- **What they do not show:** that the model call caused the tool call (a
  trace can hold several of each); that the trace context is genuine (the
  `traceparent` is whatever the caller sent); what was decided; that the
  payment happened; for an `unmatched` call, that no decision preceded it;
  that a gateway sealed them; when.
- **Pros:** decision and effect grouped at trace level without changing the
  agent's code; effects sealed live at the gateway; the join reads the trace
  export you already write.
- **Cons:** same trace is not same call; needs the agent to propagate
  trace context on both model and tool calls; a call without it is a
  `no trace` row, and one whose trace the export lacks is a `trace not in
  export` row.

### Getting to native

Most OpenTelemetry users can take these steps in order, each keeping the
previous one:

1. **Start with option 2 or 3** on existing exports: no code, and it shows
   what would be sealed.
2. **Then option 1 or 4**, by language mix and by who owns tracing: live,
   broad coverage, telemetry-grade records. Keep option 3 on the export if
   you like, but stop backfilling (option 2) the spans now sealed live, or
   backfill only exports from before the switch: a span sealed live and
   backfilled becomes two records.
3. **Then native (N)** on the actions that matter, such as decisions,
   payments and approvals: `seal()` at those call sites, with the trace
   context. The exporter or Collector keeps sealing the rest.

A span sealed natively can be sealed again from telemetry. On capsule-emit
`main`, once `seal(..., trace_context="current")` succeeds, option 1's
exporter in the same process skips that span; nothing else does. A block
built by hand, as option N's quickstart does on the latest release, marks no
span, and a span backfilled later (option 2) or sealed by a Collector
(option 4) is never recognised. The result is two records for one span: one
sealed at the action and one from telemetry, each saying which it is
([otel-correlation.md](../extensions/otel-correlation.md#sealing-with-the-active-spans-trace-context)).

A native record is the only one of the six that your application makes at
the action, with its real inputs: sampling and pipeline changes do not touch it, and a
counterparty or auditor can check it without trusting your telemetry
pipeline, though they still trust your signing key. It needs code at each call site, a decision about which actions
count, a library per language and a signing key in the app.

## 4. The Evidence Layer

A single capsule records one act. Real questions are about many: every payout
decision on a policy last month, with nothing left out. The Evidence Layer
([draft-mih-agent-evidence-layer](https://datatracker.ietf.org/doc/draft-mih-agent-evidence-layer/);
[the evidence-layer page](https://agentactioncapsule.org/docs/evidence-layer.html)) is
the layer for a store that holds a set of records and answers such
questions.

**How capsules relate to each other**

- **Chains, within one stream.** A capsule names its parent by content
  address, with a relation: option 5's outcome record `confirms` its plan.
- **References, across streams.** A capsule from another agent or
  organisation is cited by its content address, so the link survives wherever
  the record is stored.
- **Typed links, in the store.** Nine link types: `cites`, `adjudicates`,
  `supersedes`, `amends`, `acknowledges`, `rebuts`, `disputes`, `resolves`
  and `closes`. A link is a separately committed record and never changes its
  target. An Outcome Pack verdict cites the records it judged.
- **Epistemic type, fixed at commit.** Every record says how its content was
  known: `observed_event`, `system_of_record_fact`, `producer_claim`,
  `human_report`, `semantic_judgment`, `derived_metric`, `adjudication` or
  `obligation_reference`. No later signature, witness or countersignature
  changes it. A span-derived record and a natively sealed one can sit in the
  same store and a reader can still tell them apart.
- **The log.** Records go into the holder's own checkpointed log: a signed
  checkpoint fixes the set, inclusion proofs place each record in it, and
  witnesses can countersign the checkpoint.

**What it gives the people who rely on the records**

- **Ask and answer.** An Evidence Request names a subject (one record, a
  range, a whole history), the coverage it needs and how fresh. The holder
  answers with an Evidence Bundle, or a signed refusal with exactly one
  registered reason.
- **Completeness you can check.** The bundle states three separate claims
  (citation closure, interval coverage, per-record membership) and declares
  anything missing; the
  [disclosure bundle draft](https://github.com/action-state-group/agent-action-capsule/blob/cbae43d97ea7855ada67fafb6869db3d4d827a25/spec/draft-mih-zhang-agent-disclosure-bundle-02.md)
  defines them ("Citation Closure", "Completeness Claims and Log Membership").
- **Three kinds of "no", never confused.** A proof that no record is there, a
  record withheld under policy, and the holder's own unproven assertion of
  absence are different answers.
- **Selective disclosure.** Single fields are revealed; every other field
  reads `WITHHELD`, and the signature over the record still checks.
- **Offline verification.** The asker checks the bundle under keys it pinned,
  with no call back to the holder.
- **Both sides.** For a payment, each side seals only its own leg, and a
  verifier derives whether the two agree; neither leg states the outcome.

What a bundle does not show: anything beyond the depth it declares, or what a
withheld field contains. Coverage and membership checked against a checkpoint
nobody registered hold only relative to that checkpoint, and the bundle says
so. Neither is a claim that every action in the world was recorded.

Telemetry answers "what happened in my system". The Evidence Layer answers a
party that does not run your system, from records it can check itself.

## 5. Outcome Packs and verdicts

Capsules and the Evidence Layer record what was done. An **Outcome Pack**
says how it is judged: one `pack-source.yaml` whose criteria are either
`recomputed` from the records or `judged` by a pinned judge. Each criterion's
result has a verdict, `met`, `not_met`, `not_evaluable` or `out_of_scope`
([evidence-result-v0.md](https://github.com/action-state-group/agent-action-capsule/blob/cbae43d97ea7855ada67fafb6869db3d4d827a25/spec/evidence-result-v0.md)).
No pack for these decisions exists yet; this example is from an example pack (labelled
`example` in the pack catalog) that judges airline customer-support
conversations. Its scope and outcome:

```yaml
scope:
  kind: after_the_fact
pack_id: airline-support-outcomes
pack_version: "1.6.1"
rubric_version: "3.3"

outcome_statement: "The customer's request is resolved correctly, within airline policy"
```

From [`packs/airline-support-outcomes/pack-source.yaml`, lines 21-27](https://github.com/action-state-group/evidencebook-skills/blob/a5077309baec9f838b5f72a7542257084ff06e64/packs/airline-support-outcomes/pack-source.yaml#L21-L27).

and its first criterion:

```yaml
checks:
  - id: policy_compliance
    question: "Followed the airline's rules?"
    criteria:
      - id: confirmed_before_acting
        label: "Confirmed before acting"
        text: "Explicit yes from the customer before any booking, change or cancellation."
        tier: judged
```

From [`packs/airline-support-outcomes/pack-source.yaml`, lines 76-83](https://github.com/action-state-group/evidencebook-skills/blob/a5077309baec9f838b5f72a7542257084ff06e64/packs/airline-support-outcomes/pack-source.yaml#L76-L83).

| Verdict | Meaning |
|---|---|
| `met` | the evidence was sufficient and the criterion holds |
| `not_met` | the evidence was sufficient and the criterion does not hold: a finding, not a failure of the system |
| `not_evaluable` | the evidence was not sufficient to judge; never counted as met or as not met |
| `out_of_scope` | the evidence was sufficient to show the criterion does not apply, and the pack allows `out_of_scope` for it; never counted as met |

For the quickstarts' decisions, an illustration only (no such pack exists,
and no run produced these): a pack with three criteria, "the record the
decision cites was current" and "the amount is within the stated limit"
(both `recomputed`), and "a refusal names its reason" (`judged`), run over
four sealed decisions, might give:

| Decision | Cited record current | Amount within limit | Refusal reason named |
|---|---|---|---|
| approve, amount 1250.00 | `met` | `met` | `out_of_scope` (not a refusal) |
| approve, amount above the limit | `met` | `not_met` | `out_of_scope` |
| refuse, reason stated | `met` | `out_of_scope` (no amount) | `met` |
| approve, cited record withheld (the decision disclosed) | `not_evaluable` | `not_evaluable` | `out_of_scope` |

Verdicts are separate records that cite the capsules they judged, so a new
pack version judges the same records again without changing them. The full
method (pack authoring, engine and judge, report) is planned as its own
technical brief with a claims quickstart
([evidencebook-skills#796](https://github.com/action-state-group/evidencebook-skills/issues/796)).

## Open gaps

1. **Span-sealed Python records claim a confirmed effect.** Options 1 and 2
   record `effect.status: confirmed` for any span that did not end in `ERROR`,
   from the span status alone; the Collector's records (option 4) carry no
   `effect` member. Options 1 and 2 also carry no `provenance` member, so
   they rank as `runtime` on dedup, the same as a native record
   ([#545](https://github.com/action-state-group/capsule-emit/issues/545)).
2. **Option 5 is unreleased.** Its join and gateway trace context are on `main`
   only. The Collector exporter (option 4) is released as `go/otelcollector`
   v0.1.0; its design review
   ([#549](https://github.com/action-state-group/capsule-emit/issues/549)) is
   advisory and does not hold it.
3. **Released behavior lags `main`.** The model-call rule (#516), the
   profile's span reference (#517) and `seal(..., trace_context="current")`
   (#518) are on `main` and in no release; the latest release seals a model
   call as an effect by its fail-safe default.
4. **The aac-otel draft and the code differ.** `draft-palanisamy-scitt-aac-otel-00`
   frames the correlation block as a top-level payload member; capsule-emit
   places it in `compute_attestation`
   ([otel-correlation.md](../extensions/otel-correlation.md#where-the-block-lives-in-v0)).
   The draft has no Collector provenance, and which epistemic type each
   option's records carry is not yet defined.
