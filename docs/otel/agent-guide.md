> This page is generated from the agent skill [`skills/otel-capsules/SKILL.md`](https://github.com/action-state-group/evidencebook-skills/blob/d81f9a9fdd8ffdc733f82a44ff5bc067e2f80128/skills/otel-capsules/SKILL.md)
> in evidencebook-skills, at commit `d81f9a9fdd8f`. Do not edit it here: change the
> skill in evidencebook-skills. Once that change merges, a capsule-emit pull request
> sets `GUIDE_SHA` in `scripts/check_otel_docs.py` to the merged commit and
> regenerates this page with `python scripts/check_otel_docs.py --write-guide`
> (it needs `pip install markdown-it-py==3.0.0`).

# Add capsules to an OpenTelemetry-instrumented app

> **Agent skill, library calls.** It teaches two of the five verbs, **record** and **verify**, through
> capsule-emit's released Python library (the table at the end); it names no `capsulectl` command.

You are working in someone's application. It already traces with OpenTelemetry. You will add
capsule-emit so that the app also produces Agent Action Capsules: signed records of what it decided and did,
each tied to its trace by digest. You work in five steps: look at the app, choose an option with the user,
apply it, verify the records it seals, and report.

## The rule you never break

Records carry digests and allow-listed facts, never content.

- **Never turn on content capture.** Leave every GenAI content-capture setting as the app has it (for example
  the `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT` environment variable, or a `capture_content`
  option of an instrumentation library), and never add one. If the app already captures content in its spans,
  tell the user: capsule-emit's allow-list keeps the standard content attributes out of records either way.
  The allow-list admits some attributes in clear by name (model, tool and agent names, stop sequences,
  token counts); before choosing option 1 or 2, check that the app puts no user or model text in those.
- **Never put prompt, completion or tool-argument text into a record.** `seal()` keeps only the digest of what
  you pass it, so pass the structured value that was decided or done (a decision object, a payment request),
  never the prompt or the model's reply. The fields a record keeps in clear (`action`, `effect`, `operator`,
  `developer`) get fixed names you choose, never text from a user or a model.
- **Keep the defaults that protect identifiers.** Leave `clear_trace_context` and `admit_conditional` at their
  defaults (off and empty): trace and span ids then stay digests, and conditional attributes stay out. Each needs
  a privacy assessment that only the app's owner can make; if the user asks for one, point them to
  capsule-emit's
  [OTel correlation page](https://github.com/action-state-group/capsule-emit/blob/main/docs/extensions/otel-correlation.md)
  and let them decide.
- **Do not change the app's witness settings.** Outside the examples, capsule-emit sends signed checkpoints
  (sizes and hashes, never record content) to the witness named by `CAPSULE_WITNESS_URL` when witnessing is
  on. For your own test runs, set `CAPSULE_WITNESS=off` on the command line of every process that seals,
  the app and any sealing script alike.
- **Never commit the signing key.** The first `seal()` against a ledger creates the signing key beside it,
  as `<ledger>.signing_key.pem`, and a `<ledger>.lock` file: whoever holds the key can sign as the app. Keep
  the ledger, its lock and its key outside the repository (or add all three to `.gitignore`), and tell the
  user that in production the key belongs where they keep secrets (`CAPSULE_SIGNING_KEY_PATH` names its
  file).
- **Test runs touch nothing real.** Run the app for step 4 only with its test data and with its effects
  stubbed or pointed at a sandbox, as its own tests do: never let a test run pay, write or send for real.
  Give test runs their own ledger and key: unset `CAPSULE_SIGNING_KEY_PATH` for them, so no test record is
  signed with the production key.

## Step 1: look at the app

Find, and write down for the user in a few lines:

1. **The language and how dependencies are installed.** `pyproject.toml`, `requirements*.txt` or `setup.py`
   means Python; `package.json` means TypeScript or JavaScript; `go.mod` means Go.
2. **Where the `TracerProvider` is built** and which span processors and exporters it gets. Search for
   `TracerProvider(`, `add_span_processor(`, `set_tracer_provider(` and `opentelemetry` in the dependencies.
3. **Whether a Collector receives the spans**, and whether its traces pipeline has a `file` exporter: a
   Collector configuration (`otelcol*.yaml`, `collector*.yaml`, an `exporters:` section).
4. **Which spans the app makes**, with their names and attributes: the `start_as_current_span(` and
   `start_span(` calls, and any instrumentation libraries (HTTP clients, databases, GenAI SDKs).
5. **The consequential call sites**: the places where the app decides something that matters or changes
   something outside itself (a payment, a write to a database, a message sent, an order placed). Classify
   each with capsule-emit's
   [two-signal rule](https://github.com/action-state-group/capsule-emit/blob/main/docs/whats-consequential.md):
   a call that changes the world is an effect and is sealed; a read is not, unless it touches sensitive
   data; a model call is not an action. When a call gives no signal either way, treat it as an effect.
   Options 1 and 2 classify spans by Signal 1 only and never seal a read: if the user must keep a record of
   reads of sensitive data, those reads need option N's `seal()` at the call site.

## Step 2: choose an option with the user

capsule-emit offers six ways to produce capsules from an OpenTelemetry app. The
[OpenTelemetry options page](https://github.com/action-state-group/capsule-emit/blob/main/docs/otel/README.md)
compares them, with what each record proves and does not prove; the
[quickstarts](https://github.com/action-state-group/capsule-examples/tree/main/otel) run each one on the same
claims agent. In short:

- **N, native `seal()`**: your code seals the decision and each effect where they happen, inside the open
  span. The only option whose records commit to what was decided (by its digest).
- **1, span exporter**: one `CapsuleOTelSpanExporter` on the `TracerProvider` seals each effect span as it
  ends. No change to the app's logic.
- **2, OTLP backfill**: `seal_otlp_file` seals the effect spans of a Collector `file` export after the fact.
  No change to the app at all.
- **3, export digest**, **4, Collector exporter** and **5, gateway trace-id join**: see the options page.

Ask the user which option they want. If they ask you to choose, recommend from what step 1 found and the
options page, and say why in a sentence: N when the decision itself must be on record and you may change the
code at the decision; 1 when the code at the decision should not change and the app runs Python; 2 when the
app must not change at all and a Collector already writes, or can write, a `file` export. Do not apply an
option the user has not agreed to.

Tell the user, when choosing, that options 1 and 2 seal only the spans that reach them: a span the sampler
drops, or one a full export queue drops, gets no record, and the exporter logs a seal failure as a warning
and goes on. When every consequential action must have a record, recommend N, whose `seal()` runs whatever
the sampler decides.

**What each option needs today.** N, 1 and 2 are in the latest capsule-emit release on PyPI, which
installs on Python 3.9 or later (the quickstarts need 3.10); N and 1 run inside a Python app. 2 and 3
seal an export file, so the app may be in any language; the sealing script is Python. 4, the Collector
exporter
([capsule-emit#519](https://github.com/action-state-group/capsule-emit/issues/519)), and 5, the gateway
trace-id join ([capsule-emit#520](https://github.com/action-state-group/capsule-emit/issues/520)), are not
in a capsule-emit release yet: do not recommend or apply either, and never install capsule-emit from its
source; if the user asks for one, tell them it is not in a release yet and link its issue. capsule-emit's
OpenTelemetry helpers are Python only, so for an app in another language offer 2 or 3.

## Step 3: apply the option

For N and 1, install the release into the app's own environment, the way the app installs its
dependencies: `capsule-emit[otel]` (pip: `python -m pip install "capsule-emit[otel]"`). For 2 and 3, the
sealing script gets a Python environment of its own on a machine that can read the export file, whatever
language the app is in; install the same `capsule-emit[otel]` release into it. Every option names an `operator`
(the organisation that runs the app) and a `developer` (the agent or service and its version): ask the user
for both, or use the app's own service name and version. Every option writes records to a ledger directory,
with its signing key beside it: put both where the app keeps its data, outside the repository or in
`.gitignore` (the key rule above).

### Option N: `seal()` at the decision and each effect

At each consequential call site from step 1, inside the span that is open there. `stamp_capsule_reference`
is in capsule-emit after 0.18.0 (on main since commit `6998ef0`,
[capsule-emit#546](https://github.com/action-state-group/capsule-emit/pull/546)); 0.18.0 does not export
it, so importing it there raises `ImportError`. With 0.18.0 installed, leave out its import and both of its
calls below, and tell the user the span will name its record once a capsule-emit release has it; the
record's correlation block still ties it to the span.

```python
from capsule_emit import seal
from capsule_emit.otel import OTEL_BLOCK_KEY, build_otel_block, stamp_capsule_reference


def otel_block(span, name):
    """The correlation block for the open span (trace and span ids as digests), or None
    when the action has no recording span: then the record is sealed without correlation."""
    ctx = span.get_span_context()
    if not (ctx.is_valid and span.is_recording()):
        return None  # no span of its own: a dropped span, or a disabled SDK's stand-in
    parent = span.parent
    parent = parent.span_id if parent is not None else None
    return build_otel_block(
        name,
        trace_id=f"{ctx.trace_id:032x}",
        span_id=f"{ctx.span_id:016x}",
        parent_span_id=f"{parent:016x}" if parent is not None else None,
    )


def correlation(span, name):
    block = otel_block(span, name)
    return {OTEL_BLOCK_KEY: block} if block is not None else None


# At the decision, inside its span: seal the decision object itself.
capsule = seal(
    decision,
    action="decide_claim",
    extra_compute=correlation(span, "claims.decide"),
    operator=OPERATOR, developer=DEVELOPER, ledger=LEDGER,
)
# The span names its record (a no-op when it is not recorded); action_verb is the verb sealed above.
stamp_capsule_reference(span, capsule.capsule_id, action_verb="decide_claim")

# At an effect, inside its span: seal the request, the tool's response and the effect.
capsule = seal(
    {"claim_id": decision.claim_id, "amount": f"{decision.payout:.2f}", "currency": "USD"},
    action="pay_claim",
    agent_output=payment,
    effect={"type": "pay_claim", "status": "confirmed"},
    extra_compute=correlation(span, "payments.pay"),
    operator=OPERATOR, developer=DEVELOPER, ledger=LEDGER,
)
stamp_capsule_reference(span, capsule.capsule_id, action_verb="pay_claim")
```

- Get the span the way the app already does: the `as span` of its `start_as_current_span`, or
  `opentelemetry.trace.get_current_span()` inside it. Seal before the span ends; an ended span ignores the
  attributes `stamp_capsule_reference` sets.
- `stamp_capsule_reference` sets the AAC telemetry-binding profile's span reference: `receipt.digest` (the
  record's `capsule_id`) and `action.verb`. Pass as `action_verb` the real verb of the action, the tool's own
  name, as `seal()`'s `action` names it. Pass `decision=` only where the app's own guard returned a verdict
  for this action, as one of `ALLOW`, `DENY`, `MODIFY`, `STEP_UP` or `DEFER`; never map a business outcome
  (such as a claim's approval) onto it or invent one. Without `decision` the span carries a partial
  reference: it still names its record.
- `seal()` refuses a `float` anywhere in what it digests (`FloatInDigestError`). In a Pydantic v2 model, make
  money and other exact numbers `Decimal` fields (the model dumps them as decimal strings); in a plain dict,
  make them decimal strings (`f"{amount:.2f}"`), never a bare `Decimal`, which seals but then fails
  `verify_input_digest`. Never round-trip through `float`.
- One record per span: a span carries one capsule reference, so stamping a second, different capsule on the
  same span raises `ValueError` and sets nothing. When two things worth sealing happen inside one span, open
  a child span for each.
- Set `effect.status` to `confirmed` only once the effect's own response says it happened.
- Seal after the effect has happened, and keep a sealing error out of the effect's own retry path: if `seal()`
  raises after a payment went through, the payment still happened, so report the error and do not let the
  app pay again.
- The action's whole account, `seal(who(...), can(...), did(...), audit(...))`, is optional; the N quickstart
  shows it.

### Option 1: `CapsuleOTelSpanExporter` on the `TracerProvider`

Where the app builds its `TracerProvider`, add one processor; leave every other processor as it is:

```python
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from capsule_emit.otel import CapsuleOTelSpanExporter

provider.add_span_processor(
    BatchSpanProcessor(CapsuleOTelSpanExporter(operator=OPERATOR, developer=DEVELOPER, ledger=LEDGER))
)
```

The exporter classifies each ended span by its attributes and seals one record per effect span. A span with
no read or write attribute is sealed by the fail-safe default; if a span the user thinks of as a read is
sealed, the fix is the span's attribute (for example `db.operation.name = "SELECT"`), not a filter. Make sure
the app calls `provider.shutdown()` (or `force_flush()`) before it exits, or the last spans are not sealed;
and that its logging shows the exporter's warnings, since a seal that fails is logged there, not raised.
Do not also run option 2 over the same spans: a backfilled span is not recognised as a duplicate of a live one.

### Option 2: `seal_otlp_file` over a Collector `file` export

`seal_otlp_file` reads an OTLP/JSON Lines file, the format a Collector's `file` exporter writes with its
default JSON encoding and no compression, and signs every effect span in it with one `operator` and
`developer`. So the file you seal must be:

- **This app's spans only.** On a Collector that other services also send to, the file must come from a
  pipeline that receives or keeps only this app's spans; otherwise ask the user to set one up. Do not
  change where the app's spans already go.
- **Complete.** A file the Collector has rotated away from, or, for a test run, the file after the Collector
  has been flushed and stopped; never the file it is still writing.
- **Kept like the data it holds.** The file holds every attribute the app's spans already carry: agree with
  the user where it lives, who can read it and how long it is kept, and keep it out of the repository.

Changing the Collector's own configuration is the user's call; the
[option 2 quickstart](https://github.com/action-state-group/capsule-examples/tree/main/otel/2-otlp-backfill)
shows the `file` exporter, and the Collector's own documentation covers its rotation and its receivers.

Then add a script that seals the complete file it is given (a rotated file, never the one being written)
and fails when any span could not be sealed:

```python
import sys

from capsule_emit.otel import seal_otlp_file

report = seal_otlp_file(sys.argv[1], operator=OPERATOR, developer=DEVELOPER, ledger=LEDGER)
print(len(report.sealed), "sealed;", report.skipped_observation, "observations;",
      report.skipped_duplicate, "already sealed")
if report.failed or report.skipped_invalid:
    raise SystemExit(f"{report.failed} failed and {report.skipped_invalid} invalid spans")
```

Sealing the same file again seals nothing new (`skipped_duplicate` counts them). Each record is marked
`backfilled`, with the file's SHA-256 as its `import_batch`.

### Option 3: seal the export file's digest

Follow its quickstart README in capsule-examples `otel/3-export-digest` and the options page. Its record
commits, by digest, to the file's name and SHA-256 and carries no OpenTelemetry block; verify it by
recomputing the file's SHA-256 and passing the same input to `verify_input_digest`, as
`env -u CAPSULE_EMIT_SPEC -u CAPSULE_SIGNING_KEY_PATH sh otel/run.sh 3`, run from a clone of
[capsule-examples](https://github.com/action-state-group/capsule-examples), does.

## Step 4: verify what was sealed

Run the app once from a fresh ledger, with `CAPSULE_WITNESS=off` set for that run only (and for the sealing
script, in option 2), so the test leaves no checkpoint at a witness. Then read the ledger back and check every
record, the same checks the matching quickstart ends with
(capsule-examples `otel/checks.py` and the option's `quickstart.py`). Put them in a test or a script in the
app, so the user can run them again. `block_problems` checks a record's correlation block the way
capsule-emit's own readers do. It is on capsule-emit main since commit `9f98d02`
([capsule-emit#590](https://github.com/action-state-group/capsule-emit/pull/590)) and not yet in a release.
With the 0.18.0 release, which lacks it, the snippet only checks that a block that is present is a JSON
object. Main still reports version 0.18.0, so the snippet looks for the function and does not compare version
numbers.

```python
import hashlib
import capsule_emit.otel.block
from capsule_emit.ledger import read_ledger
from capsule_emit.otel import OTEL_BLOCK_KEY
from capsule_emit.signing import verify_capsule_signature
from capsule_emit.verification import verify_capsule

block_problems = getattr(capsule_emit.otel.block, "block_problems", None)
if block_problems is None:  # capsule-emit 0.18.0
    def block_problems(block):
        return [] if isinstance(block, dict) else ["block_not_object"]

records = read_ledger(LEDGER)  # an empty list when the ledger does not exist
if len(records) != EXPECTED:  # the number of records this run should seal
    raise SystemExit(f"{len(records)} records, expected {EXPECTED}")
for record in records:
    result = verify_capsule(record)  # well formed; capsule_id is the digest of the content
    if not result.ok:
        raise SystemExit(f"{record['capsule_id']}: {[f.detail for f in result.findings]}")
    if not verify_capsule_signature(record):  # signed by the key it names
        raise SystemExit(f"{record['capsule_id']}: the signature does not verify")
    compute = record["model_attestation"]["compute_attestation"]
    block = compute.get(OTEL_BLOCK_KEY)
    # Records tied to a span carry the block; a who/can/did/audit composition does not.
    # A block that is present (JSON null included) must pass block_problems.
    if OTEL_BLOCK_KEY in compute and (problems := block_problems(block)):
        raise SystemExit(f"{record['capsule_id']}: malformed {OTEL_BLOCK_KEY} block: {problems}")
    # With clear_trace_context left off (above), block["trace_id"] and block["span_id"] are SHA-256
    # digests of the hex ids: hashlib.sha256(f"{trace_id:032x}".encode()).hexdigest() for the run's trace id.
```

And per option:

- **N**: one record per call site you sealed, each on its own span, whether or not the span was sampled; for
  each span the test run exports, its record's `trace_id` and `span_id` are the digests of the span's ids and
  the span carries `receipt.digest` equal to its own record's `capsule_id` and `action.verb` equal to the
  verb you passed, and `decision` only where you passed one (skip only this span check with 0.18.0, which
  has no `stamp_capsule_reference`; read the ended spans with the app's own
  exporter, or an `InMemorySpanExporter` added in the test); the decision
  record's input digest matches the decision, which the check needs in hand:
  `verify_input_digest(record, decision).reason is VerifyReason.VERIFIED` (both from `capsule_emit.verify`);
  a payment record's `effect` is the type and status you set.
- **1**: exactly one record for each effect span of the run and none for a read: the set of the records'
  (`trace_id`, `span_id`) digest pairs equals the set computed from the run's effect spans; each record's
  `agent_output_digest` commits the span's status (`json_digest({"status": "OK"})` from
  `agent_action_capsule.canonical` for a span that did not end in `ERROR`). Whether a model-call span is
  sealed depends on the installed version: capsule-emit after 0.18.0
  ([capsule-emit#516](https://github.com/action-state-group/capsule-emit/issues/516)) classifies a model
  call that names no tool as an observation and does not seal it; 0.18.0 seals it by its fail-safe default.
  `capsule_emit.otel.signal` has `GENAI_INFERENCE_OPERATIONS` only in the versions with that rule.
- **2**: exactly one record for each effect span in the file, under the same version rule as option 1,
  matched by its (`trace_id`, `span_id`) digest pair to its span in the file; each is marked
  `backfilled` (`record["provenance_mode"]["mode"]`) with `time_rung` `self_attested`, and its
  `import_batch` is the SHA-256 of the file's bytes; the report has no `failed` or `skipped_invalid` spans;
  a second run over the same file seals nothing new and leaves the ledger as it was.

If a check fails, fix the cause in the app's code and run again; never loosen the check.

Also run the matching quickstart, as a reference that the released capsule-emit works on this machine:
`env -u CAPSULE_EMIT_SPEC -u CAPSULE_SIGNING_KEY_PATH sh otel/run.sh N` (or `1`, `2`) from a clone of
[capsule-examples](https://github.com/action-state-group/capsule-examples); it ends with the same checks, in
a fresh environment of its own, so it is a reference, not a check of the app. Report the capsule-emit version
of the app's environment and of the reference run.

## Step 5: report

Tell the user, in a few sentences: the option applied and the files changed; how many records the test run
sealed and that every check passed (or which failed); the command that runs the checks again; and what the
records do not prove, from the option's quickstart README (for example: a shared trace does not prove cause;
a record's time is the signer's own clock unless a witness vouches for it; options 1 and 2 record span facts,
not what was decided, and their `effect.status` is `confirmed` for any span that did not end in `ERROR`, from
the span status alone).

## The five verbs

This skill teaches two of the five verbs: **record** what was decided and done, and **verify** what was
recorded. Each row maps a verb, at one step, to capsule-emit's released library call.

| Verb | Step | capsule-emit call |
|---|---|---|
| record | 3 Option N | `seal()`, with `build_otel_block` and, after 0.18.0, `stamp_capsule_reference` |
| record | 3 Option 1 | `CapsuleOTelSpanExporter` on the `TracerProvider` |
| record | 3 Option 2 | `seal_otlp_file` over a Collector `file` export |
| record | 3 Option 3 | `seal()` of the export file's SHA-256 |
| verify | 4 | `verify_capsule` and `verify_capsule_signature` over `read_ledger`, then the option's own checks |
