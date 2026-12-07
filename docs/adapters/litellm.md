# LiteLLM adapter — `LiteLLMCapsuleListener`

Your LiteLLM proxy's logging callbacks tell *you* what it served. A capsule
turns each LLM call the proxy serves into a record built for **someone who
doesn't already trust you** — your customer, their CISO, an auditor, the other
side of a deal — including the calls upstream failed, and with the record
committing to what your redaction produced, not to the raw prompt.

That's the difference between a log and a record. A log is for you. A record is
for the person who has to believe you. Logs answer "what happened?" for the
team that owns the log; they don't answer "can a stranger confirm this months
later?", because the party that ran the proxy also holds and can rewrite the
log. A capsule is content-addressed and checkable against the capsule format
([`draft-mih-scitt-agent-action-capsule`](https://datatracker.ietf.org/doc/draft-mih-scitt-agent-action-capsule/), an individual
IETF Internet-Draft, not a WG document) by anyone holding the file. Altering a
record's content changes its id; an accepted external checkpoint, below, gives
an outside party a reference to check those ids against.

## What you get, in three claims

1. **The request and its outcome are both in the record — sealed after the
   call, and the record says so.** On the proxy's success path
   (`async_log_success_event`) the listener seals a `planned` record for the
   request and chains `confirmed` to it; on the proxy's failure path
   (`async_post_call_failure_hook`) it chains `failed`, with the prompt
   withheld and the reason stamped. LiteLLM, as of the pinned release, dispatches no observation-only pre-call
   hook, so the request record is *derived from the completed call's log
   record, not witnessed before execution* — every capsule stamps
   `observation_mode="post_hoc_event"` and the request half carries
   `request_record_provenance` saying exactly that. The digest commits to the prompt *after* every registered
   `async_logging_hook` has run (the pinned release's ordering), so a redaction
   callback ahead of this one is what the record commits to — see
   [Redaction](#redaction-we-digest-what-your-redaction-produced).
2. **Each record is addressed by the digest of its own canonical content, and
   signed.** The digest is self-consistency: anyone holding the file recomputes
   it, so a changed field changes the id and the link from the outcome to its
   record stops resolving. The producer signature proves the key named in the
   record signed that id — and nothing more until you pin the producer's key
   through a channel you already trust: the signature and key id sit outside
   the digest, so a ledger re-signed under a fresh key passes offline `verify`
   and still matches its checkpoint. What an outside party can check the key
   holder against is an accepted external checkpoint — see
   [Network behavior](#network-behavior).
3. **You re-check it offline.** `capsule-emit verify --store <ledger>`
   recomputes every digest and outcome link and checks every producer signature it
   finds — no account, no service, no network. It runs the format's reference
   payload verifier plus the producer-envelope check; a record carrying no
   signature at all is not failed by default — `capsule-emit verify` counts such
   records in a one-line summary after the tally, and, from 0.8.3, `--require-signature`
   fails them (`INVALID`, exit 1) for ledgers whose producer always signs ([#185](https://github.com/action-state-group/capsule-evidence/issues/185)), and the one check outside it
   is the ledger's checkpoint against the transparency service — see
   [Network behavior](#network-behavior).

## The 10-minute proof

The adapter ships a runnable demo — no LLM key, no network, witness off, anchor pointed at a local stub, the listener loaded through
`initialize_callbacks_on_proxy` (the same path a `config.yaml` callback line
takes), two real `litellm.acompletion` calls on `mock_response`, LiteLLM's own
keyless test path (every layer under the wire is the real SDK), plus one
failure driven directly at the proxy's failure-hook seam — every record
verified offline:

```shell
git clone https://github.com/action-state-group/capsule-evidence
cd capsule-evidence
python3 -m venv .venv && . .venv/bin/activate   # Python 3.11 or newer
pip install "capsule-emit[litellm]"
python examples/litellm-listener/demo.py
```

(Python 3.11 or newer: the released `litellm` wheel imports `typing.NotRequired`
— see [Version](#version).)

You'll watch it seal `planned → confirmed` for a plain completion; `planned →
confirmed` for a call behind a redaction callback, where the digest commits to
the *redacted* prompt; and `planned → failed` for an upstream 503, driven directly into the
proxy's failure hook (the demo calls `async_post_call_failure_hook` itself),
with the prompt withheld and the hook returning `None`, never rewriting the
client's error. Six records, every one `VALID` under the offline composed check (digest recompute and producer signature), then a `capsule-emit evidence` render — and no prompt text ever
left the process. The demo seals to a throwaway ledger and checks it for you. In
your own proxy the wiring is one `config.yaml` line —
`callbacks: ["capsule_emit.adapters.litellm_listener.proxy_handler_instance"]`
— plus two environment variables, under [Reference](#reference) below.

## Network behavior

By default the listener runs an async **checkpoint/witness** stream: after every
100 records, or at the next seal once 900 seconds have passed (there is no
background timer), it posts a *checkpoint* — size, root hash, timestamp; **never
capsule content** — to a witness, and prints a notice before the first attempt.
There is no default witness: `CAPSULE_WITNESS_URL` names the one(s) you
choose (a public one is `witness.agentactioncapsule.org`). With none set,
nothing is posted and the notice says so. Each
checkpoint the witness accepts gives an outside party a reference to check the
ledger against — as far as that party trusts the witness to be independent of
the key holder — and that comparison is the one check outside offline `verify`.
Records sealed after the last accepted checkpoint are not yet committed outside
your environment, and dropping records from the end of the ledger is invisible
to offline `verify` until the next checkpoint lands. There is no final
checkpoint at exit: the exit hook only waits for one already in flight, so a run
that seals fewer than 100 records, all within 900 seconds, posts none.
Multi-witness bundling, which the default does not do for you, is what raises
the bar against a dishonest witness. For a first local run with **zero egress**,
set `CAPSULE_WITNESS=off` (the demo does) — offline `verify` checks the same
things either way; what you turn off is the outside reference.
`CAPSULE_EMIT_OPERATOR` and
`CAPSULE_EMIT_DEVELOPER` seal into the hash-chained record permanently — use a
role/version tag, not personal data. Prompts and responses are sealed as
digests: data minimization, not confidentiality — a digest of a low-entropy
value can be recovered by enumeration.

## What it does *not* do (so you can trust the part it does)

- **Integrity, not completeness.** `verify` establishes that the records you have are internally
  consistent and, where a signature is present, signed by the key it names. It does **not** prove the calls
  were served as recorded, or that every call was recorded — a record nobody
  wrote leaves no trace. The listener seals what the proxy's two hooks hand it:
  a failure on the pure SDK path (`litellm.completion` with no proxy) surfaces
  through a hook this adapter does not implement and seals nothing — see
  [Coverage gap, stated](#coverage-gap-stated). A stream the client abandons
  mid-response reaches the success hook as a *partial* response that litellm
  bills as a success and marks `client_disconnected`; the listener seals that
  record `dispatched`, never `confirmed`, and stamps
  `response_completeness: partial` — a truncated stream is never recorded as a
  completed one. Closing the rest is a separate
  consistency check against an independent log.
- **No pre-execution commitment.** The `planned` record is written from the
  completed call's log record; it asserts no execution and carries no timing
  claim. The capsule format carves `planned` as "asserts no execution"; the
  `post_hoc_event` and `request_record_provenance` markers are capsule-emit's
  own, layered on that carve so the record names how it was made — see
  [What is and is not claimed](#what-is-and-is-not-claimed).
- **It records; it never changes what a caller sees.** The failure hook always
  returns `None`; the deny-capable `async_pre_call_hook` is deliberately not
  implemented. Deny belongs to your gate layer.
- **Tamper-evidence, not tamper-proof.** The digest catches an altered field;
  the signature catches an altered record only once you know which key to
  expect. Neither, by itself, stops the holder from re-sealing the entire chain
  offline — an accepted witness checkpoint is the outside reference for that,
  and why the witness defaults on.
- **Kinds of `verify` — don't conflate them.** Two checks live inside
  `capsule-emit verify` — the digest recompute and the producer signature — and
  both run offline. Checking the ledger's checkpoint against the transparency
  service is outside it, and that comparison is the outside check described
  under Network behavior.
  Never quote a green `capsule-emit verify` as witness verification, and never
  read a valid signature as a name: it proves the key in the record signed it,
  not who holds the key — a ledger re-signed under a fresh key passes it, so does one with the signatures stripped, unless you pass `--require-signature`
  (0.8.3).
- It is **not** observability, logging, or a dashboard, and it carries no score,
  ranking, or reputation — it's the record and the math over it. (If you found
  this via a "logging" or "callbacks" listing: this sits *next to* your proxy's
  logging as the evidence layer, it doesn't replace it.)

---

## Reference

`capsule-emit[litellm]` ships `LiteLLMCapsuleListener` — a `CustomLogger` that
seals a planned → outcome chain around every LLM call a LiteLLM proxy serves.

It is an **out-of-tree** adapter. Nothing is forked, vendored, monkeypatched, or
merged into `litellm`: the proxy's own config-callback loader imports it from the
installed package. One line of `config.yaml` is the whole integration.

```yaml
# config.yaml
litellm_settings:
  callbacks: ["capsule_emit.adapters.litellm_listener.proxy_handler_instance"]
```

```bash
export CAPSULE_EMIT_OPERATOR=acme-co
export CAPSULE_EMIT_DEVELOPER=support-gateway@v1
export CAPSULE_EMIT_LEDGER=/var/lib/capsule/capsule-ledger
litellm --config config.yaml
```

| Moment | Capsule |
|---|---|
| the request | `effect.status="planned"` — the chain parent |
| the response (`async_log_success_event`) | `effect.status="confirmed"`, `confirms`-chained |
| an upstream failure (`async_post_call_failure_hook`) | `verdict="errored"`, `effect.status="failed"`, chained |

In plain Python (no proxy), append an instance to `litellm.callbacks`:

```python
import litellm
from capsule_emit.adapters.litellm_listener import LiteLLMCapsuleListener

listener = LiteLLMCapsuleListener(operator="acme-co", developer="support-gateway@v1")
litellm.callbacks.append(listener)
```

## How the config line actually loads

`litellm.proxy.types_utils.utils.get_instance_fn` splits the dotted string,
`importlib.import_module`s everything but the last component and `getattr`s the
last one. `initialize_callbacks_on_proxy`
(`litellm/proxy/common_utils/callback_utils.py`) then passes the result through
`_loaded_callback_or_raise`, which **rejects a class**: only a `CustomLogger`
*instance* or a plain callable is dispatchable. Point the config at the class and
the proxy refuses to start, with a message telling you to point it at an instance
instead.

That is why the dotted path ends in `proxy_handler_instance` and not in
`LiteLLMCapsuleListener`. The instance is built lazily, on attribute access
(PEP 562 module `__getattr__`), so importing the module in your own tests has no
side effects while the loader still gets a live object.

**One gotcha worth knowing.** When `get_instance_fn` is called with a
`config_file_path` — which is exactly what config load does — it first checks for
a *file* at `<dirname(config.yaml)>/capsule_emit/adapters/litellm_listener.py`
and only falls back to importing the installed package if that path does not
exist. A stray `capsule_emit/` directory next to your `config.yaml` will shadow
the installed package silently.

### Configuration

The config-callback path passes no constructor arguments, so operator identity
comes from the environment:

| Variable | Meaning |
|---|---|
| `CAPSULE_EMIT_OPERATOR` | **required** — tenant/org stamped on every capsule |
| `CAPSULE_EMIT_DEVELOPER` | **required** — agent name + version |
| `CAPSULE_EMIT_LEDGER` | ledger path (default `CAPSULE_LEDGER`, else `./capsule-ledger/`) |
| `CAPSULE_EMIT_LITELLM_REQUEST_RECORD` | `0` to drop the chain parent |
| `CAPSULE_EMIT_LITELLM_FAILURE_PAYLOAD` | `1` to opt into un-redacted failure prompts |
| `CAPSULE_EMIT_LITELLM_MAX_PAYLOAD_CHARS` | payload bound (default `20000`) |

The two required variables raise rather than defaulting. A ledger full of
capsules stamped `operator="unknown"` is worse evidence than a proxy that refuses
to start and names the missing variable.

`listener_from_env(**overrides)` is that construction, exported so you can call
it yourself — for a second listener on a different ledger, or to override one
field while keeping the environment for the rest.

## What is and is not claimed

**The planned capsule is sealed after the call, and says so.** `effect.status =
"planned"` is the profile's carve for *"this record asserts no execution"*
(§5.2 — `derive_effect_mode` maps it to `effect_mode="not_applicable"`), which is
exactly what the request half claims. It carries no timing claim, and this
adapter does not let you infer one: every capsule stamps
`observation_mode="post_hoc_event"`, and the request half additionally carries
`request_record_provenance` spelling out that it was *derived from the completed
call's log record, not witnessed before execution*.

It cannot currently be better than that. LiteLLM dispatches no observation-only
pre-call hook: `CustomLogger.async_log_pre_api_call` is declared but has **zero
call sites** in the pinned release, and the sync `log_pre_api_call` that does
fire would put ledger I/O on the request path. A test pins the dead hook, so the
day litellm starts dispatching it this adapter finds out and can seal a genuine
pre-execution commitment instead.

**The listener never changes what a caller sees.** It implements exactly two
hooks — `async_log_success_event` and `async_post_call_failure_hook` — and
`async_post_call_failure_hook` always returns `None`. Returning an
`HTTPException` there would rewrite the error the client receives (in
`litellm/proxy/utils.py`, the first callback to return or raise one wins).
`async_pre_call_hook` is deliberately **not** implemented and must not be added:
it is deny-capable, and denial is a gate concern, not a record concern. A test
asserts all three of those things.

**Nothing here is an enforcement layer, and nothing here claims adoption by
LiteLLM.** This is an adapter you install; it is not part of `litellm`.

## Redaction: we digest what your redaction produced

On the success path litellm runs **every** registered callback's
`async_logging_hook` to completion *before* it dispatches **any**
`async_log_success_event` (`litellm_core_utils/litellm_logging.py`, in
`Logging._async_success_handler_body`, which `async_success_handler` wraps),
threading each hook's return value into the shared `model_call_details` and
`result`. So a sibling redaction callback's output is
what reaches this listener — regardless of registration order.

That is the honest claim for a receipt: **the capsule commits to the redacted
view, the record as your pipeline produced it**, not to the wire payload. An
auditor verifies it against the same redacted log you keep. If your redaction is
wrong, the receipt faithfully proves the wrong thing; the capsule is evidence of
what was logged, not a second opinion about it.

Two consequences worth being explicit about:

**One prompt field is sealed, not all of them.** `model_call_details` carries the
same prompt under `messages`, `input` and `prompt`. litellm's own
`perform_redaction` clears all three, but a *custom* `async_logging_hook` that
rewrites only `messages` — the obvious thing to write — leaves the others holding
the original text. Sealing more than one would let the least redacted copy decide
the digest and quietly undo your redaction, so exactly one is sealed: the first
of `messages`, `input`, `prompt` that is present, named in `prompt_field` so the
preimage stays reconstructible.

**The failure path is asymmetric, and is not papered over.**
`ProxyLogging.post_call_failure_hook` dispatches `async_post_call_failure_hook`
with the raw proxy `request_data`; it does **not** route it through
`async_logging_hook` or `redact_message_input_output_from_logging`. Digesting the
prompt there would commit to an un-redacted preimage that no redacted log can
reproduce. So by default the failure path seals an allowlisted view **without**
the prompt and stamps `request_payload_withheld: true` plus the reason. Absent is
recorded as absent, never passed off as empty. Set
`CAPSULE_EMIT_LITELLM_FAILURE_PAYLOAD=1` to opt in.

## Secrets never reach the digest layer

`kwargs["litellm_params"]` carries `api_key`, `azure_password`, `client_secret`
and friends, and a response's `_hidden_params` can carry a key too. Capsules are
digest-only, so nothing here would *store* a credential — but a digest is still a
commitment to a preimage a verifier has to be handed. Only an explicit allowlist
reaches the digest layer:

- request: `model`, `call_type`, `user`, `stream`, plus one prompt field
- response: `id`, `model`, `object`, `created`, `choices`, `usage`

`litellm_params` and `optional_params` are not on it and must not be added. A
test asserts no credential-shaped key is in the allowlist and that none of four
planted secrets reaches the ledger.

## A listener failure cannot fail your proxy

Every seal is wrapped: failures warn (`RuntimeWarning`) and are skipped. A broken
ledger or a dead anchor endpoint must not turn into a 500 for someone's chat
request. When the planned capsule cannot be sealed, the outcome capsule is still
written and carries `unchained_reason` — a reader can tell "this outcome has no
recorded request, and here is why" from the ledger alone, instead of seeing an
unremarkable record with a null chain.

Raw floats in a payload canonicalize at the `adapters._base` funnel (RFC 8785
§3.2.2.3 decimal strings), so an ordinary `cost: 0.5` seals and the two records
chain. A payload with no canonical form at all — NaN, ±Infinity — still fails
closed, loudly, without taking the request down.

## Payload bound

`max_payload_chars` (default 20000) bounds the sealed prompt and the response
`choices`. Over the bound, the value is **replaced** by a recorded marker
(`{"capsule_emit_truncated": true, "original_repr_chars": N}`) rather than
silently shortened, so a clipped digest can never be mistaken for a faithful one.
The identifying scalars — model, call type, response id, usage — are never
truncated, so an oversized call still produces a receipt that says which model
ran. `0` disables the bound.

## Coverage gap, stated

This adapter consumes the proxy's `async_post_call_failure_hook`. On the **pure
SDK** path (`litellm.completion` / `acompletion` with no proxy in front),
failures surface through `async_log_failure_event` instead, which this adapter
does **not** implement — so an SDK-only failure seals no capsule at all. That is
a deliberate scope boundary, not a check that passed. If you need SDK-side
failures recorded, that is a one-method addition and should be asked for.

A **client disconnect mid-stream** is a third case. litellm's stream generator
gets `GeneratorExit`/`CancelledError`, so neither hook fires by name; litellm
then assembles a partial response from the chunks that went out and dispatches
a *success* event for billing, stamped `metadata.client_disconnected = True`
(error code 499). The listener reads that stamp: the outcome record seals with
effect status `dispatched` instead of `confirmed`, and `compute_attestation`
carries `client_disconnected: true` and `response_completeness: partial`, both
inside the digest. A genuine post-first-token upstream failure is different —
litellm routes that one to `async_post_call_failure_hook`, and it seals
`failed` like any other failure.

One trust boundary to know, and it is stronger than it may look. **Behind the
proxy the stamp is server-set only.** litellm carries `client_disconnected` in
its untrusted-metadata control list and strips it from caller-supplied
`metadata` and `litellm_metadata` before your call runs, so a caller holding a
proxy key cannot plant it; the only writer is the proxy's own disconnect
handling, gated on a real disconnect (verified against litellm 1.102.0). On
the **pure-SDK** path there is no proxy in front to strip anything, so the
listener reads whatever reaches the call details — there, and only there, a
caller can mark its own complete stream partial. That is an understatement of
its own call either way; nothing here lets anyone overstate one. litellm
writes the stamp to `model_call_details.metadata` and
`litellm_params.metadata`; the listener also reads
`litellm_params.litellm_metadata` for routes that carry request metadata
there.

## Testing without litellm

All sealing logic lives in `LiteLLMListenerCore`, which takes plain dicts and
imports nothing from `litellm`. The `CustomLogger` shell and the config-load path
are covered separately by tests that `importorskip("litellm")`.

```python
from capsule_emit.adapters.litellm_listener import LiteLLMListenerCore

core = LiteLLMListenerCore(operator="acme-co", developer="gateway@v1")
core.on_success_core({"model": "gpt-4o-mini", "call_type": "acompletion"}, {"id": "r1"})
```

## Version

Verified against the released `litellm==1.99.0` wheel; the `[litellm]` extra pins
`litellm>=1.99.0`. The 10-minute proof above was re-run on **1.101.0** with the
released `capsule-emit` 0.8.1 wheel.

**That wheel declares `Requires-Python: >=3.10,<3.15` but imports
`typing.NotRequired`, which is 3.11+.** On CPython 3.10 a plain `import litellm`
raises `ImportError: cannot import name 'NotRequired' from 'typing'` — before any
capsule-emit code runs. capsule-emit's own floor is 3.9 and is unchanged; this
adapter simply needs 3.11+ in practice, and its litellm-backed tests skip below
that. Reported here as an observation about the released artifact (still true of
1.101.0), not as a capsule-emit limitation; tracked upstream at
[BerriAI/litellm#38076](https://github.com/BerriAI/litellm/issues/38076) and
[#38892](https://github.com/BerriAI/litellm/issues/38892).
