# `capsule_emit.checkpoint` — the CLL (Checkpointed Local Log) core

## Default wiring (since 0.5.0)

`capsule_emit.core._emit_capsule()` — the internal primitive `seal()` /
`received()` (and the `who()`/`can()`/`did()`/`audit()` slot verbs nested in
`seal()`) all wrap — wires this in **by default**
— no opt-in code required. Every ledger you seal into participates in a
checkpoint/witness stream automatically:

- **Cadence: 100 entries or 15 minutes, whichever comes first, both
  configurable.** Once a ledger accumulates
  `capsule_emit.witness.DEFAULT_CADENCE_ENTRIES` (100) entries since its
  last checkpoint — **or** `capsule_emit.witness.DEFAULT_CADENCE_SECONDS`
  (900) seconds have elapsed since the first unwitnessed entry after the
  last checkpoint — a signed peaks checkpoint over that ledger's MMR is
  built and registered with the witness Transparency Service at its
  `/checkpoints` route (single-host witness ruling, 2026-08-27). The witness is
  the one(s) named in `witness_url=` / `CAPSULE_WITNESS_URL`; there is no
  default witness, and with none named nothing is registered anywhere (a public
  one is `witness.agentactioncapsule.org`, checkpoint-primary and semantically a
  witness, not the anchor). This is the **only egress channel on by default**
  as of 0.5.0 — the older per-capsule anchor channel is now an
  explicit, non-default opt-in (see
  [`docs/why-anchoring.md`](why-anchoring.md#in-practice)), not something every
  default sealing call also dispatches. A bundle (capsule + inclusion proof +
  stamped checkpoint) is already per-record proof — the witness host's separate
  `/register` route (opt-in, SCITT-interop) exists for verifiers that need a
  per-record SCITT Receipt specifically, not as an upgrade path from a
  checkpoint stamp; the default sealing path never calls it (see
  "Checkpoint-only" below and
  `python/tests/test_witness_no_egress_to_register.py`).
- **An idle log is silent, never a heartbeat.** The age leg is checked
  lazily, only inside `witness.maybe_checkpoint` — which itself only ever
  runs right after a real `seal()` / `received()` call
  appends a new entry. There is no
  background timer or polling thread, so a ledger with no new activity is
  never checkpointed on age alone: it is structurally impossible, not a
  runtime guard. Checkpoint-stamp entries (see below) reinforce this —
  they're written directly through `ledger.append_to_ledger`, never through
  `core._emit_capsule()`, so persisting a stamp never advances the entry counter
  *or* resets the age clock.
- **Multiple witnesses.** `witness_url=` (and `CAPSULE_WITNESS_URL`) accept a
  single endpoint or several — a list, or a comma-separated string — and the
  same checkpoint is registered with *every* endpoint named, independently;
  one endpoint failing never blocks the others. There is no default endpoint:
  with none named, no checkpoint is registered anywhere.
- **Checkpoint-only** — what crosses the wire is the checkpoint itself (its
  size, a root hash, a timestamp, and the signing key's id —
  `CheckpointRecord.to_dict()`, POSTed to `/checkpoints`) so the witness can
  verify the checkpoint's own signature before ever counter-signing it. No
  capsule content, no per-record digest, and no filesystem path, ever leave
  the process this way — `log_id` is a stable hash of the ledger's resolved
  path, never the path itself (see `witness._public_log_id`).
- **Async, fire-and-forget** — the checkpoint build (local, no network) and
  its TS registration (the only network call) run on a daemon thread; a
  cadence-crossing sealing call never blocks on it.
- **Lazy** — nothing above is imported or computed until a checkpoint is
  actually due. A caller who seals once and exits, or whose ledger
  never crosses the cadence threshold, pays zero cost: no MMR built, no
  `capsule_emit.checkpoint` import, no network dependency touched. This is
  what keeps `import capsule_emit` (and a single below-cadence sealing
  call) exactly as cheap as before this default flipped on.

**First-use notice.** `capsule-emit` prints one line to stderr, once per
process, at the first `seal()` / `received()` call where witnessing is enabled —
before the first byte ever leaves the process, not gated on a checkpoint
actually being due (the default cadence is 100 entries, so a short-lived
process might otherwise never trigger one and never see the notice). It
states what will be sent (a signed checkpoint of the log — never capsule
content), where (the resolved endpoint(s), at their `/checkpoints` route),
and how to turn it off. It never prints a second time in the same process.

**Turning it off:**

```python
seal(..., witness=False)          # this call's ledger opts out
```

```bash
export CAPSULE_WITNESS=off        # opt out everywhere, no code change
```

An explicit `witness=` kwarg always overrides the env var. Repoint the
endpoint (or add more) with `seal(..., witness_url=...)` or
`CAPSULE_WITNESS_URL=…`; override the entry-count cadence with
`CAPSULE_WITNESS_CADENCE_ENTRIES=…` and the age-based cadence with
`CAPSULE_WITNESS_CADENCE_SECONDS=…`.
A SQL ledger also needs `CAPSULE_WITNESS_DIRECTORY`; see
[ledger.md](ledger.md#checkpoints-and-witnesses).

### Kill switch scope

**`witness=False` / `CAPSULE_WITNESS=off` is ONE switch that zeroes ALL
egress, not just the checkpoint stream.** It also gates:

- **`status`'s stamp-fetch** — the read-only GET that re-checks a witness
  receipt against the key the witness serves (see [Checking status](#checking-status---capsule-emit-status)
  below). It skips this network call whenever the kill switch is set, even
  if you didn't also pass `--offline` — `status ./capsule-ledger` on a process
  with `CAPSULE_WITNESS=off` never touches the network, full stop.
- **The legacy anchor channel** — even if it was explicitly re-enabled via
  `anchor=True` / `CAPSULE_ANCHOR=legacy-on` (see
  [`docs/why-anchoring.md`](why-anchoring.md#in-practice)), the witness kill
  switch overrides it. An `anchor=True, witness=False` call never dispatches
  the legacy channel.

This is what makes the **local-only posture** (turning witnessing off) an
honest, absolute "nothing leaves this process" guarantee rather than one
that a separately-configured legacy channel or a `status` call could quietly
poke a hole in. A no-network test in CI asserts zero egress across all three
paths simultaneously.

**What trust tier this reaches — be precise.** A single-TS default checkpoint
is **witnessed (single witness)**: it upgrades the stream from
*self-attested* to third-party-checkable. What a reader may rely on depends on
what the witness's receipt says it did:

- `observed-only`: this checkpoint, and so the records it commits to in their
  order, **existed by the receipt's time**. It does not show that no record was
  deleted or reordered before it, or that a later checkpoint from the producer
  still contains them.
- `mmr-verified`: the same, and the witness checked that this checkpoint
  extends the one it saw before, so no record under that earlier one was
  removed or reordered between the two. It says nothing about records that
  never reached a checkpoint the witness saw, or that every witness or reader
  saw the same history, and it relies on the witness being honest.

Neither vouches that the records' *content* is true, and one witness is **not**
the *multi-witness, equivocation-resistant* tier described in
[why anchoring makes it trustworthy](why-anchoring.md#be-precise-about-what-it-proves-and-doesnt).
That tier requires more than one independently-operated witness that **each
check consistency**, and a reader who relies on the same witnesses as the other
readers: a witness that checks consistency only stops the log showing different
histories to those who rely on it. Registering with several services that only
record the checkpoint (`observed-only`) does not rule out different histories.
Name more than one with `seal(..., witness_url=[url1, url2])` or a comma-separated
`CAPSULE_WITNESS_URL`; the zero-config default does not do this for you.

### More than one kind of witness: `cll`, `rekor`, `scrapi`

"More than one witness" is a count of receipts a checkpoint carries, checked against a policy the
verifier chooses. No service is privileged, and the library ships no list of trusted ones. The
binding is named by the URL scheme, so `witness_url=` and `CAPSULE_WITNESS_URL` take all three:

| URL | Binding | What is sent | Receipt grade |
|---|---|---|---|
| `https://host` | `cll`: `POST /checkpoints` | the checkpoint's COSE statement | the witness's own label: `observed-only` or `mmr-verified` |
| `rekor+https://rekor.sigstore.dev` | `rekor`: a Rekor `dsse` entry | the checkpoint's COSE statement in a DSSE envelope, signed by the log's own key; Rekor stores only its hash | always `observed-only` (existence + time); Rekor never checks MMR consistency |
| `scrapi+https://host` | `scrapi`: SCRAPI `POST /entries` | the checkpoint's COSE statement, as a signed statement | the receipt's own label; if it has none, `observed-only` |

A receipt issued before `observed-only` was named carries `countersigned-observed`. It still
verifies, and the library reports it as `observed-only`: the label changed, the meaning did not.

Why `dsse` and not `hashedrekord`: Rekor verifies an Ed25519 `hashedrekord` signature as
Ed25519ph over a SHA-512 digest, and a checkpoint key signs plain Ed25519. The `dsse` type carries
the envelope, so Rekor checks the plain signature over the DSSE pre-authentication encoding.

Each witness is registered independently. A failure is a warning and joins that witness's durable
backlog (see "Witness outage" below), never a failed checkpoint.

**Verifying plurality.** `capsule_emit.witness_bindings.verify_witnesses(checkpoint, witnesses,
directory=..., checkpoint_cose_hex=..., policy=WitnessPolicy(min_receipts=2,
distinct_operators=True))` checks every receipt offline and reports each one: verified or not, why,
and its grade. It then applies the policy. `directory` is a parsed
[`witnesses.json`](../witnesses.json) (or your own file in the same schema): the one source of
keys and operator names. Every row is read the same way; no service, including the default
witness, has a key built into the verifier. A receipt from a witness with no row is `not checked`.
A receipt that does not verify is listed with its reason and not counted. `summary()` gives counts,
never names: `2 witnesses · 2 operators`.

A Rekor receipt verifies only if all three hold: Rekor's Signed Entry Timestamp checks out under
the Rekor key in its directory row; the entry's payload hash is this checkpoint's bytes; and the entry is signed
by this checkpoint's own key, so someone else logging our bytes under their key does not count.

**Signing.** The default path signs checkpoints with the SAME persisted
key (`capsule_emit.signing.LocalKeypairSigner`: ML-DSA-65 for a new key, or an
existing Ed25519 key) that signs
capsule content — resolved with the identical precedence `seal()` uses
(`signer=`/`signing_key_path=`/`CAPSULE_SIGNING_KEY_PATH`/a key file next to
the ledger). A checkpoint signed in one process therefore verifies in a
later one: an Ed25519 one by a stranger who holds only the checkpoint bytes,
an ML-DSA one by a stranger who also holds the public key (see
"Bundle" below, and `checkpoint.verify_checkpoint_signature_offline`) — this
replaced an earlier ephemeral, in-process-only HMAC key
(`witness._AutoSigner`) specifically because that could never be verified
again once the signing process exited. Use the manual API below with your
own `Signer` if you want a different identity.

## Test & dev — the stub witness

`CAPSULE_WITNESS=stub` runs the identical checkpoint mechanics — MMR sync,
checkpoint build, signature, stamp persistence — against a local, in-process
stub instead of a real Transparency Service: **zero network**, and the grade
**never leaves self-attested**, no matter how many stub stamps accumulate
(`CheckpointRecord.grade()` excludes stub-sourced `WitnessRecord`s from the
witnessed any-of). Use it for unit tests, CI, and eval-before-procurement —
it exercises the real code path, not a mock, with no endpoint to stand up and
no network flake to work around.

```bash
export CAPSULE_WITNESS=stub       # this process's checkpoints run through the stub
```

**`CAPSULE_ENV` × `CAPSULE_WITNESS` matrix:**

| `CAPSULE_ENV`           | `CAPSULE_WITNESS=stub`                          | anything else |
|--------------------------|--------------------------------------------------|----------------|
| `production`              | **refuses to run** — `StubWitnessInProductionError`, raised synchronously at the first `seal()`/`received()`, before anything is written | normal (real witness, or off) |
| unset / anything else     | stub mode runs; a scream prints once to stderr at the first stub-armed `seal()`, and `status`/`--json` mark the checkpoint `"stub_witness": true` | normal |

Three hard rules, enforced in code, not just documented:

1. **Explicit opt-in only, never a fallback.** An unreachable real witness
   endpoint is a warning and a retry concern (see the idle-silence /
   `status` lag numbers above) — it never silently downgrades to stub.
2. **`CAPSULE_ENV=production` + stub set is a startup error**, not a
   warning — see the matrix above.
3. **Stub stamps never reach rung 2.** `status` reports a stub-only latest
   checkpoint as `self-attested` with an explicit `⚠ STUB WITNESS` line, and
   each stub `WitnessRecord` in `witnesses` is labeled `is_stub: true`.

**The normative stub marker.** The CLL I-D's "Stub Countersignatures" section
(draft-mih-scitt-checkpointed-local-log-00) defines it: a stub
countersignature's COSE protected header MUST carry the parameter
`cll-stub` (label TBD1, pending IANA assignment) with value `true`, and
MUST list that label in `crit` ({{Section 3.1 of RFC9052}}) — a verifier
that recognizes `cll-stub` treats the countersignature as conferring no
witnessing; one that doesn't rejects it under `crit` processing. Either way
the result is unwitnessed, never witnessed — exactly what `grade()`'s stub
exclusion enforces here. `capsule_emit.checkpoint.STUB_MARKER` is
`"cll-stub"`, matching the spec's name and value. What's still pending is
the wire encoding, not the marker itself: capsule-emit's stub receipts are
still a JSON placeholder (`register_checkpoint_stub`'s `receipt_b64`), not a
real COSE_Sign1 countersignature — that lands with separate COSE-wire work.
The placeholder already uses `cll-stub: true` (plus a `crit`-shaped list
naming it), so a real Transparency Service's `verify_receipt_offline` never
mistakes it for a real receipt today, and only the encoding — not the
marker's name or value — changes once COSE-wire work ships.

## Direct / manual use

The primitives below remain independently usable, and stay opt-in in the
original sense — nothing in `capsule_emit`'s top-level import path touches
them; `import capsule_emit` alone never loads an MMR module, never pulls in
a checkpoint dependency. Reach for this directly when you want your own
cadence, your own persisted signing key, or a Transparency Service other than
the default:

```python
from capsule_emit.checkpoint import MmrLedger, CheckpointConfig, emit_checkpoint
```

## What it is

A Merkle Mountain Range (MMR) index over your own capsule ledger, plus a
signed, tamper-evident **peaks checkpoint** you can optionally register with a
Transparency Service (TS) for independent, third-party freshness evidence.

- **`core`** — the pure MMR algorithm: position math, domain-separated
  hashing, inclusion/consistency proofs. No I/O, MMRIVER-draft-compatible.
- **`store`** — an in-memory node backing (`MemoryNodeStore`).
- **`index`** — `MmrLedger`, a decorator over any object shaped like
  `LogSource` (`append`/`scan`/`fetch`/`find_gaps`/`verify`, matched
  structurally — never by importing a concrete log implementation). Wraps
  your own append-only capsule log with inclusion and range proofs.
- **`emit`** — builds, signs, and (optionally) registers a checkpoint:
  `{log_id, mmr_size, root, prev_size, prev_root, key_id, timestamp,
  signature}`, plus `witnesses` once one or more Transparency Services have
  stamped it. `key_id` doubles as a peer identifier when a deployment
  checkpoints several independent logs (e.g. one per mesh node).

## Checkpoint/stamp persistence — the stamp is a log entry, not just an in-memory field

Since 0.5.0, `capsule_emit.core._emit_capsule()`'s default wiring (`capsule_emit.witness`)
writes every checkpoint it builds — signature, `mmr_size`, and whatever
`witnesses` it collected — back into the *same ledger it covers*, as its own
JSONL line:

```json
{"kind": "checkpoint_stamp", "v": 1, "capsule_id": "<checkpoint.entry_digest()>",
 "checkpoint": {"v": 1, "kind": "mmr_checkpoint", "log_id": "...",
                "mmr_size": 100, "root": "...", "prev_size": 0,
                "prev_root": "", "key_id": "...", "timestamp": "...",
                "signature": "...", "witnesses": [...]}}
```

This is not a re-issue of any capsule and does not change any capsule's
`capsule_id` — it is a distinct entry that becomes an MMR leaf the *next*
checkpoint's `mmr.sync()` folds in. The leaf is addressed by
`CheckpointRecord.entry_digest()` — a hash over the whole `checkpoint`
object (`to_dict()`: signing body, `signature`, and `witnesses` alike) — not
`CheckpointRecord.digest()` (the signing-body-only value registered with the
TS). That is what "checkpoint N's stamp is covered by checkpoint N+1" means
in practice: the history carries the evidence of its own witnessing, rather
than that evidence living only in the `CheckpointRecord.witnesses` list of a
process-local object a restart discards. The covering checkpoint fixes the
stamp's id, and `verify --store` recomputes that id from the stored
`checkpoint` object (below), so changing a byte of a stamp's `witnesses` fails
it. Stamp entries never wake the cadence/idle
timer — they aren't written through `core._emit_capsule()`, so they never touch
`witness.maybe_checkpoint`'s per-sealing-call counter *or* its age clock;
persisting a stamp neither advances the entry count nor resets (nor starts)
the 15-minute window (`python/tests/test_witness_stamp_persistence.py`,
`python/tests/test_witness_idle_silence_and_age_cadence.py`).

`kind`/`v` are the entry's format-version marker: `capsule_emit.ledger.read_ledger`
filters `checkpoint_stamp` entries out by default, so every capsule-only
consumer (the CLI, `ledger.view`/`view_chains`/`show`, `server`, `permalink`,
`approval`, `holds`) keeps seeing exactly the capsule stream it always has,
unaffected by this change. Use `capsule_emit.ledger.read_ledger_entries` to
read the raw file, stamps included — that's what the checkpoint layer's own
MMR indexing (`capsule_emit.witness._JsonlLogSource.scan`) does, so stamp
entries are indexed as leaves too.

### What `verify --store` checks in a bookkeeping line

A checkpoint compares the ids, order and count of the entries it covers, not
their content. So `verify --store` also recomputes the id of every checkpoint
stamp, witness backfill and disclosure record it can read, and of every padding
record that has content, and exits 1 naming the line when the content under an
id has changed, or when such a line repeats a JSON member. A bare padding leaf,
only `capsule_id` and `record_type`, has no content and is not checked.

| Line | Its id covers | Its id does not cover |
|---|---|---|
| checkpoint stamp | the `checkpoint` object | `kind`, `v`, `checkpoint_cose` (a signed statement, compared with the ledger on the `ledger:` line) |
| witness backfill | `checkpoint_entry_digest` and `witness` | any other member; the witness receipt is not verified here |
| disclosure record | every member but `capsule_id`, `signature` and `key_id` | `signature`, `key_id`; the signature is not verified here |

Releases up to 0.15.0 computed a disclosure record's id with `jcs-n`, which
has since been withdrawn. Such a record reads `NOT CHECKED` and does not fail
the run. A current record whose `canonicalization_id` was removed or changed
fails; one that was changed in that way *and* otherwise edited cannot be told
from an old one, and reads `NOT CHECKED`. In a SQL ledger, an opaque entry that
only names one of these kinds, with no content under it, is not checked.

A matching id does not show who wrote a line: whoever can rewrite a line can
also rewrite its id. A signed checkpoint that covers the line catches that only
if it was not removed or replaced along with the line, such as one a witness or
the reader holds.

## Checking status — `capsule-emit status`

```bash
capsule-emit status ./capsule-ledger              # renders text, re-checks the latest witness receipt
capsule-emit status ./capsule-ledger --offline    # local-only, no network call
capsule-emit status ./capsule-ledger --json       # machine-readable
capsule-emit status ./capsule-ledger --verbose    # text, plus the checkpoint detail
```

The default text view speaks in receipts: how many are sealed, how many a
checked witness receipt covers (**witnessed**), and how many still await a
witness. Only the latest checkpoint is graded, so a receipt counts as
witnessed when that checkpoint is witnessed under the keys you supplied and
covers it. The checkpoint numbers below print with `--verbose` and are always
in `--json`.

`status` answers, from the ledger alone: how many capsules are sealed, how
many checkpoints exist and each one's ladder rung (`self-attested` /
`witnessed` — the checkpoint's EFFECTIVE grade, original registration plus
any later backfill; see "Witness outage" below), and two honest lag
numbers — **records awaiting the next checkpoint** (sealed capsules past the
latest checkpoint's covered leaf count; stamp entries and padding leaves take
leaf positions but are not counted) and **checkpoints awaiting a witness stamp** (checkpoints
no configured witness has confirmed yet, originally or via backfill). A
third field, **`witness_backlog`**, breaks the second number down per
currently-configured witness (`--witness-url`, repeatable; defaults to
`CAPSULE_WITNESS_URL`) — how many checkpoints *that specific witness* has
not yet confirmed, so a multi-witness deployment can see that one witness
being down never hid the others having already advanced.

`capsule_count` counts capsules only: a padding leaf (`record_type:
"padding"`) is in no count. Two fields split it, and each sums to it:

- **`capsule_count_by_mode`** — `{"contemporaneous": n, "backfilled": n,
  "unrecognized": n}`, by the record's `provenance_mode.mode`. A record with
  no `provenance_mode` is contemporaneous, as the AAC registry defines; a
  backfilled record is a historical import sealed after the event, such as a
  record `seal_otlp_file` seals from an exported trace. Any other mode value
  or shape counts as unrecognized.
- **`capsule_count_by_provenance`** — a list of `{"provenance", "declared",
  "is_string", "count"}`, one per top-level `provenance` value the records
  declare (for example `"collector"`). `provenance` is the declared string;
  a declared value that is not a string (`"is_string": false`) is given as
  display text: its JSON text. Records that declare none are one entry with `"declared":
  false` and `"provenance": null`, listed last.

**What these counts include.** A receipt is a record `verify` and `ledger
view` hold as capsule. `capsule_count`, both breakdowns above,
`records_awaiting_checkpoint` and the text view's "receipts sealed",
"witnessed" and "awaiting witness" count only those. So
`records_awaiting_checkpoint` is the receipts awaiting a checkpoint: it can be
0 while a newer held-apart position is not covered yet. `held_apart` is an
object giving the number of positions held in each other class
(`unsigned_capsule`, such as a `log()` entry, and `entry`, such as a record
whose signature does not verify), `{}` when there is none; the text view
prints them on one line under "receipts sealed", the same line `verify` and
`ledger view` print. `status` takes no producer public keys. It reads the
ones kept with a [SQL ledger](ledger.md#ml-dsa-records) record or beside the
signing key, as `ledger view` and `verify` do; with neither, an ML-DSA record
is held as `entry`. This is the producer signature only: a witness receipt is
still checked under witness keys.

The text view prints both splits under "receipts sealed", each under its own
heading ("by provenance mode", "by declared provenance"), a declared value in
quotes and an absent one as `not declared`. `capsule-emit verify --store`
labels each record's line with the same two groups and splits its total by
each.

This is the CLI's read-verb family (`log`, `status`, `show`, `bundle`,
`disclose`, `verify`): **reads never write.** Unless `--offline` is given,
`status` makes exactly one kind of network call — a read-only GET of a
Transparency Service's public key (`capsule_emit.checkpoint
.verify_receipt_offline`) to re-check a witness receipt the ledger *already*
holds for its latest checkpoint against the key that witness serves. That key
comes from the witness itself, so the check is not independent: pass
`--witness-directory` to check the receipt against a key you chose. It never re-registers a
self-attested checkpoint to try to obtain a new stamp — that would create a
new Transparency Service log entry, i.e. a write, and `push` (which forces
a *new* checkpoint), not `status`, is where writes belong. `--offline`
skips even the read-only re-check and reports only what the ledger already
records. So does `CAPSULE_WITNESS=off` (the kill switch, see
[Kill switch scope](#kill-switch-scope-o16-03) above) — a witness-disabled
process reports each witness as `not re-checked (witness disabled)` and never
attempts the GET, whether or not `--offline` was also given.

## Witness outage: durable retry, not a drop

Witnessing is default-on, so **outage handling is launch behavior, not an
edge case.** When a configured witness is unreachable, the checkpoint it
would have stamped is not lost, not silently dropped, and not stuck: it is
already persisted as a self-attested log entry (see "Checkpoint/stamp
persistence" above), and `capsule_emit.witness` retries it — per witness,
independently — the moment that witness comes back.

**There is no separate queue file.** The durable "queue" is the ledger
itself: every checkpoint stamp on disk that a given witness has not yet
confirmed IS that witness's pending backlog, computed fresh on demand
(`witness.checkpoint_witness_backlog(ledger_path, urls)`). That means:

- **Nothing is lost on restart.** A pending checkpoint's evidence lives in
  the ledger, not in a process's memory — killing the process mid-outage
  and starting a fresh one changes nothing about what still needs a stamp.
- **No unbounded in-memory growth.** Nothing accumulates in a Python
  list across calls; each retry pass is a read over the ledger that's
  already there for other reasons (the same full-rescan precedent
  `MmrLedger.sync()` already sets).
- **A late stamp can't rewrite history**, so it is recorded as its own
  small `checkpoint_witness_backfill` ledger entry citing the original
  checkpoint's `entry_digest` — never a mutation of the original stamp.

**Per-witness cursors.** With more than one witness configured,
`witness.retry_pending_witness_stamps(ledger_path, ts_url=...)` drains each
one's backlog independently: one witness still down stops (at its own
first failure this call) without touching another witness's already-clear
backlog or blocking its drain. The next call — whether the next real
`seal()` / `received()` crossing cadence, or another explicit call — re-derives
the same backlog from the ledger and resumes at the same point; there is no
cursor to lose or desync.

**When it runs.** `_build_and_register` (the same fire-and-forget worker
that builds and registers each newly-due checkpoint) calls
`retry_pending_witness_stamps` first, before handling the checkpoint due
this cycle — so the backlog drains automatically on the next real write
after a witness returns, matching this module's existing "no background
timer, only real writes drive network activity" design. An operator who
wants to force a drain without waiting on the next sealing call can call
`retry_pending_witness_stamps` directly.

```python
from capsule_emit import witness

backlog = witness.checkpoint_witness_backlog(ledger_path, ["https://witness.example"])
witness.retry_pending_witness_stamps(ledger_path, ts_url="https://witness.example")
```

A checkpoint signed with an ML-DSA key reaches the witness with that key. A key
at the ledger's default path (or `CAPSULE_SIGNING_KEY_PATH`) is found; for a key
set with `signing_key_path=`, pass its public keys to a retry made without a
signer: `retry_pending_witness_stamps(ledger_path, ts_url=..., keys=keys)`
(`capsule_emit.keys.load_public_keys` reads the `.pub.pem` beside the key file).

## Fail-closed: `require_witness=True`

Everything above — the default cadence, the outage backlog, the retry drain —
is deliberately **best-effort**: a `seal()`/`received()` call never blocks on
witnessing, and a witness that is down simply means the checkpoint stays
self-attested until it comes back. That is the right default for most
callers, but a profile that specifically *requires* a witness (per
JamesCarnley's `projnanda/nandatown#217` review of the acceptance shape for a
witness-required anchoring profile) needs the opposite posture: the absence
of a witness must be explicit, never silent.

`require_witness=True` (passed to `seal()` / `received()` / `_emit_capsule()`)
gives you that:

```python
from capsule_emit import seal
from capsule_emit.witness import WitnessRequiredError

try:
    capsule = seal(payload, ledger=ledger_path, require_witness=True)
except WitnessRequiredError:
    ...  # no witness confirmed this capsule -- handle explicitly, never ignore
```

Instead of the async, cadence-batched `maybe_checkpoint`, this forces an
immediate, synchronous checkpoint (like `witness.push()`) covering the
just-sealed capsule, and raises `capsule_emit.witness.WitnessRequiredError`
unless a configured witness actually confirms it — whether because
witnessing itself is disabled (`witness=False` / `CAPSULE_WITNESS=off`) or
every configured Transparency Service was unreachable or returned no
receipt. The capsule is still sealed, signed, and appended to the ledger
before this check runs (there is no rollback of an already-signed record),
but the caller never gets back a normal, ok-looking `EmitResult` for a
capsule that quietly stayed local-only.

An ML-DSA signer's checkpoints are witnessed like an Ed25519 one's: the public
key goes with the submission in `Checkpoint-Key`, which a witness needs for a
log it holds no registered key for. Checking such a checkpoint takes that key.
The `rekor` binding takes Ed25519 checkpoints only.

`EmitResult.witness_outcome` names which of four states applied — distinct
from the legacy, non-default `anchored`/`anchor_status` fields (unchanged,
kept as a compat alias — see [`docs/why-anchoring.md`](why-anchoring.md)),
which report only the old per-record anchor channel:

| `witness_outcome`            | When                                                                 |
|-------------------------------|-----------------------------------------------------------------------|
| `local_sealed`                 | Witnessing is disabled for this ledger — no witness channel at all.  |
| `checkpoint_queued`            | Default (`require_witness=False`) path: counted toward cadence, or a due checkpoint just dispatched async — outcome not yet known. |
| `witness_receipt_obtained`     | `require_witness=True` and a witness confirmed synchronously.        |
| `witness_unavailable`          | `require_witness=True` and no witness could be confirmed — paired with `WitnessRequiredError` being raised, so a caller sees the exception, not this value, in practice. |

Default behavior (`require_witness=False`, i.e. every existing caller) is
unchanged: it is exactly the best-effort path described earlier in this
document.

## Bundle — the hand-to-anyone artifact

The verification chain above (`checkpoint/emit.py`'s module docstring) is four
separate, caller-composed primitives — inclusion, checkpoint signature, TS
receipt, rollback/consistency. `capsule_emit.record_proof.record_proof()` assembles all
of them, plus the record's own receipt and the *prior* checkpoint's
consistency proof, into one standalone object for a single record — the
the shape the public API defines:

```python
from capsule_emit.record_proof import record_proof, verify_record_proof

b = record_proof("capsule-ledger", capsule_id)   # or an unambiguous >=8-char prefix
ok, errors = verify_record_proof(b)            # pure, offline, never raises
```

`verify_record_proof()` opens no ledger, so for an ML-DSA record pass the
producer's public key: `verify_record_proof(b, keys=[public_key])`.

### Anti-equivocation: verify with `record_proof()`, not `verify_input_digest()`

Named explicitly here because it was the gap in the acceptance shape
JamesCarnley's `projnanda/nandatown#217` review called out: **`verify_input_digest()`
(`capsule_emit.verify`) is a plain JCS-SHA256 digest check of one payload
against the value a capsule already claims to have sealed — it says nothing
about the log, the checkpoint, or any witness.** It cannot tell you whether
the capsule was ever entered into an append-only history, whether that
history was later rewritten, or whether a different history was shown to a
different party (equivocation). A verifier that only calls
`verify_input_digest()` and treats a match as "this capsule is authentic and
un-equivocated" is trusting exactly the weaker of the two primitives this
library ships.

**For anti-equivocation, verify with `capsule_emit.record_proof`** (`record_proof()` +
`verify_record_proof()`, above): it is the one primitive that actually chains a
record to a signed checkpoint, an inclusion proof, a witness stamp, and the
prior checkpoint's consistency proof — the full two-sided append bracket.
`verify_input_digest()` still has a legitimate, narrower job (confirming a
plaintext candidate matches a specific committed field, e.g. when handling a
`disclose()`d payload) — it is simply the wrong tool for "was this capsule
honestly logged," and a profile or verifier claiming anti-equivocation MUST
reach for `record_proof`/`verify_record_proof` instead.

**The discipline that makes any of this matter: verify against the
ORIGINALLY pinned commitment, never whichever capsule the presenter or a
local cache happens to supply.** A verifier that re-fetches "the current
capsule for this id" from a mutable cache — rather than checking the exact
capsule bytes it first pinned (by `capsule_id`, or better, by an already-held
`Bundle`/checkpoint) — has no anti-equivocation property left, no matter how
strong `verify_record_proof()`'s own checks are: a cache-overwrite between the
first pin and the later re-check silently substitutes a different capsule
underneath the verifier, and it never notices. This was the concrete bug in
the reviewed PR's patch (a cache-overwrite that let a later, different
capsule quietly stand in for the one originally pinned). Pin once, at first
sight, and verify against that pin every time after — never against
"whatever is there now."

`Bundle` carries:

- `receipt` — the record itself, as persisted.
- `inclusion_proof` — proves the receipt is a leaf under `checkpoint`'s root.
- `checkpoint` — the *covering* checkpoint (the first one whose `mmr_size`
  reaches this record), carrying whatever witness stamp(s) it collected in
  `checkpoint.witnesses`.
- `prior_checkpoint` / `consistency_proof` — the checkpoint immediately
  before `checkpoint` for this log, and the proof that `checkpoint`'s root
  genuinely extends it. This is the bracket's *lower* bound: the record
  wasn't yet in `prior_checkpoint`. Both are `None` together, and only when
  `checkpoint.prev_size == 0` — the covering checkpoint is the log's first,
  so there is no earlier checkpoint to bound against; that is the honest
  edge case, not a gap.

A record only becomes bundle-able once some checkpoint's `mmr_size` reaches
it — `record_proof()` raises `RecordProofError` for a record still awaiting its first
checkpoint (see `capsule_emit.status` for a read-only way to check that lag
first). `record_proof()` never caches anything: every call re-reads the ledger and
re-derives the MMR fresh, so a bundle can be built by a completely different
process than the one that sealed the record, at any later time, as long as
the log still retains it.

`verify_record_proof()` checks every link the two-sided append bracket depends on
— inclusion, both checkpoints' signatures (via
`checkpoint.verify_checkpoint_signature_offline`, which needs only the
checkpoint's own `key_id`, never a private key or a live `Signer` — this is
what makes bundle verification possible for a stranger at all), the
`prev_size`/`prev_root` linkage, and the consistency proof — all entirely
offline. A passing consistency check is labelled for exactly what it proves:
`"history intact between checkpoints N and M"` (anti-**rewrite**, i.e. the
history *within this bundle* wasn't reordered/truncated) — never "no fork" /
"not equivocated", since one offline bundle can never rule out a divergent
history it doesn't see; that guarantee is the witness's and multi-witness
config's job. It also checks witness-stamp authenticity
(`checkpoint.verify_witness_stamp_tristate` per `WitnessRecord`), using
only the caller's `trust_anchor` mapping of witness URL to public key. A
checkpoint-bound, structurally valid receipt with no supplied key is
`UNVERIFIED`: it proves receipt shape, not the witness's identity, and is
non-fatal by itself. Under a supplied key, a valid signature is `WITNESSED`;
a bad signature, malformed receipt, or wrong checkpoint binding is `INVALID`.
If any stamp is `INVALID` and none is `WITNESSED`, verification is fatal
(`ok=False`). When an authentic stamp exists, other invalid stamps are
reported as non-fatal notices. These checks are offline, with no built-in
trusted witness key.

`Bundle.to_dict()` / `Bundle.from_dict()` round-trip through plain JSON —
the point of "standalone": a bundle survives being written to a file and
handed to someone else's process.

### `checkpoint_cose` — the COSE_Sign1 wire form

`Bundle.checkpoint_cose` carries the covering checkpoint as a COSE_Sign1
statement over a CBOR claims map, built once at production time (in
`witness._build_and_register`, the only place the signing key is actually
available) and carried through unchanged from there on — `record_proof()` never
re-signs anything. `None` for a bundle built from a ledger predating this
field, or if the COSE serialization failed at production time (best-effort;
never blocks the JSON checkpoint path).

Where a JSON `CheckpointRecord` uses dev-ergonomic field names,
`checkpoint_cose`'s CBOR claims use the CLL I-D's own §3 spec names —
`log_size`/`commitment`/`prev_commitment`/`issued_at` instead of
`mmr_size`/`root`/`prev_root`/`timestamp`, `log_id` moved onto the signed
CWT `iss` header, `key_id` onto the COSE `kid` header. The full dev↔I-D
field-mapping table — plus the `iss`/`sub` claims (CLL -02: `sub` is the
log id, constant per log; a reader still accepts the pre-02
`<log_id>#<mmr_size>` form so stored checkpoints keep verifying) — lives in
`cll.checkpoint.cose_wire`'s module docstring (the resolution here was to
ship the mapping table, not rename
`CheckpointRecord`'s own fields). `capsule_emit.checkpoint.cose_wire` is a
deprecated alias for the same module — import `cll.checkpoint.cose_wire`
directly.

If the checkpoint has a prior, the claims ALSO carry a real MMR consistency
(extension) proof — not just the `prev_size`/`prev_commitment` fields —
because those fields alone are exactly as trustable as any other
self-reported string: `verify_checkpoint_cose_offline` independently
recomputes whether the claimed `prev_commitment` peaks actually bag up to
the claimed `commitment`, and rejects a checkpoint whose continuity is
merely asserted, not proven (same anti-REWRITE-not-anti-FORK honesty as
`verify_record_proof`'s own consistency check above).

```python
from capsule_emit.checkpoint.cose_wire import verify_checkpoint_cose_offline

b = bundle("capsule-ledger", capsule_id)
if b.checkpoint_cose is not None:
    result = verify_checkpoint_cose_offline(b.checkpoint_cose)   # no capsule-emit trust needed
    assert result.ok, result.errors
```

`verify_record_proof()` performs this same check automatically when
`checkpoint_cose` is present, cross-checking the decoded fields against
`Bundle.checkpoint` and failing the bundle if they disagree; absence is
never fatal.

## Disclose — bundle's conscious sibling

`record_proof` above is always safe — digests only, no producer decision needed.
`capsule-emit disclose` is the deliberate, recorded act of handing
**bundle plus content** to a named audience:

```bash
capsule-emit disclose capsule-ledger <id|range> --audience auditor \
  --reveal <id>:agent_input=input.json --reveal <id>:agent_output=output.json
```

```python
from capsule_emit.disclose import disclose, verify_disclosure

d = disclose(
    "capsule-ledger", capsule_id, audience="auditor",
    reveal={capsule_id: {"agent_input": payload_in, "agent_output": payload_out}},
)
ok, errors = verify_disclosure(d)   # pure, offline, never raises
```

`<id|range>` selects records three ways: a single `capsule_id` (or an
unambiguous >=8-char prefix); `id1..id2`, a contiguous range inclusive in
ledger order; or `id1,id2,...`, an explicit list. The first two always
produce the honest `"contiguous"` completeness mode; the explicit-list form
always produces `"producer-selected"`, regardless of whether the ids happen
to be contiguous, because the caller chose to enumerate rather than bound a
range — a completeness statement can never quietly overstate what was
disclosed.

`--payloads all` (the default) requires a supplied payload
(`--reveal id:field=payload.json`) for every disclosure-eligible field
(`agent_input`/`agent_output`) that has a committed digest on every
selected record, unless the field is named in `--suppress` — this is the
equivocation-honesty rule: a partial disclosure can never masquerade as a
complete one. `--payloads selected` discloses exactly the payloads
supplied, nothing implied either way. `--suppress FIELD` withholds a field
for this audience even when a payload is available, and is recorded on the
disclosure record rather than silently dropped — suppression is a per-call
choice, never a default.

**Originals from an Artifact Store.** The capsule commits only to digests,
so the originals have to come from somewhere. An application that keeps them
in an [Artifact Store](artifact-store.md) passes it as `store`, and
`disclose()` reads each selected record's bound `agent_input` and
`agent_output` originals by `capsule_id`. An application that keeps them in
its own database keeps passing `reveal`. When both are given, a field in
`reveal` wins over the store's copy:

```python
from capsule_emit.artifact.sqlite import SqliteArtifactStore

store = SqliteArtifactStore(conn, "originals", [producer_public_key])
d = disclose("capsule-ledger", f"{first}..{last}", audience="auditor", store=store)
```

A committed field the store cannot supply is reported by its state, never
dropped: `purged` or `never_retained` (the store's retention state),
`not_stored` (no record for the `capsule_id`) or `undeclared` (the record
declares no original bound to the field). `payloads="all"` refuses and names
each such field and state. `payloads="selected"` discloses what is available
and lists the rest in the signed completeness statement as
`completeness["unavailable"]` (`capsule_id -> {field: state}`); the key is
absent when nothing is unavailable, so a store-backed disclosure has the same
envelopes and completeness statement as passing the same originals through
`reveal`. Any other store error (`corrupt`, `untrusted_signer`, ...) fails the
disclosure. The ledger itself keeps no originals, whether it is `./capsule-ledger/` or a flat `ledger.jsonl`, so passing a
`LegacyLedger` as `store` is refused; see
[legacy-ledger.md](legacy-ledger.md#disclosing-originals). With a store,
`payloads="selected"` discloses every original the store holds for the
selection, plus `reveal`. The `capsule-emit disclose` command takes no store
yet: it reads originals only from `--reveal`.

**One file says who sees which fields.** Instead of `--audience` and
`--suppress`, a plain disclosure policy file names each recipient and the
fields it gets. The format, its schema and the code that builds the envelope
belong to agent-action-capsule
([`docs/disclosure-policy.md`](https://github.com/action-state-group/agent-action-capsule/blob/main/docs/disclosure-policy.md));
`disclose` reads the file and calls it, and adds no selection or check of its
own:

```json
{
  "format_version": "1",
  "recipients": {
    "auditor": { "disclose": ["agent_input", "agent_output"] },
    "customer": { "disclose": ["agent_output"] }
  }
}
```

```bash
capsule-emit disclose capsule-ledger <id> --policy policy.json --recipient customer \
  --reveal <id>:agent_output=output.json --out customer.json
```

Share `customer.json`: it is the whole disclosure (record proofs, completeness
statement and the signed disclosure record), and its `envelopes` field carries
the released originals. A range or list needs the originals the policy names for
every selected record, or the whole call is refused.

```python
d = disclose("capsule-ledger", capsule_id, policy_text=policy_json, recipient="customer", reveal=...)
```

- `--policy FILE` and `--recipient ID` go together and build that recipient's
  Disclosure Envelope for every selected record, and no other recipient's.
  A recipient id is a label you choose, not an identity: the file binds no id
  to a key or an organization. `--policy` needs an agent-action-capsule release
  after 0.19.0; on 0.19.0 or earlier it stops with one error line and writes
  nothing.
- The output is the usual disclosure (envelopes, completeness statement and
  the sealed disclosure record appended to the ledger). The recipient id is
  its `audience`; the completeness statement is `selected`, and the fields the
  policy does not give that recipient are recorded as `suppressed_fields`. The
  policy file itself is not recorded.
- The policy is the allowlist, so `--policy` is refused with `--audience`,
  `--payloads` and `--suppress` (usage error, exit 2), and `--policy` and
  `--recipient` may each be given only once. `--reveal` (or `store`, from
  Python) supplies the originals. An original for a field the policy does not
  name is never digest-checked by the policy builder and never enters the
  envelope or the record, so a `--reveal` payload that fails its digest for a
  withheld field does not refuse; a `--reveal` file that is missing or is not
  JSON still does, and an Artifact Store `store` still verifies the whole record
  it returns, so a bad stored original of a withheld field also refuses.
- An unknown, empty or repeated recipient, a malformed policy, a field the
  policy names that no original was supplied for, or a payload that does not
  match its committed digest fails with agent-action-capsule's code as the
  first word (`policy_unknown_recipient`, `policy_recipient_required`,
  `policy_malformed`, `policy_member_not_in_record`,
  `disclosure_ineligible_field`, `disclosure_no_committed_digest`,
  `disclosure_mismatch`), for example
  `disclose: policy_unknown_recipient: auditor2`. Nothing is written to
  `--out` or stdout and no disclosure record is appended; the check runs on
  every selected record before anything is sealed.

A selection that names no record (such as `,`) is refused and appends
nothing. `disclose` never deletes the `--out` file: if recording or writing
fails after it was created, the message says it is incomplete. An append can
fail after its record has landed; the message gives the command that shows
whether it did, and running `disclose` again then records the disclosure a
second time. The disclosure record is appended before `--out` is written, because
the record is the act and the file is a copy of it: if the write fails,
`disclose` exits 1 and says which record the ledger already holds. `--out`
never overwrites: a path that already exists is refused before anything is
recorded, so the ledger cannot be written over under any of its names. A pipe,
or `/dev/stdout` when it is a pipe or a terminal, receives the disclosure alone
(the summary goes to stderr); to redirect into a file, use `--json` without
`--out`.

**The act seals its own receipt.** `disclose()` builds one
`capsule_emit.disclosure.build_disclosure_envelope` per selected record
(the existing single-capsule payload primitive — see `disclosure.py`), then
appends a **disclosure record** — who disclosed what range to which
audience, when — to the SAME ledger, signed with the same producer
`Signer` `seal()` uses (`kind: "disclosure_record"`,
`capsule_emit.ledger.DISCLOSURE_RECORD_KIND`, declaring `canonicalization_id: "jcs"`). It becomes an MMR leaf like
any other entry the next time a checkpoint covers it: disclosures are
receipts too, and the audit trail of showing evidence is part of the
history. It is excluded from `read_ledger()` (and therefore `ledger
view`/`show`/`verify`) and from `record_proof()`'s own record resolution — it is
the log's bookkeeping, never a bundle target itself.

**Viewing is not disclosing.** Reading your own ledger — `ledger show`,
`status` — mints no receipt; only a `disclose()` call, when content is
about to cross a boundary to another party, does.

`Disclosure.to_dict()` / `Disclosure.from_dict()` round-trip through plain
JSON, same as `Bundle`. `verify_disclosure()` checks the disclosure
record's own signature, that it agrees with the `Disclosure` object, every
bundle it carries, and — for every disclosed payload field — that it
recomputes to the digest committed on that record's receipt: a tampered
payload names itself the same way a tampered bundle does.

## Registration is opt-in, always — for direct/manual use of this API

`CheckpointConfig.ts_urls` defaults to an **empty list** — nothing is
registered anywhere until you set one. (This is the manual API described in
this section; `capsule_emit.core._emit_capsule()`'s own default path above does not
use `CheckpointConfig` — it resolves its endpoint the same way the anchor
does, via `witness_url=` / `CAPSULE_WITNESS_URL`, with no default.) A free
public witness runs at `witness.agentactioncapsule.org` (a separate, live
witness service serving `POST /checkpoints`); a generated config shows it
**commented out**
(`emit.EXAMPLE_CONFIG_TOML`), so opting in is an explicit uncomment. Any
conforming SCITT Transparency Service can be substituted — nothing here is
tied to one operator.

```python
from capsule_emit.checkpoint import CheckpointConfig, due_for_checkpoint, lag_exceeded

cfg = CheckpointConfig(cadence_entries=100, cadence_seconds=900, max_lag_entries=200)
# cfg.ts_urls == [] until you set it — e.g. cfg.ts_urls = ["https://witness.agentactioncapsule.org"]

due_for_checkpoint(cfg, entries_since_last=3, seconds_since_last=920)  # True: age leg
due_for_checkpoint(cfg, entries_since_last=0, seconds_since_last=920)  # False: no unwitnessed work
```

Cadence and scheduling are yours: `due_for_checkpoint`/`lag_exceeded` are
pure helpers over your own counter — this package never runs a timer or a
cron of its own (no timing-jitter, no scheduling as a service).
`due_for_checkpoint` takes an optional `seconds_since_last` for the age leg
("100 entries or 15 minutes, whichever first") — pass the time since the
*first* unwitnessed entry, not since your last poll. Omitting it (or passing
`entries_since_last=0`) falls back to the entry-count leg alone: the age leg
never fires when there's no unwitnessed work, matching the default sealing
wiring's idle-silence guarantee above.

## Minimal example

```python
from capsule_emit.checkpoint import MmrLedger, emit_checkpoint

class MySigner:
    def __init__(self, key_id, secret):
        self.key_id = key_id
        self._secret = secret
    def sign(self, digest_hex: str) -> str:
        import hashlib, hmac
        return hmac.new(self._secret, digest_hex.encode(), hashlib.sha256).hexdigest()

mmr = MmrLedger(my_log)          # my_log: your own append-only capsule log
mmr.sync()                        # or append() through mmr directly
cp = emit_checkpoint(mmr, MySigner("node-a", b"..."), log_id="my-log")
# cp.root, cp.mmr_size, cp.signature -- ready to store or register.
```

## Provenance

Ported from `capsule-ledger`'s `capsule_ledger/mmr/{core,index,store}.py`
per a 2026-08-21 decision: the CLL core is substrate a counterparty needs
in order to verify a log, so it lives in the neutral producer library rather
than forked per consumer. `capsule-ledger` consumes this package through its
public interface — see its own docs for the ledger-specific wiring.
