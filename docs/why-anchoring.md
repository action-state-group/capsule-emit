# Why anchoring makes it trustworthy

The capsule is tamper-evident on its own. So why bother writing its digest to a
public log? Because **tamper-evidence and trust are different things**, and the gap
between them is the entire reason this project exists.

## A record you keep is only as good as you are

Say you seal every action into a perfect, hash-chained ledger that you hold. It's
tamper-evident — change a byte and verification fails. Is that *proof* to a
counterparty, an auditor, or a regulator?

No. A record you keep has three holes that tamper-evidence can't close:

1. **False from the start.** Tamper-evidence proves you didn't change an entry *after*
   sealing — not that the entry was ever true. You can cryptographically seal a lie.
2. **Cherry-picked.** You decide which entries to show. A perfect ledger you disclose
   selectively still lets you hide the inconvenient action.
3. **Built after the fact.** Nothing in a file you control proves *when* it existed —
   you could assemble a clean, consistent ledger *after* a dispute starts.

All three survive a tamper-evident log, because they're not about tampering — they're
about the fact that **the party who kept the record is not a disinterested witness.**
This is the precise sense in which *"your logs are your own word."*

## What witnessing adds

Anchoring — submitting the capsule's **digest** to a **shared, append-only
transparency log**, one that no single party owns — is one way to start closing
the gap. In return you get an [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162)
**inclusion-proof receipt** for that one capsule: the record is now checkable by
a party who trusts neither you nor your runtime.

- **Existed at time T.** The receipt proves this exact capsule was logged at that
  time — so it can't have been built after the fact (hole 3 closed).
- **Omission becomes detectable, for this capsule.** Because the log is
  append-only and shared, you can't quietly drop this entry without it showing.
- **Checkable without trusting you.** Anyone can verify a capsule against the log
  offline — they trust the *log*, not you.

That's the leap from *tamper-evident* (you didn't edit it) to *independently
verifiable* (someone who distrusts you can confirm it) — but a single inclusion
receipt only speaks for the one capsule it covers, and a single log, even a
shared one, can still show two different views to two different readers. Fully
closing that gap is what a **witness** does: `capsule-emit`'s own checkpoint
stream (on by default since 0.5.0, see [`docs/checkpoint.md`](checkpoint.md))
vouches for the *whole stream* — not just one capsule — at *single-witness*
strength, once it registers (next section).

## Be precise about what it proves (and doesn't)

Anchoring proves **existence, integrity, and time** — *that this exact record was
sealed and logged when it says.* It does **not** make the recorded claim *true*, and
by itself it does **not** rule out the log showing different histories to different
parties. A capsule that says "the payment settled" is still your runtime's word that
it settled. The honest ladder is `self-attested` → `witnessed` →
`countersigned`:

- **Self-attested (a record you keep):** tamper-evident, but trust-the-keeper.
  A bare per-capsule anchor receipt (digest in a shared log, existed-at-T,
  omission-resistant *for that one capsule*) is a real step up in
  checkability, but on its own it doesn't yet reach the next rung — see "In
  practice" below for where `capsule-emit`'s legacy per-capsule anchor
  channel sits (an explicit, non-default opt-in as of 0.5.0: `anchor=True` or
  `CAPSULE_ANCHOR=legacy-on`).
- **Witnessed:** a Transparency Service has registered a signed *checkpoint*
  over your whole stream. The checkpoint commits to the records under it and
  their order, so a record deleted or moved afterwards no longer matches it
  ([which check shows that](#which-check-catches-a-deleted-or-reordered-record)).
  `capsule-emit`'s default checkpoint
  ([`docs/checkpoint.md`](checkpoint.md), on since 0.5.0) reaches this tier
  once it registers. It's a real upgrade over self-attested, but a witness
  never vouches that a record's *content* is true, and what it does vouch for
  depends on its receipt: that the checkpoint existed at a time, or also that
  it is consistent with the one the witness saw before
  ([evidence classes](THREAT-MODEL.md#3-assurance-by-evidence-class)).
  A single witness can still show a different view to a different party.
  **Multi-witness** helps when readers require the same independently-operated
  witnesses, each checking that a new checkpoint is consistent with the last one
  it saw: showing two readers different histories then takes collusion among
  those witnesses. A witness operated by *you*, or by a party closely related to
  you, buys less than one with no relationship to you at all
  (self < peer < independent).
- **Countersigned:** a further rung on this SAME ladder, not a separate
  axis — a named party (e.g. the bank, for a settlement) recomputes checks
  over the record and signs. Independence is recomputed from the signer's
  key, never taken as a trusted label, and only a distinct signer the
  verifier resolves earns **countersigned**. Two findings are annotations,
  not rungs, and add nothing: a signer countersigning its own material
  resolves as **self-countersigned**, no matter what it claims, and a
  countersignature from a different key the verifier can't resolve to a
  known signer reads **unresolved-signer**. Either leaves the grade where
  witnessing put it (a self-countersigned record with no witness receipt is
  self-attested); agent-action-capsule PR #187 (pending) proposes that
  mapping for an Evidence Result. Compounds with witnessing, never
  substitutes for it.
  `capsule-emit` does not itself resolve countersignatures today — a
  confirmation capsule that [chains](concepts.md) to the action
  (`seal(..., confirms=earlier_id)`) is a different, producer-side mechanism,
  not a countersignature.

The default checkpoint stream moves your *stream* to the witnessed rung; the
legacy per-capsule anchor channel, even opted back in, only ever reaches a
narrower, per-capsule slice of that same rung. Don't claim the countersigned
rung for free.

## Which check catches a deleted or reordered record

**Checking records one at a time does not.** `capsule-emit verify --store`
checks each record it finds, including that a parent it names is there. It does
not compare the ledger with a checkpoint, so a ledger with a record deleted, or
two swapped, can still pass. A proof of a single record
(`capsule-emit bundle --record`, `record_proof()`) shows that record's place in
the log and says nothing about the others.

**A signed checkpoint can**, because it fixes the entries it covers and their
order. It shows a deletion or a move only among those entries, and only to a
reader who trusts that checkpoint independently of the producer: one the reader
kept earlier, or one held by a witness that checks each new checkpoint against
the one before. Records after the last checkpoint are not covered. A witness that
only records that a checkpoint existed at a time does not make that comparison.

This command rebuilds the log from the ledger, and refuses if it does not match
the checkpoint it uses:

```bash
capsule-emit bundle ./capsule-ledger --all --out all.json
```

Its success does not show that nothing was deleted. The producer holds the
signing key and can sign a new checkpoint over what is left. And if the ledger
has become shorter than its newest checkpoint covers, `bundle` falls back to an
older one. `capsule-emit` does not compare either result with a checkpoint you
kept.

Someone without the ledger runs `capsule-emit verify --bundle all.json`. Only the
line `The records are one unbroken stretch of the log under the signed
checkpoint` shows that nothing is missing between the records in the file. When
`bundle` prints `no range`, the file shows that each record is in the log, not
that none is missing between them.

## Disclosing a record needs a checkpoint

`capsule-emit disclose` refuses a record that no checkpoint covers yet. To cover
it, set `CAPSULE_WITNESS_URL` to a witness (and unset `CAPSULE_WITNESS` if it is
`off` or `stub`), call `capsule_emit.push()` with the ledger, and run `disclose`
again. A database ledger also needs `CAPSULE_SIGNING_KEY_PATH` set to its signing
key, and sends to a witness only if `CAPSULE_WITNESS_DIRECTORY` names a
`witnesses.json` holding that witness's key.

To try this with no witness, set `CAPSULE_WITNESS=stub` instead. No witness is
contacted, and the disclosure is self-attested. The
[stub](checkpoint.md#test--dev--the-stub-witness) is for testing and proves
nothing to another party, so a disclosure never carries its stamp.
`CAPSULE_ENV=production` refuses to run with it. A record the stub checkpoint
covers stays on it, so it stays self-attested even after you add a witness.

## What actually leaves your machine

**Only a SHA-256 digest** — the `capsule_id`. Your vendors, amounts, operator,
prompts, and outputs never go to the log. The log learns that *some* record with
*that* fingerprint existed; it learns nothing about its contents. (Verification later
re-hashes your held capsule and checks the fingerprint against the log.)

## Why a *shared* log, not your own

A transparency log **you** run isn't proof to an outsider — it has the same
"trust-the-keeper" problem as your ledger. A **shared** log — one you don't
control — lets a counterparty check your capsule without trusting *you*; it
does not, by itself, mean nobody has to trust the log's *operator* (that's the
per-capsule-receipt-vs-witnessed-stream distinction above). `capsule-emit`
witnesses only to a witness you name (`witness_url=` or `CAPSULE_WITNESS_URL`);
there is no default. A public one is `witness.agentactioncapsule.org` (a
separate, live witness service, `POST /checkpoints`), a single-operator log;
you can use it, self-host or repoint, but either way the trust property only
holds when the log is one the *verifier* also trusts.

## In practice

**As of 0.5.0, this per-capsule anchor channel is OFF by default** — the
checkpoint/witness stream (see [`docs/checkpoint.md`](checkpoint.md)) is the
only default egress path. Older guides showing `anchor=True` per seal
describe the pre-0.5.0 surface. The channel still exists, as an explicit,
non-default opt-in kept as a rollback path:

- **Opt-in only** — pass `seal(..., anchor=True)`, or set
  `CAPSULE_ANCHOR=legacy-on` process-wide. Async and non-blocking either way
  — the call doesn't wait on the network.
- **Digest-only**, so it's safe for sensitive payloads.
- **Off by default / explicitly off** — leave `anchor` unset (the default),
  or pass `anchor=False`.
- **Repointable** — `AAC_ANCHOR_URL=…` or `seal(..., anchor_url=…)`; the open-source
  log service is [`capsule-anchor`](https://github.com/action-state-group/capsule-anchor).

---

*Next: [the public log, explained](the-public-log-explained.md) (Merkle proofs, what's
visible, what you can share) · [concepts](concepts.md) · [anatomy](anatomy.md) · or
verify it yourself in [going deeper](going-deeper.md).*
