# Chaining — within one agent, and across agents

A single capsule records one action. **Chaining** links capsules into a verifiable
*trail* within one stream. This is where the may/did distinction becomes a sequence.
A capsule from another stream (another agent, organization or ledger) is cited in
`references[]` instead — see below.

## How the link works

Every capsule is identified by its **`capsule_id`** — the SHA-256 of its canonical
content (a *content address*). A capsule links to a prior one by putting that id in
**`chain.parent_capsule_id`**, with a **`relation`**:

```jsonc
"chain": { "parent_capsule_id": "4650e8f9…16f03", "relation": "confirms" }
```

Because the link is a content address, it is **global and position-independent**: it
points at a capsule by *what it is*, not by where it sits or who holds it. Everything
below follows from that one fact.

## Within one agent — the trail

You build a trail by pointing each new capsule at its parent with `confirms=`:

```python
from capsule_emit import seal

# the agent attempts the action
attempt = seal({"po_id": "PO-7781"}, action="write_po", operator="acme-co", developer="po-agent@v1",
               effect={"type": "write_po", "status": "dispatched"})

# later, your system confirms it landed — chained to the attempt
done = seal({"po_id": "PO-7781"}, action="write_po", operator="acme-co", developer="po-agent@v1",
            verdict="confirmed",
            effect={"type": "write_po", "status": "confirmed"},
            confirms=attempt.capsule_id)        # ← chain.parent_capsule_id
```

That turns *approved → executed → confirmed* (and human-in-the-loop approval) into one
verifiable sequence in your ledger. (See [tutorial 2](tutorials/02-confirming-and-chaining.md).)

## Across agents — `references[]`

`chain` names only a capsule from your own stream: the ledger you seal into. A
capsule another agent sealed into its own ledger is not your parent, and `chain`
has no way to say otherwise. You cite it in **`references[]`**, a list of digest
references to records outside your stream (draft-05, *Cross-record references*).

`confirms=` picks the right one for you. If the ledger you seal into already holds
the target, the link goes in `chain`, as above. Any other target goes in
`references[]`, including a capsule of yours in another ledger (a rotated or
per-session one): seal into the ledger that holds the parent to keep `chain`.

```python
# the buyer's agent sealed `order` into the buyer's ledger and sent you its capsule
ack = seal({"po_id": "PO-7781"}, action="accept_po", operator="supplier-co",
           developer="intake-agent@v2", ledger="supplier-ledger",
           confirms=order_capsule_id)         # not in supplier-ledger
```

```jsonc
"references": [
  { "type": "agent-action-capsule", "digest_alg": "SHA-256",
    "digest": "4650e8f9…16f03", "citation_purpose": "responds_to" }
]
```

- The capsule has no `chain`, and `relation=` is not written: a relation describes
  a step within one stream, and you can't confirm, supersede or close another
  producer's record from yours.
- `citation_purpose` is `responds_to`: this capsule answers the cited one. For
  another purpose (`acted_on`, `counterparty_half`, …), pass the entry yourself with
  `references=`; `confirms=` doesn't add a second entry for a digest you already cite.
- The citation is part of the capsule's content, so its `capsule_id` and signature
  cover it, the same as a `chain` link.

To check a citation you need the cited capsule: recompute its `capsule_id` and
compare it with the entry's `digest`.

> For a same-stream target, `confirms=` writes `relation: "confirms"`; `relation=` picks another of the five
> registered values (`follows`, `confirms`, `supersedes`, `epoch_opens`,
> `duplicates`), and capsule-emit refuses any other. New values are registered
> first ([registry-extensible](going-deeper.md)), then written.

## Approvals close a blocked action: `supersedes`

`capsule_emit.approval.seal_approval` seals a human approval (or denial)
chained to the blocked capsule it decides, with `relation: "supersedes"`. That
is the registered terminal relation: the decision closes the blocked capsule's
open state, whether it approves or denies.

A `supersedes` over a blocked, deferred, escalated or `expired` capsule is
bound to that capsule's action (agent-action-capsule spec -06, section 5.4.4,
deferral binding rule). `seal_approval` therefore carries the parent's full
`action_id`, and an approval carries the `effect.type` and
`effect.request_digest` (when it has one) of the farthest Effect Record up the
parent's `supersedes` path (the original request), so an escalation or expiry in
between cannot change what was asked. It finds the parent and each ancestor by
recomputing their `capsule_id`, not by a carried id; if the parent does not
resolve, or an approval's path reaches a capsule that is missing or does not
recompute, it raises `ValueError` and seals nothing. A denial carries no effect,
so it needs only the parent to resolve. No agent-action-capsule release through
0.19.0 checks the deferral binding or accepts a planned Effect Record that
carries `request_digest`; the dispatched effect an approval writes with the
digest is accepted on 0.16.0 and later.

`list_pending` applies the same rule: a `supersedes` closes its parent only when
it meets the binding, so one with another `action_id`, or an executed closure
with a different effect type or digest, leaves the item pending. It also lists
an `escalated` (or other open-item) capsule that no valid closure supersedes,
even with no effect. Any other relation (a `confirms`, say) leaves an item
pending. A parent with no verdict class, such as a `hold.reserve`, is not bound
and is closed as before. A `supersedes` that an earlier release sealed with a
fresh `action_id` no longer closes its blocked capsule here, because a verifier
that checks the rule does not count it; sealing again with `seal_approval`
closes it.

**Deployed legacy alias: `resolves`.** Releases before this one wrote
`relation: "resolves"` on approval capsules, with the same terminal meaning as
`supersedes`. It is NOT a registered relation value: `supersedes` is the
registered form, and `resolves` is a deployed legacy alias that nothing writes
any more. The binding rule is defined for `supersedes`, so `list_pending` still
lets a `resolves` record already in a ledger close its pending item, unchecked,
as before. A verifier that meets `resolves` handles it like any unregistered
value: an informational finding, never a rejection.

## Unregistered tokens in older records

Earlier releases and examples wrote some unregistered relation tokens. They are
read as the registered value each meant, and nothing writes them any more
(`capsule_emit.relations.LEGACY_RELATION_ALIASES`):

| Token | Read as | Where it came from |
|---|---|---|
| `sequence` | `follows` | the goose example; the registry's own documented alias |
| `resolves` | `supersedes` | `seal_approval` (see above) |
| `escalates` | `supersedes` | the goose example's escalation |
| `adjudicates` | `confirms` | `seal_adjudication`; `adjudication.is_adjudication` also recognises an adjudication by its `compute_attestation.adjudication` block |
| `assesses` | `confirms` | advertised for judge verdicts in the `seal()` docstring |

A verifier that meets one handles it like any unregistered value: an
informational finding, never a rejection.

## An agent has *many* chains — the ledger is a DAG, not a line

Don't picture "the agent's chain." Picture the **ledger as a forest**:

- A capsule has **at most one parent** (`chain.parent_capsule_id`), but **many capsules
  can point at the same parent** (fan-out — several confirmations or supersessions of one
  action), and a capsule can be the parent of many.
- **Most capsules are standalone** (no chain) — a lone action with no follow-up.
- So each consequential action grows its *own* chain (`approved → executed → confirmed`),
  and the ledger is the whole collection — a **directed acyclic graph**.
- It **can't cycle**: a parent's id exists before its child is sealed, so no capsule can
  ever be its own ancestor.
- Distance doesn't matter — a capsule can chain to the *immediately* prior capsule or one
  far earlier; it's the same operation, since it's an id, not a position.

## Verifying a chain

To check a link, you need **both** capsules (or at least the parent's id and bytes).
`agent-action-capsule verify --store` over a ledger checks each capsule's own seal **and**
the chain links it can see:

```bash
agent-action-capsule verify --store ./capsule-ledger
```

The verifier recomputes each `capsule_id` and confirms a child's `parent_capsule_id`
matches the parent's recomputed id. Tamper with either capsule and the link breaks — the
chain is exactly as trustworthy as the content-addressing underneath it.

## Why cross-agent chaining works at all

It works **because the capsule is a neutral open format**, not a vendor's internal record.
Emitter B can cite emitter A's capsule because both produce the *same* standard
capsule, the `capsule_id` is computed the *same* way everywhere, and any verifier can
check the citation from the bytes. A format owned by one vendor couldn't do this across an
org boundary; an open, content-addressed one can. (More: [going deeper](going-deeper.md).)

---

*Related: [concepts](concepts.md) (the `Chain` word) · [anatomy](anatomy.md) (the `chain`
field) · [tutorial 2](tutorials/02-confirming-and-chaining.md) (hands-on).*
