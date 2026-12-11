# Dapr Agents Capsule Demo

A runnable example: a Dapr Agents tool call, a scripted approver's rejection of the payment it
leads to, and the agent's scripted escalation of that payment, each sealed into a verifiable Agent
Action Capsule and anchored to a public transparency log. The approval and the escalation are
simulated by the script (no person is asked and no manager is notified); the log registers the
digests of these capsules.

```
examples/dapr-agents-capsule/
├── demo.py             # standalone run: anchors live, verifies offline, prints a summary
├── run-transcript.md   # a recorded, live-anchored run (an earlier script; see its header)
└── README.md           # this file
```

## Run it

```bash
pip install "capsule-emit[dev,dapr-agents]"
python examples/dapr-agents-capsule/demo.py
```

The run needs network access to `https://anchor.agentactioncapsule.org` (set `AAC_ANCHOR_URL` to
use another anchor). It seals three capsules into a temporary ledger, anchors each synchronously,
verifies each offline (`agent_action_capsule.verify()` and `scitt_cose.verify_receipt()`), and
prints a summary of one line per capsule, ending with
`All checks PASS. Chain: fyi -> decide(BLOCKED) -> fyi (escalation).`

## What gets recorded

1. `fyi`, the tool call `check_invoice`, from `@emitter.tool()`: verdict `executed`.
2. `decide`, the scripted rejection of `approve_payment` by the approver `bob@acme.com`, from `emitter.record_hitl(...,
   decision="reject")`: verdict `blocked`, effect status `planned` (the payment was gated and never
   dispatched), chained to capsule 1 with `chain.parent_capsule_id`.
3. `fyi`, the escalation of the blocked payment to a manager, from `emitter.emit_capsule(...,
   verdict="escalated")`: it supersedes capsule 2 (`chain.relation="supersedes"`), carries its
   `action_id`, and seals no effect of its own. The payment is blocked, then escalated, and still
   open with the manager.

Only SHA-256 digests of each tool call's input and output are committed; the raw values never leave
the process.

## Keep the evidence

The demo's ledger is a temporary directory that is removed when the script exits, and the run prints
no verify link. To keep what a run produced, set `DAPR_DEMO_DUMP` to a path: the script writes every
record there as JSON (capsule, leaf index, tree size, root hash, audit path and receipt). To seal
into a ledger you keep, edit a copy of the script: in `run_demo()`, replace the temporary-directory
`ledger` path (the one passed to `DaprAgentsCapsuleEmitter` and read back for verification) with a
directory you keep. Then build a link from it:

```bash
capsule-emit evidence --ledger <your ledger directory> \
    --base-url https://verify.agentactioncapsule.org
```

`capsule-emit evidence` runs `agent_action_capsule.verify()` on every capsule locally first, and
refuses to produce a link if any capsule fails verification. Built from a ledger alone, the bundle
carries no log proof; `capsule-emit bundle` builds one proven under the log's signed checkpoint, and
`capsule-emit permalink --bundle FILE` links it.

`run-transcript.md` is a recorded run of an earlier version of this script (its third capsule is a
separate action); its header says what differs.

## Verify a capsule against the public log

```bash
curl -s https://anchor.agentactioncapsule.org/v1/inclusion/<capsule_id>
```

returns the leaf index, tree size, root hash, and a COSE receipt proving inclusion in the
append-only Merkle tree. The receipt is signed by the log's key, so it verifies offline against the
log's published key (`/.well-known/did.json`), as `demo.py` does with `scitt_cose.verify_receipt()`;
you still trust that key.
