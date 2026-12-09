# Five minutes: RECORD, ASK, VERIFY, SHOW

One order between two companies' agents, all four verbs, one command. It ends
on a local HTML page.

1. **RECORD.** A buyer agent and a seller agent each seal their half of order
   `order-1001`, each under its own Ed25519 key. Each keeps the other's signed
   half in its own log (bilateral attestation).
2. **ASK.** An auditor sends one Evidence Request
   ([draft-mih-agent-evidence-request](https://datatracker.ietf.org/doc/draft-mih-agent-evidence-request/))
   to the buyer, the seller and the carrier, and gets the three answers: a
   bundle it can verify, a signed refusal, and a recorded absence.
3. **VERIFY.** Offline, trusting no sender, only the public key it holds for
   each party: the buyer's bundle is VALID, and the seller's refusal is a
   valid signed refusal, an answer rather than a failure. Exit code 0.
4. **SHOW.** One local HTML file, with no network and no external assets: both
   halves side by side, the refusal, and every check that was run. Its path is
   the last line printed.

## Run it

On a machine with Python 3.9 or later:

```bash
python3 -m venv five-minute && . five-minute/bin/activate
pip install capsule-emit
curl -fsSO https://raw.githubusercontent.com/action-state-group/capsule-evidence/main/examples/five_minute/run.py
python run.py
```

From a clone of this repository, `pip install capsule-emit` then
`python examples/five_minute/run.py` does the same.

Expected output (ids, keys and the path differ on every run):

```text
RECORD  buyer and seller each seal their half of order-1001, each under its own Ed25519 key
  buyer   place_order   0cf4b4458fc4…  key 3a32998d36ee…
  seller  accept_order  fe7a3f70424f…  key c5ae83640059…  cites the buyer's half
  each keeps the other's signed half in its own log (bilateral attestation)

ASK     the auditor sends one Evidence Request (correlation order-1001) to each party
  buyer   -> a bundle
  seller  -> a signed refusal
  carrier -> nothing before the window closed

VERIFY  offline, trusting no sender
  buyer   VALID             2 records, both halves: ids, signatures, checkpoint and log proofs all pass
                            signed by the buyer key, in answer to this request
  seller  SIGNED REFUSAL    not_authorized, signed by the seller key: an answer, not a failure
  carrier RECORDED ABSENCE  nothing arrived; the auditor seals its own record of that

SHOW    both halves, the refusal and what was checked, in one local page:
  /tmp/five-minute-k2j8x1/five-minute.html
```

## Change one byte

```bash
python run.py --tamper
```

One byte of the buyer's bundle changes on the way to the auditor. The buyer's
answer is then INVALID: the bundle no longer hashes to the digest the buyer
signed, and the records in it no longer match their own ids. The command exits
with status 1. The seller's refusal and the recorded absence are unaffected.

```text
VERIFY  offline, trusting no sender
  buyer   INVALID           envelope: artifact does not hash to its signed digest
                            bundle: At least one record does not match its own id.
                            …
```

## What it uses

Only published packages: `capsule-emit` seals the records and keeps each
party's log; `agent-action-capsule` provides the Evidence Request (request,
answer, signed refusal, recorded absence), the Evidence Bundle and its
verifier; `checkpointed-local-log` provides the log and its signed checkpoint.

No witness is configured (`CAPSULE_WITNESS=stub` is set inside the script), so
nothing leaves the machine and no witness receipt is checked: each log's
checkpoint is signed by that party's own key. Name a witness with
`CAPSULE_WITNESS_URL` to have checkpoints registered with one.

Records are signed and digest-committed. The order's contents travel in the
bundle as disclosures, and the verifier checks each against the digest its
record commits to.

`--out DIR` writes the logs, keys and page into `DIR` instead of a new
temporary directory. `test_run.py` is the check CI runs (`examples.sh
five-minute`).
