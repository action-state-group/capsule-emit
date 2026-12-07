# Local seal and verify server

`seal_server.py` is a small HTTP server over `capsule-emit`, for an agent or
program that records what it does by calling an endpoint instead of importing
the library.

| Endpoint | What it does |
|---|---|
| `POST /seal` | seals one record and appends it to the local ledger |
| `GET /verify?id=` | checks one record in the ledger, found by its id or the first 8 or more characters of it (the first match) |
| `GET /ledger?limit=` | lists recent records |
| `GET /health` | says the server is up |

## Start it

You need a copy of `seal_server.py` (from a checkout of this repository, or the
one file) and the packages it imports:

```bash
pip install capsule-emit fastapi uvicorn
python /path/to/capsule-evidence/examples/seal-server/seal_server.py
```

The server listens on `http://127.0.0.1:8042`. The default ledger,
`capsule-ledger/`, and its signing key, `capsule-ledger.signing_key.pem`, are
created in the directory you start it from, so start it from the same one each
time or set `CAPSULE_LEDGER`.

| Variable | Default | Purpose |
|---|---|---|
| `CAPSULE_LEDGER` | `capsule-ledger` | the ledger: a ledger store directory, or an existing flat ledger file |
| `CAPSULE_SEAL_PORT` | `8042` | the port |
| `CAPSULE_SEAL_HOST` | `127.0.0.1` | the address to listen on |
| `CAPSULE_WITNESS_URL` | unset | a witness for digest-only checkpoints of the ledger (see [checkpoints](../../docs/checkpoint.md)) |
| `CAPSULE_WITNESS` | unset | `off` turns all egress off |

The server has no authentication, and a request can name the ledger path. Keep
it on loopback unless every host that can reach it is trusted.

## Record and verify

Seal when the agent dispatches an action, again when the outcome is known, and
when it refuses to act:

| Moment | `verdict` | `effect_status` | Also send |
|---|---|---|---|
| dispatched | `executed` (default) | `dispatched` (default) | |
| outcome confirmed | `executed` (default) | `confirmed` | `confirms`: the dispatch record's `capsule_id` |
| refused | `blocked` | `planned` | |

Dispatch, and keep the id the response gives (the commands use `jq`):

```bash
MAY=$(curl -s -X POST http://localhost:8042/seal -H "Content-Type: application/json" \
  -d '{"action":"pay_invoice","operator":"acme-corp","developer":"billing-agent@v1",
       "input":{"invoice_id":"INV-001","amount":4200}}' | jq -r .capsule_id)
```

The response is:

```json
{"capsule_id":"a429318f52527520e65df1a8b706e6a2bffb7f9013c70b0011df2bb41ef3f238","anchored":false,"anchor_status":"skipped"}
```

Record the outcome, with what you observed as `output`, naming that id:

```bash
DID=$(curl -s -X POST http://localhost:8042/seal -H "Content-Type: application/json" \
  -d '{"action":"pay_invoice","operator":"acme-corp","developer":"billing-agent@v1",
       "output":{"payment_ref":"PAY-9182"},"effect_status":"confirmed",
       "confirms":"'"$MAY"'"}' | jq -r .capsule_id)
```

Record a refusal:

```bash
REFUSAL=$(curl -s -X POST http://localhost:8042/seal -H "Content-Type: application/json" \
  -d '{"action":"pay_invoice","operator":"acme-corp","developer":"billing-agent@v1",
       "input":{"invoice_id":"INV-002","amount":99000},
       "verdict":"blocked","effect_status":"planned"}' | jq -r .capsule_id)
```

Verify them:

```bash
for id in "$MAY" "$DID" "$REFUSAL"; do curl -s "http://localhost:8042/verify?id=$id"; echo; done
```

Each line reads like this (your ids will differ):

```json
{"ok":true,"capsule_id":"a429318f52527520e65df1a8b706e6a2bffb7f9013c70b0011df2bb41ef3f238","action":"pay_invoice","verdict":"executed","findings":[]}
```

`ok: false` means the record failed a check, and `findings` says why.
`ok: true` means the record is well formed and matches its id; it does not
check the signature or the record's place in the ledger.
`anchored` and `anchor_status` describe an older, opt-in channel and read
`false` and `skipped` by default.

## Request fields

Only `action` is required.

| Field | Meaning |
|---|---|
| `action` | short stable action name; becomes `effect.type` |
| `operator`, `developer` | the organization, and the agent's name and version |
| `input`, `output` | any JSON; the record commits only a SHA-256 digest of each. Floating-point numbers are refused: send amounts as integers or decimal strings |
| `verdict`, `effect_status`, `confirms` | see the table above |
| `ledger` | a ledger path other than the server's |
| `reveal` | `true` echoes `input` and `output` in the response, to hand to someone who will check them against the digests; a `null` value has no digest |

## Without the server

A Python agent can call `capsule_emit.seal()` directly; see the
[repository README](../../README.md).
