---
name: capsule-seal
description: Record consequential actions as Agent Action Capsules through a local seal server, and verify them. Seal at dispatch, seal again when the outcome is known, and seal a refusal.
---

# capsule-seal

Record what you do with the seal server at `${CAPSULE_SEAL_URL:-http://localhost:8042}`.
Record consequential actions only (something that changes the world outside this
conversation), not reasoning steps or reads.

Do not claim a record you do not have a `capsule_id` for. If the server refuses
a request or cannot be reached, say that no record was made. If a request was
sent and no response came back, say you cannot tell whether it was recorded,
and do not send it again on your own: `GET /ledger` cannot tell two requests
for the same action apart.

## When

1. Before you dispatch an action, seal it and keep the returned `capsule_id`.
2. When the outcome is confirmed, seal again with `"effect_status": "confirmed"`,
   `"confirms": "<the id from step 1>"`, and what you observed (a receipt, a
   status) as `"output"`.
3. When you decide not to act, seal with `"verdict": "blocked"` and
   `"effect_status": "planned"`.

## Seal

```bash
URL="${CAPSULE_SEAL_URL:-http://localhost:8042}"
curl -s -X POST "$URL/seal" -H "Content-Type: application/json" \
  -d '{"action":"send_order","operator":"<organization>","developer":"<agent>@<version>",
       "input":{"order_id":"ORD-1","total":150}}'
```

The response holds `capsule_id`. Only digests of `input` and `output` are
recorded. Floating-point numbers are refused: send amounts as integers or
decimal strings.

## Verify

```bash
curl -s "$URL/verify?id=<capsule_id>"
```

Report `ok` and, when it is `false`, the `findings` as returned. `ok` means the
record is well formed and matches its id. It does not cover the signature or the
record's place in the ledger; do not say it does.
