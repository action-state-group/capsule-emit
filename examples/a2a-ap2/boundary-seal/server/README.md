# AAC Boundary-Seal A2A Server + loopback rehearsal

A runnable A2A JSON-RPC server (a2a-sdk 1.1.1) whose single skill seals each
task's input+output as an AAC capsule, anchors it on the transparency log, and
returns the capsule reference under the AAC extension. Companion to the frozen
producer tuple in the parent directory — this is the *served* agent for a live,
cross-network bilateral close.

## Files
- `serve_boundary_agent.py` — the A2A server. Serves the Agent Card at
  `/.well-known/agent-card.json` (extension advertised) and JSON-RPC at `/a2a`.
  Each task: seal (capsule-emit) → **single** `POST /v1/digest` that anchors +
  resolves → returns `capsule_id`, `entry_hash`, `leaf_index`, `tree_size`,
  `inclusion_proof_url` as artifact metadata under
  `https://agentactioncapsule.org/a2a-extension/v1`.
- `rehearse_loopback.py` — our A2A client against our own endpoint (loopback).
  **Classified as a rehearsal**, not the close. Verifies the returned capsule
  reference OFFLINE via `scitt-cose` (`verify_receipt` + RFC6962 `verify_inclusion`).

## Run
From the `boundary-seal` directory:
```bash
pip install "capsule-emit" "a2a-sdk[fastapi]==1.1.1" "scitt-cose" uvicorn "fastapi>=0.165.2" "opentelemetry-api!=1.46.0"
(
  if curl -sf --max-time 2 http://127.0.0.1:8080/healthz >/dev/null; then
    echo "something already serves port 8080: stop it first" >&2; exit 1
  fi
  python server/serve_boundary_agent.py --host 127.0.0.1 --port 8080 &
  server=$!
  trap 'kill "$server" 2>/dev/null; wait "$server" 2>/dev/null' EXIT
  tries=0
  until curl -sf --max-time 2 http://127.0.0.1:8080/healthz >/dev/null; do
    kill -0 "$server" 2>/dev/null || { echo "the server exited" >&2; exit 1; }
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || { echo "the server is not ready after 60 tries" >&2; exit 1; }
    sleep 1
  done
  python server/rehearse_loopback.py
)
```

The parentheses run the rehearsal in a subshell that refuses a port another
server already holds, waits for this server, and stops it at the end.

- `a2a-sdk[fastapi]` brings `sse-starlette`, which a2a-sdk's server routes
  import.
- `fastapi>=0.165.2` and `opentelemetry-api!=1.46.0` keep a broken pair out:
  fastapi 0.165.1's telemetry fails every request with opentelemetry-api 1.46.0
  (`TypeError: get_logger() takes 1 positional argument`). fastapi 0.165.2 fixed
  its side and opentelemetry-api 1.46.1 restored the call. 1.46.0 stays excluded
  because no run has covered it with 0.165.2 (capsule-anchor#158, PR 159).
- Both scripts anchor on the public transparency log by default. To rehearse
  against another capsule-anchor, such as a local one, run
  `export AAC_ANCHOR_URL=http://127.0.0.1:<port>` (its base URL) before the
  block, so both scripts use it: the server registers there and the client
  fetches the receipt, key and inclusion proof from there.

Expected: task `TASK_STATE_COMPLETED`; `verify_receipt ok=True`;
`verify_inclusion True`; the rehearsal prints its coordinates (record these
**separately** from any close).

## Deploy (Cloud Run — its own service)

This runs as a **separate** service; it never touches the anchor's service. It
holds **no credentials** — its only outbound call is HTTPS to the public
transparency log (`AAC_ANCHOR_URL`).

> **Run it from THIS directory.** `--source .` uploads the current directory.
> From a parent (e.g. a multi-repo workspace root) it would package unrelated —
> possibly private — repositories into the Cloud Build upload, and would miss
> the Dockerfile here and silently fall back to Buildpacks. The `cd` is part of
> the command for that reason.

```bash
cd "$(git rev-parse --show-toplevel)/examples/a2a-ap2/boundary-seal/server" && \
gcloud run deploy a2a-boundary-agent \
  --source . \
  --project=PROJECT_ID \
  --region=us-central1 \
  --port=8080 \
  --allow-unauthenticated \
  --memory=512Mi \
  --set-env-vars AAC_ANCHOR_URL=https://anchor.agentactioncapsule.org
```

The Agent Card is rendered per-request from the forwarded scheme+host, so the
advertised interface URL is correct on the first deploy — **no second deploy to
inject the assigned URL**. To pin an explicit address instead (e.g. a custom
domain), set `A2A_PUBLIC_URL=https://<host>` or pass `--public-url`.

After deploy:
```bash
SERVICE_URL=$(gcloud run services describe a2a-boundary-agent \
  --region=us-central1 --project=PROJECT_ID --format='value(status.url)')
curl -s "$SERVICE_URL/.well-known/agent-card.json" | jq '.supportedInterfaces[0].url'
```

## Notes
- **Submit exactly once.** The server seals with `seal(anchor=False)` and anchors
  in the single `POST /v1/digest`. Submitting the same new `capsule_id` twice can
  double-append it on the anchor (one statement at two CT leaves) — see the
  anchor-side atomic-dedup fix. One submission → one leaf.
- **DENY negative** is verifier-side, and checked only with the read-only
  resolve route (`GET /v1/inclusion/<capsule_id>`; a POST would register the
  id). Use `negative_control.json`, whose malformed `capsule_id` is refused (400)
  and can never be registered; the all-zeros id in `negative_variant.json` no
  longer denies. See `../NEGATIVE_CONTROLS.md`; `../check_controls.py` checks
  every control.
- For a public cross-network close, run behind a reachable URL and pass
  `--public-url https://<host>` so the Agent Card advertises the external address.
