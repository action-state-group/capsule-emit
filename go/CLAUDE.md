# CLAUDE.md

Guidance for coding agents working in this repository.

## Commands

```bash
go fmt ./...
go mod tidy
go vet ./...
go test ./...
go test -race ./...
scripts/check-coverage.sh 90.0   # 90.0 for the module without store/, plus a separate floor for store/
```

CI runs these checks and the frozen upstream vector suites from upstream
`main`. New logic needs
same-change tests, including error paths, to preserve the 90-percent coverage
floor.

## Scope

This library builds Agent Action Capsule format 4 records from values observed
by an application at an external-effect boundary. It is a thin deterministic
layer over `github.com/action-state-group/agent-action-capsule/go`; use upstream
canonicalization, Capsule-ID, Class 1, and Producer Envelope verification rather
than reimplementing them.

The library does not execute actions, generate business IDs or timestamps,
retry calls, persist Capsules, authorize signers, or maintain a ledger. That
holds for the root package; `store/` (the store core, moved in from evidencebook
with its history) is a separate package that does persist and maintain books,
and must stay free of engine, deal and report imports.

## Architecture

```text
JSON values → DigestJSON → agent input/output digests → Build ──→ Capsule
foreign bytes ───────────────────────→ Carry / Received ─────────→ Capsule
existing Capsules → Who / Can / Did / Audit → BuildComposition ─→ Capsule

Capsule + identity → Sign → Producer Envelope
SealInput → DigestJSON + Build/BuildComposition + Sign → Capsule + Envelope
```

- `digest.go` marshals caller-owned JSON values and derives strict AAC
  JSON-DIGEST values through upstream JCS.
- `build.go` assembles, validates, identifies, and Class-1-verifies Capsules.
- `construction.go` owns typed foreign-artifact and composition bindings.
- `sign.go` owns immutable signing identities, `Sign`, and `Seal`.
- `verify.go` separates Capsule Class 1 from Producer Envelope verification.
- `model.go` and `constants.go` own typed inputs and protocol vocabulary.

## Invariants

- **Format 4 only.** Emit `spec_version` -05 (`SpecVersion`), format 4, and
  `canonicalization_id: "jcs"`. Do not restore format-2 construction or the
  legacy signed-payload statement API.
- **spec_version selects nothing.** `VerifyCapsule` accepts -04, -05 and
  unrecognized `spec_version` values alike and never branches on it; keep
  `SpecVersion`/`AcceptedSpecVersions` equal to upstream
  `verify.CurrentSpecVersion`/`verify.AcceptedSpecVersions`. Released vector
  files are never rewritten; a new revision gets a `-v05`-style twin beside them.
- **Class 1 action types.** Emit only `fyi` and `decide`. Although the Python
  convenience producer currently accepts `act` and `retrieve`, drafts -04/-05 and
  both reference verifiers reject those wire values as `action_type_invalid`.
- **One implementation per primitive.** `Seal` orchestrates `DigestJSON`,
  `Build` or `BuildComposition`, and `Sign`. It must not duplicate JSON
  canonicalization, Capsule-ID, composition, or envelope logic.
- **Signer-independent identity.** Capsule ID excludes top-level `capsule_id`
  and local-only Producer Envelope fields `signature` and `key_id`; `chain`
  remains committed. `VerifyCapsule` does not authenticate those local-only
  fields; consumers separately verify the envelope and bind its public key to
  any outer `key_id`. Signing one or many envelopes never changes Capsule bytes
  or ID.
- **Exact Producer Envelope.** Attached payload is raw 32-byte Capsule ID;
  protected headers are exactly the AAC Capsule-ID content type, `kid` and
  `alg`, encoded in that order; unprotected map is empty. `alg` is EdDSA, with
  the raw 32-byte Ed25519 public key as `kid`, or ML-DSA-65/-87, with the key's
  COSE Key Thumbprint as `kid` (SHA-384 only for ML-DSA-87 under CNSA 2.0).
  A new identity (`GenerateSigningIdentity`) is ML-DSA-65; `Sign` and `Seal`
  take whatever identity the caller passes. Signer authorization remains
  caller policy.
- **Assurance is derived.** Callers cannot inject effect, attestation, or ledger
  assurance. Preserve the effect-status matrix in `validateEffect`.
- **Foreign bytes stay bytes.** `Carry` and `Received` digest exact transmitted
  bytes and never parse or canonicalize them. `Received` requires a non-empty
  caller-declared type.
- **Composition is typed.** `Who`, `Can`, `Did`, and `Audit` bind existing
  Capsule IDs to closed slot vocabulary. `BuildComposition` canonicalizes slot
  order and rejects empty membership, duplicate slots, duplicate IDs, and
  unverified members. Persistence is external.
- **Construction commitments do not mix.** Authored agent input or output
  digests cannot coexist with carried-artifact or composed-member bindings.
  Enforce this at the shared `Build` validation boundary.
- **Determinism.** Do not add wall-clock defaults, random action IDs, implicit
  sorting, or mutable global protocol state.
- **Defensive decoding.** Preserve duplicate-key, trailing-data, invalid UTF-8,
  unsafe-number, negative-zero normalization, and depth checks on their existing
  paths.

## Testing conventions

Use `github.com/stretchr/testify/assert` and `require`. Tests live beside source.
Set `AAC_REPO` to an `agent-action-capsule` checkout to run frozen Capsule and
Producer Envelope corpus tests locally; CI checks out `agent-action-capsule` at `main`.

## Optional artifact persistence

The root emission package retains the storage-free scope above. `artifact` owns
originals, digest bindings, inventory checks and the backend-neutral `Store` and
`TxStore` interfaces, specified in `docs/artifact-store.md`. `artifact/mysql`,
`artifact/postgres`, `artifact/sqlite`, `artifact/jsonl` and `artifact/memory` implement them, and each
runs `artifact/artifacttest`, the shared conformance suite. Only the backend
imports its SQL driver. Trusted signer keys are caller policy. Keep application-specific, one-off migrations outside this repo.
