# capsule-emit Go module

Go emission core for Agent Action Capsule format 4. The library builds
deterministic, signature-free Capsules and creates independent COSE_Sign1
Producer Envelopes over their raw 32-byte Capsule IDs.

The Go API keeps persistence explicit: `Seal` builds and signs but does not
append to a CLL or contact a witness. Applications that need ordered
persistence and witnessed checkpoints compose it with
[the CLL Go package](https://github.com/action-state-group/checkpointed-local-log/tree/main/go).

It supports format 4 only. There is no legacy `Create` or signed-payload
statement API, and verification rejects formats 2 and 3.

Every Capsule it builds carries `spec_version`
`draft-mih-scitt-agent-action-capsule-05` (`emit.SpecVersion`).
`VerifyCapsule` accepts the revisions that define format 4, -04 and -05
(`emit.AcceptedSpecVersions`), and never rejects a Capsule for its
`spec_version` alone: the value selects no algorithm, and an unrecognized one
is not a rejection. Released -04 records keep verifying.

## Install

Requires Go 1.27 or newer. `DigestJSON` uses `encoding/json/v2`.

```bash
go get github.com/action-state-group/capsule-emit/go
```

Releases are tagged `go/vX.Y.Z` in this repository. Versions up to v0.2.0 were
published as `github.com/action-state-group/capsule-emit-go` and stay
resolvable there. The import path changed, so Go treats the two as different
modules: move every import in a build to the new path together, because types
from one are not assignable to the other.

## Build, sign, and verify

```go
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	identity, err := emit.NewEd25519SigningIdentity(privateKey)
	if err != nil {
		return err
	}

	input := emit.Input{
		ActionID:   "send-018f6f4d",
		ActionType: emit.ActionTypeDecide,
		Operator:   "local-operator",
		Developer:  "example-agent@1.0.0",
		Timestamp:  time.Now(),
		Disposition: &emit.Disposition{
			Decision:      emit.DecisionAccept,
			Approver:      emit.ApproverPolicy,
			VerdictClass:  emit.VerdictExecuted,
			HumanDisposed: false,
		},
	}

	result, err := emit.Seal(emit.SealInput{
		Capsule: input,
		Payload: map[string]any{
			"channel": "C123",
			"text":    "hello",
		},
		AgentOutput: map[string]any{"message_id": "M456"},
		Model: &emit.Model{
			Provider: "anthropic",
			ModelID:  "claude-sonnet-4-6",
		},
		Runtime:  "example-runtime",
		Identity: identity,
	})
	if err != nil {
		return err
	}
	class1, err := emit.VerifyCapsule(result.Payload)
	if err != nil || !class1.OK {
		return err
	}
	authenticated, err := emit.VerifyEnvelope(result.CapsuleID, result.Envelope)
	if err != nil {
		return err
	}
	if !bytes.Equal(authenticated.PublicKey, publicKey) {
		return fmt.Errorf("Producer Envelope signer is not authorized")
	}
	return nil
}
```

Production code must handle every error. `VerifyCapsule` validates Capsule
identity and structure; embedded local-only `signature` and `key_id` fields are
not authenticated by it. `VerifyEnvelope` authenticates the public key carried
in the envelope. A consumer of a stored Capsule must also compare that result's
`PublicKey` with the outer `key_id` before trusting the outer field. Whether the
authenticated key is authorized for an operator, developer, or action remains
caller policy.

Multiple signers call `Sign` independently with the same `BuiltPayload`.
Envelope order and signer count do not change the Capsule or its ID.

`Seal` is the recommended application-facing API. It computes
`agent_input_digest` from non-nil `Payload`, computes `agent_output_digest` when
`AgentOutput` is present, maps provider and model ID into
`model_attestation`, maps runtime into `compute_attestation`, then delegates
to `Build` and `Sign`. A nil payload, including a typed nil pointer, map, or
slice, is absent; use a non-nil
`json.RawMessage("null")` to commit explicit JSON null. Raw payload values never
enter the Capsule.

`DigestJSON`, `Build`, `BuildComposition`, and `Sign` remain public stable
primitives for applications that need to control projections, commitments,
construction, or signing separately. Effect request and response digests stay
caller-owned; `Seal` does not replace them with the general agent digests.

AAC drafts -04 and -05 define only `fyi` and `decide` as conformant `action_type`
values. The package rejects other values so every `Build` result continues to
pass the current AAC Class 1 verifier.

### ML-DSA signing

For a new identity use `GenerateSigningIdentity`, which makes an ML-DSA-65 key (for Ed25519 use `NewEd25519SigningIdentity`);
`Sign` and `Seal` sign with whatever identity you pass, so an existing Ed25519
identity keeps working (the example above uses one). `NewMLDSA65SigningIdentity` and
`NewMLDSA87SigningIdentity` take a `*mldsa.PrivateKey` and sign with ML-DSA-65
(-49) or ML-DSA-87 (-50) instead. `NewSigningIdentity` takes an external signer
of any of the three algorithms. For the CNSA 2.0 profile, sign with the identity
`WithCNSA2` returns (it leaves the original unchanged):

```go
identity, err = identity.WithCNSA2() // ML-DSA-87 only
```

An ML-DSA envelope names its key by thumbprint, so the verifier needs the
public key from you, as raw bytes:

```go
result, err := emit.VerifyEnvelopeWithKeys(capsuleID, producerEnvelope, identity.PublicKey())
```

A key given to `VerifyEnvelopeWithKeys`, `ResolveKeys` or `ProducerKeys` only
resolves a signature. Keep the public key of every identity
you have signed with, including rotated ones. Elsewhere:

- artifact stores: `artifact.TrustMLDSA(keys...)` authorizes ML-DSA producers,
  and `artifact.ResolveKeys(keys...)` only resolves them (with `AnySigner`);
- window chains and report coverage: the `ProducerKeys` option;
- the Collector record verifier: pass the key to `-public-key-file`, which also
  trusts it.

A store `Book` or `Shelf` seals its records with ML-DSA when its config sets
`RecordIdentity` (ML-DSA-65 or ML-DSA-87); its originals store must trust the
public key with `artifact.TrustMLDSA`. Caller-sealed records must then be signed
by that identity. `Signer` still signs everything else (replies, refusals, card
and unavailability statements), and checkpoints stay Ed25519.

- A book with a `RecordIdentity` exports Evidence Bundles and builds reports
  that verify with that identity's public key
  (`bundle.Options.CandidateKeys`). A record another ML-DSA key sealed, such as
  one sealed before `RecordIdentity` was turned off or replaced, is not
  exported: the book holds only its current public key (`ErrUnsupported`). A book on a SCITT
  substrate exports no ML-DSA record, since its bundle carries no signature. A
  book with a `RecordIdentity` cannot be closed for windows
  (`CloseForWindows`) yet.
- A window chain keeps one record key: turning ML-DSA on or off for an existing
  chain, or continuing a window `Predecessor` with it, is refused.

## Optional artifact storage

`artifact` defines originals, digest bindings, verification, and the
`artifact.Store` interface (`Namespace`/`Init`/`Put`/`Get`/`Purge`), specified in
the shared [artifact store contract](../docs/artifact-store.md). Five backends
implement it, each with its own `New`: `artifact/mysql` (MySQL 8.4/InnoDB),
`artifact/postgres` (PostgreSQL through `database/sql` and the pgx stdlib driver),
`artifact/sqlite` (modernc, pure-Go, single file), `artifact/jsonl` (a flat JSONL
file, single writer, no database driver) and `artifact/memory` (process memory).
The SQL backends also implement `artifact.TxStore` (`PutTx`/`GetTx`), which callers
detect with a type assertion. `artifact/artifacttest` runs the shared conformance
suite against any `artifact.Store`, including your own.
The root emit package remains storage-free and imports no
storage driver; an application links only the backend it selects. See
[artifact storage](artifact/README.md) for initialization, limits, trusted-key
policy, retention, and tests. Application workflow state remains caller-owned.

## Persist and append to CLL

The Go module and the CLL Go package do not depend on each other. An
application may import both and connect them through their public APIs. Keep the complete
Capsule and Producer Envelope in application-owned storage; CLL stores only the
decoded 32-byte Capsule ID.

```go
package integration

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// EntryAppender is the one CLL operation this function needs. Every
// cll.Backend satisfies it.
type EntryAppender interface {
	Append(context.Context, cll.AppendInput) (cll.AppendResult, error)
}

func PersistAndAppend(
	ctx context.Context,
	records artifact.Store,
	log EntryAppender,
	result emit.Result,
	originals []artifact.Artifact,
	observedAt time.Time,
) (cll.AppendResult, error) {
	identity, err := hex.DecodeString(result.CapsuleID)
	if err != nil || len(identity) != cll.EntryBytes {
		return cll.AppendResult{}, fmt.Errorf("invalid Capsule ID")
	}

	// Persist exact business evidence before publishing its identity to CLL.
	// Put verifies the Capsule, its Producer Envelope against the store's
	// trusted keys, and every bound original before writing anything.
	if err := records.Put(ctx, artifact.Record{
		CapsuleID:        result.CapsuleID,
		Capsule:          result.Payload,
		ProducerEnvelope: result.Envelope,
		Artifacts:        originals,
	}); err != nil {
		return cll.AppendResult{}, err
	}

	return log.Append(ctx, cll.AppendInput{
		Value:      identity,
		AppendedAt: observedAt,
	})
}
```

If application persistence succeeds but the CLL append fails, retry the append
with the same identity. CLL append is idempotent and returns the original entry
and timestamp. The application owns durable retries.

Pass any `cll.Backend` as `log`, and any `artifact.Store` as `records`; the
store's trusted keys decide which producers it admits. Backend selection,
checkpointing, and witness delivery remain entirely in the CLL Go package; see
its [backend documentation](https://github.com/action-state-group/checkpointed-local-log/tree/main/go#backends).

## Typed construction

`Carry` binds exact opaque bytes as a generic `foreign-artifact`. `Received`
does the same with a non-empty caller-declared CPB type. Both record the raw
SHA-256 digest as `carried_artifact.digest` and `carried_input_digest`; they
never reinterpret foreign bytes as JSON.

`Who`, `Can`, `Did`, and `Audit` assign existing `BuiltPayload` values or
high-level `Seal` results to the four format-4 composition roles.
`BuildComposition` writes references in the
canonical WHO, CAN, DID, AUDIT order regardless of argument order. It rejects
empty membership, duplicate slots, duplicate Capsule IDs, and members whose
stored bytes do not verify against their claimed IDs.

```go
// Illustrative: inputs and identity are caller-owned; run inside an error-returning function.
identityCapsule, err := emit.Build(identityInput)
if err != nil {
	return err
}
carried, err := emit.Received(input, artifactBytes, "provider-ack")
if err != nil {
	return err
}
actionCapsule, err := emit.Build(actionInput)
if err != nil {
	return err
}
composed, err := emit.BuildComposition(
    input,
    emit.Who(identityCapsule),
    emit.Can(carried),
    emit.Did(actionCapsule),
)
if err != nil {
	return err
}
envelope, err := emit.Sign(composed, identity)
if err != nil {
	return err
}
```

The same DID composition can use the high-level signing path:

```go
result, err := emit.Seal(emit.SealInput{
	Capsule:  input,
	Members:  []emit.SlotMember{emit.Did(actionCapsule)},
	Identity: identity,
})
if err != nil {
	return err
}
```

Slot helpers reference existing Capsules unchanged. They do not mint or persist
member Capsules.

`Received` and `BuildComposition` may carry provider, model, and runtime
metadata, but reject explicit agent input or output digests. Carried bytes and
slot members already own those construction commitments; mixing authored
payload digests into the same record would make provenance ambiguous.

These functions build records only. They do not append logs, persist Capsules,
deliver checkpoints, retry effects, or authorize signers.

## JSON digests

`DigestJSON` accepts any JSON-marshalable value and returns its AAC JSON-DIGEST:
lowercase hexadecimal SHA-256 over RFC 8785 JCS. It rejects duplicate object
names, excessive depth, floats, and integers outside the
interoperable JSON safe range. Marshaling follows Go `encoding/json/v2`
semantics, including strict UTF-8 and Unicode surrogate validation.
Represent fractional quantities as strings or integers in their smallest unit.
When another encoder produces the transmitted bytes, digest the decoded wire
JSON value rather than assuming its output matches `encoding/json/v2`.

```go
// Illustrative: request and response are caller-owned values.
requestDigest, err := emit.DigestJSON(request)
if err != nil {
	return err
}
responseDigest, err := emit.DigestJSON(response)
if err != nil {
	return err
}
```

Callers own the JSON shape. The producer does not impose a transport-specific
wrapper around the values being digested. Assign the results to
`Effect.RequestDigest` and `Effect.ResponseDigest` on an Effect whose type,
status, irreversibility class, and attestation are populated by the caller.

All business IDs and timestamps are caller supplied. Assurance fields are
derived from the supplied effect and chain values. A format-4 Capsule declares
`canonicalization_id: "jcs"`; its Capsule ID commits every field except
top-level `capsule_id` and local-only Producer Envelope fields `signature` and
`key_id`. The `chain` field remains committed.

## Cross-record references

`Input.References` adds AAC external citations to the committed payload.
Use `Reference{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: id,
CitationPurpose: "responds_to"}` to cite another AAC record. `acted_on` is also
seeded; additional purposes remain informational. References must not duplicate
the Capsule's own chain parent. Foreign artifact types retain their own digest
representation, and their content is not resolved by this producer.

Optional `LogCoordinates` is caller-owned JSON containing `log_id`, `leaf_index`
and `inclusion_proof`. All three are recorded claims; Class 1 does not verify
the proof. A nil `References` slice omits the field; an empty slice emits `[]`.
Those forms have different format-4 IDs because JCS preserves the distinction.

```go
package main

import (
	"fmt"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
)

func main() {
	if err := run(); err != nil {
		panic(err)
	}
}

func run() error {
	input := emit.Input{
		ActionID: "request/1", ActionType: emit.ActionTypeFYI,
		Operator: "example-org", Developer: "example-agent@v1",
		Timestamp: time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC),
	}
	request, err := emit.Build(input)
	if err != nil {
		return err
	}
	input.ActionID = "response/1"
	input.References = []emit.Reference{{
		Type: "agent-action-capsule", DigestAlg: "SHA-256",
		Digest: request.CapsuleID, CitationPurpose: "responds_to",
	}}
	response, err := emit.Build(input)
	if err != nil {
		return err
	}
	if _, err := emit.VerifyCapsule(response.JSON); err != nil {
		return err
	}
	fmt.Println(request.CapsuleID, response.CapsuleID)
	return nil
}
```

The reference enters through `Input`, including `SealInput.Capsule` when using
`Seal`. There is no separate reference builder or closed purpose enum.

## Extension members

A companion document can define an additional top-level Capsule member (for
example the `settlement` member of a settlement leg record). `Input.Extensions`
carries such members as JSON:

```go
input.Extensions = []emit.Extension{{
	Name:  "settlement",
	Value: json.RawMessage(`{"version":"0","leg":"terms","sealer_role":"payee"}`),
}}
```

Each value participates in `capsule_id` like every other member. `Build`
refuses a name the base profile defines (including `capsule_id`, `cross_party`
and the other members this library never writes), a repeated name, a name that
is not lowercase letters, digits and underscores, and a value that is not one
well-formed JSON value or that carries `null` at the top, a duplicate key, a
float, or an integer outside the interoperable range. It does not interpret
the member: validating it under its own document is the caller's job.

### Numbers from decoded tool arguments

`DigestJSON` stays strict, so `{"temperature":0.5}` is rejected. When you own
the data, send fractional quantities as strings. When a framework hands you
whatever it decoded (an MCP tool argument, say) and you cannot ask it for
decimal strings, pass the decoded value through `CanonicalizeForDigest` first,
the Go twin of Python's `capsule_emit.numbers.canonicalize_for_digest`. Decode
with `Decoder.UseNumber` so numbers arrive as `json.Number`.

```go
dec := json.NewDecoder(bytes.NewReader(rawArguments))
dec.UseNumber()
var args any
if err := dec.Decode(&args); err != nil {
	return err
}
canonical, err := emit.CanonicalizeForDigest(args) // {"temperature":"0.5"}
if err != nil {
	return err // NaN, infinity, binary64 overflow, or an integer outside +/-(2^53-1)
}
digest, err := emit.DigestJSON(canonical)
```

Numbers with a fraction or exponent become their RFC 8785 section 3.2.2.3
decimal string (`0.5` -> `"0.5"`, `1.0` -> `"1"`, `1e21` -> `"1e+21"`, `-0.0` ->
`"0"`); integer tokens stay integers, so `1` and `1.0` digest differently. A
value with no representation returns an error naming the field; the helper
never guesses a string. Python and Go share
[test vectors](../test-vectors/number-canonicalization/README.md).

## Development

`DigestJSON` keeps JCS negative-zero normalization. Python's optional strict
raw-input verification tier is a separate API, not a new Capsule-ID algorithm.

```bash
go fmt ./...
go mod tidy
go vet ./...
go test ./...
go test -race ./...
scripts/check-coverage.sh 90.0
```

`scripts/check-producer-cll-interop.sh` exercises both producers through both
Go/TypeScript CLL append and checkpoint runners, then verifies every checkpoint
with Python. It uses a temporary module so CLL is not a production dependency.
Run Go checks from this `go/` directory. Build the adjacent `../ts` and sibling
`../../checkpointed-local-log/ts` packages
first, and install `checkpointed-local-log/python` into the Python environment. `PYTHON` selects its
interpreter; sibling locations can be set through `AAC_REPO`,
`CAPSULE_EMIT_TS_ROOT`, `CLL_GO_ROOT` and `CLL_TS_ROOT`. The CLL overrides
point to the module/package directories; their defaults are
`../../checkpointed-local-log/go` and `../../checkpointed-local-log/ts`.
The AAC checkout defaults to `../../agent-action-capsule`; the TypeScript
producer defaults to `../ts`. CI supplies explicit roots.
This is an in-memory, offline integration check, not a witness-delivery or
durable-storage recovery test.

## Emission-core non-goals

- Executing or retrying provider actions
- Generating business IDs or timestamps
- Persistence, journals, local logs, or transparency receipts
- Signer authorization policy
- Workflow-engine or provider-specific business semantics

## License

Apache-2.0. The upstream Agent Action Capsule Go dependency is BSD-3-Clause.
