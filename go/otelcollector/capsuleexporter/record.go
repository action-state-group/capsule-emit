// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/google/uuid"
)

// Runtime is the compute_attestation.runtime of every record this component
// seals. With provenance "collector" it states the record came from the
// telemetry pipeline, not from the application that took the action.
const Runtime = "otel-collector"

// Sealer turns one effect span into one signed record.
type Sealer struct {
	Operator  string
	Developer string
	Options   BlockOptions
	identity  emit.SigningIdentity
	publicKey ed25519.PublicKey
	now       func() time.Time
}

// NewSealer returns a Sealer that signs with privateKey.
func NewSealer(operator, developer string, privateKey ed25519.PrivateKey, options BlockOptions) (*Sealer, error) {
	identity, err := emit.NewEd25519SigningIdentity(privateKey)
	if err != nil {
		return nil, err
	}
	public, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("signing key has no Ed25519 public key")
	}
	return &Sealer{Operator: operator, Developer: developer, Options: options, identity: identity, publicKey: public, now: time.Now}, nil
}

// Seal classifies facts and, for an Effect, returns its record as one JSON
// object: the Capsule's members plus `signature` (the Producer Envelope, hex)
// and `key_id` (the raw Ed25519 public key, hex), the ledger record form.
// An Observation returns nil, nil.
//
// The record carries no `effect` member: a telemetry tap sees that a span
// ended and its status, never the effect's response, so it cannot claim a
// confirmed effect (draft -05, the confirmed-effect invariant). The span
// status is committed in agent_output_digest instead. The span name reaches
// action_id only as a digest unless ClearTraceContext is set, the same gate
// as the block's span_name.
func (s *Sealer) Seal(facts SpanFacts) ([]byte, error) {
	if Classify(facts.Attributes) != Effect {
		return nil, nil
	}
	block, err := BuildBlock(facts, s.Options)
	if err != nil {
		return nil, &invalidSpanError{err}
	}
	blockJSON, err := json.Marshal(block)
	if err != nil {
		return nil, fmt.Errorf("encode block: %w", err)
	}
	name := facts.Name
	if name == "" {
		name = "unknown"
	}
	label := Digest(name)
	if s.Options.ClearTraceContext {
		label = name
	}
	// OTLP status UNSET and OK both commit "OK": the record says only whether
	// the span reported an error.
	status := "OK"
	if facts.StatusError {
		status = "ERROR"
	}
	result, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID:       label + "/" + uuid.NewString(),
			ActionType:     emit.ActionTypeFYI,
			Operator:       s.Operator,
			Developer:      s.Developer,
			Timestamp:      s.now(),
			Provenance:     emit.ProvenanceCollector,
			ComputeMembers: []emit.Extension{{Name: BlockKey, Value: blockJSON}},
		},
		Payload:     map[string]any{"span_name": name},
		AgentOutput: map[string]any{"status": status},
		Runtime:     Runtime,
		Identity:    s.identity,
	})
	if err != nil {
		return nil, err
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(result.Payload, &record); err != nil {
		return nil, fmt.Errorf("decode sealed payload: %w", err)
	}
	record["signature"], _ = json.Marshal(hex.EncodeToString(result.Envelope))
	record["key_id"], _ = json.Marshal(hex.EncodeToString(s.publicKey))
	return json.Marshal(record)
}

// invalidSpanError marks a span with a malformed or all-zero trace or span
// id: it identifies nothing to correlate with, so it is skipped, not failed.
type invalidSpanError struct{ err error }

func (e *invalidSpanError) Error() string { return "invalid span ids: " + e.err.Error() }
func (e *invalidSpanError) Unwrap() error { return e.err }
