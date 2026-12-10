// Package artifact persists exact sealed Capsules, Producer Envelopes, and
// associated business originals. It neither seals nor appends to a CLL.
package artifact

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-emit/go"
)

// DigestField is a supported AAC format-4 JSON-DIGEST location, not a free-form
// JSON pointer. Payload is the application name; the current wire field is
// model_attestation.compute_attestation.agent_input_digest (emit-go/model.go).
type DigestField string

const (
	PayloadDigest        DigestField = "model_attestation.compute_attestation.agent_input_digest"
	AgentOutputDigest    DigestField = "model_attestation.compute_attestation.agent_output_digest"
	EffectRequestDigest  DigestField = "effect.request_digest"
	EffectResponseDigest DigestField = "effect.response_digest"
)

// RetentionState describes availability, not authenticity. Purged originals
// cannot be resurrected by retrying Put. NeverRetained must be explicit.
type RetentionState string

const (
	Present       RetentionState = "present"
	Purged        RetentionState = "purged"
	NeverRetained RetentionState = "never_retained"
)

var (
	ErrInvalid         = errors.New("invalid artifact record")
	ErrConflict        = errors.New("immutable record conflict")
	ErrNotFound        = errors.New("capsule not found")
	ErrPurged          = errors.New("originals were purged")
	ErrDigestMismatch  = errors.New("original does not match capsule digest")
	ErrUntrustedSigner = errors.New("producer signer is not trusted")
	ErrCorrupt         = errors.New("stored record integrity failure")
	ErrUnsupported     = errors.New("operation not supported by this store")
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// producerKeyName is the unbound artifact a ledger keeps an ML-DSA producer's
// public key in (docs/artifact-store.md, "The producer key artifact").
const producerKeyName = "producer_public_key"

// Artifact holds an exact original, normally named payload or agent_output.
// Additional names support effect preimages and application attachments.
// Empty Binding explicitly means NOT authenticated by a Capsule digest.
// ContentSHA256 protects exact-byte storage integrity; it is not a signature
// claim and is different from the JCS digest referenced by Binding.
type Artifact struct {
	Name          string         `json:"name"`
	Binding       DigestField    `json:"binding,omitempty"`
	Content       []byte         `json:"content,omitzero"`
	State         RetentionState `json:"state"`
	ContentSHA256 string         `json:"content_sha256,omitempty"`
}

// Record groups a Capsule with one Producer Envelope and its originals.
// Content is copied, never resealed or reserialized. Records are immutable
// except for explicit purging of originals. An omitted artifact is undeclared,
// not evidence that it was never retained.
type Record struct {
	CapsuleID        string     `json:"capsule_id"`
	Class            Class      `json:"class,omitzero"`
	Capsule          []byte     `json:"capsule"`
	ProducerEnvelope []byte     `json:"producer_envelope"`
	Artifacts        []Artifact `json:"artifacts"`
}

// ArtifactVerification separates a verified preimage from an unbound attachment.
// Purged/never-retained content has a known commitment but cannot be rehashed.
type ArtifactVerification struct {
	State    RetentionState
	Bound    bool
	Verified bool
}

// Verify checks a record as its class requires and verifies every available
// bound original using emit's JCS. A capsule record is authenticated and its
// signer authorized against caller-owned trusted keys (any signer with
// AnySigner, which takes no keys). The other classes carry no signature and are
// ErrUnsupported unless named in Admit: an unsigned_capsule only has its content
// checked, and an entry is not checked at all. MaxRecordBytes is not applied.
// It does not verify CLL inclusion, external references, or business correctness.
func Verify(record Record, trusted []ed25519.PublicKey, opts ...Option) (map[string]ArtifactVerification, error) {
	o, err := newOptions(len(trusted), opts)
	if err != nil {
		return nil, err
	}
	return verify(record, trusted, o)
}

func verify(record Record, trusted []ed25519.PublicKey, o options) (map[string]ArtifactVerification, error) {
	if err := o.checkClass(record.Class); err != nil {
		return nil, err
	}
	if !idPattern.MatchString(record.CapsuleID) {
		return nil, fmt.Errorf("%w: capsule id", ErrInvalid)
	}
	if !record.Class.IsZero() && len(record.ProducerEnvelope) > 0 {
		return nil, fmt.Errorf("%w: %s records have no producer envelope", ErrInvalid, record.Class)
	}
	if record.Class == ClassEntry {
		if len(record.Artifacts) > 0 {
			return nil, fmt.Errorf("%w: entry records have no artifacts", ErrInvalid)
		}
		return map[string]ArtifactVerification{}, nil
	}
	if err := verifyCapsuleBytes(record); err != nil {
		return nil, err
	}
	if o.storedKeys && !record.Class.IsZero() &&
		slices.ContainsFunc(record.Artifacts, func(a Artifact) bool { return a.Name == producerKeyName }) {
		return nil, fmt.Errorf("%w: %s records have no %s", ErrInvalid, record.Class, producerKeyName)
	}
	if record.Class.IsZero() {
		if err := verifySigner(record, trusted, o); err != nil {
			return nil, err
		}
	}
	capsule, err := emit.DecodePayload(record.Capsule)
	if err != nil {
		return nil, err
	}
	results := make(map[string]ArtifactVerification, len(record.Artifacts))
	for _, a := range record.Artifacts {
		if !namePattern.MatchString(a.Name) {
			return nil, fmt.Errorf("%w: artifact name", ErrInvalid)
		}
		if _, exists := results[a.Name]; exists {
			return nil, fmt.Errorf("%w: duplicate artifact %s", ErrInvalid, a.Name)
		}
		var committed string
		if a.Binding != "" {
			committed, err = digestAt(capsule, a.Binding)
			if err != nil {
				return nil, err
			}
		}
		check := ArtifactVerification{State: a.State, Bound: a.Binding != ""}
		switch a.State {
		case Present:
			if a.Content == nil {
				return nil, fmt.Errorf("%w: missing content for %s", ErrInvalid, a.Name)
			}
			if a.ContentSHA256 != "" && a.ContentSHA256 != rawDigest(a.Content) {
				return nil, fmt.Errorf("%w: %s", ErrCorrupt, a.Name)
			}
			if a.Binding != "" {
				digest, digestErr := emit.DigestJSON(json.RawMessage(a.Content))
				if digestErr != nil || digest != committed {
					return nil, fmt.Errorf("%w: %s (%s)", ErrDigestMismatch, a.Name, a.Binding)
				}
				check.Verified = true
			}
		case Purged:
			if a.Content != nil || !idPattern.MatchString(a.ContentSHA256) {
				return nil, fmt.Errorf("%w: invalid purge tombstone", ErrInvalid)
			}
		case NeverRetained:
			if a.Content != nil || a.ContentSHA256 != "" {
				return nil, fmt.Errorf("%w: never-retained content", ErrInvalid)
			}
		default:
			return nil, fmt.Errorf("%w: retention state", ErrInvalid)
		}
		results[a.Name] = check
	}
	return results, nil
}

func verifySigner(record Record, trusted []ed25519.PublicKey, o options) error {
	var stored [][]byte
	if o.storedKeys {
		named := 0
		for _, a := range record.Artifacts {
			if a.Name != producerKeyName {
				continue
			}
			// Refused before authorization, so a malformed record is never
			// reported as only an untrusted signer.
			if named++; named > 1 || a.Binding != "" {
				return fmt.Errorf("%w: %s is one unbound artifact", ErrInvalid, producerKeyName)
			}
			if a.State == Present && a.Content != nil {
				stored = [][]byte{a.Content}
			}
		}
	}
	keys := stored
	if stored == nil {
		keys = append(append([][]byte{}, o.trustMLDSA...), o.resolveKeys...)
	}
	e, err := emit.VerifyEnvelopeWithKeys(record.CapsuleID, record.ProducerEnvelope, keys...)
	if err != nil {
		return fmt.Errorf("%w: envelope: %v", ErrInvalid, err)
	}
	if stored != nil && e.Alg != cosekey.AlgMLDSA65 && e.Alg != cosekey.AlgMLDSA87 {
		return fmt.Errorf("%w: the stored %s is not the key of this record's signature", ErrInvalid, producerKeyName)
	}
	if o.anySigner {
		return nil
	}
	for _, key := range o.trustMLDSA {
		if bytes.Equal(key, e.PublicKey) {
			return nil
		}
	}
	for _, key := range trusted {
		if len(key) == ed25519.PublicKeySize && bytes.Equal(key, e.PublicKey) {
			return nil
		}
	}
	return ErrUntrustedSigner
}

// PaddingRecordType is the record_type of a padding record (Evidence Layer -00,
// "What a Checkpoint Reveals"): a log leaf that is not a Capsule. A store admits
// it beside Capsules, so Get can return one; a caller that needs a Capsule
// checks record_type.
const PaddingRecordType = "padding"

// paddingMembers is the closed member set of a stored padding record, without
// the local-only signature and key_id, as AAC's padding vectors pin it.
var paddingMembers = map[string]bool{"capsule_id": true, "record_type": true, "epistemic_type": true, "store_nonce": true}

// verifyCapsuleBytes authenticates the stored Capsule bytes: an AAC format-4
// Capsule through Class 1, or, for a capsule record, a padding record through
// its closed shape. Either way the computed ID must equal the record's.
func verifyCapsuleBytes(record Record) error {
	if decoded, err := emit.DecodePayload(record.Capsule); err == nil && record.Class.IsZero() && decoded["record_type"] == PaddingRecordType {
		return verifyPadding(record.CapsuleID, decoded)
	}
	v, err := emit.VerifyCapsule(record.Capsule)
	if err != nil || !v.OK || v.CapsuleID == nil || *v.CapsuleID != record.CapsuleID {
		return fmt.Errorf("%w: capsule verification: %v", ErrInvalid, err)
	}
	return nil
}

// verifyPadding checks a padding record: exactly its four members,
// epistemic_type producer_claim, a 64-lowercase-hex store_nonce, and a
// capsule_id that is the JSON-DIGEST of the record without capsule_id.
func verifyPadding(id string, padding map[string]any) error {
	for member := range padding {
		if !paddingMembers[member] {
			return fmt.Errorf("%w: padding record carries %q", ErrInvalid, member)
		}
	}
	if padding["epistemic_type"] != "producer_claim" {
		return fmt.Errorf("%w: padding record epistemic_type", ErrInvalid)
	}
	if nonce, ok := padding["store_nonce"].(string); !ok || !idPattern.MatchString(nonce) {
		return fmt.Errorf("%w: padding record store_nonce", ErrInvalid)
	}
	body := make(map[string]any, len(padding))
	for member, value := range padding {
		if member != "capsule_id" {
			body[member] = value
		}
	}
	computed, err := emit.DigestJSON(body)
	if err != nil || padding["capsule_id"] != id || computed != id {
		return fmt.Errorf("%w: padding record capsule id", ErrInvalid)
	}
	return nil
}

func digestAt(capsule map[string]any, field DigestField) (string, error) {
	switch field {
	case PayloadDigest, AgentOutputDigest, EffectRequestDigest, EffectResponseDigest:
	default:
		return "", fmt.Errorf("%w: unsupported digest field %s", ErrInvalid, field)
	}
	var value any = capsule
	for _, key := range strings.Split(string(field), ".") {
		obj, ok := value.(map[string]any)
		if !ok {
			return "", fmt.Errorf("%w: missing %s", ErrInvalid, field)
		}
		value, ok = obj[key]
		if !ok {
			return "", fmt.Errorf("%w: missing %s", ErrInvalid, field)
		}
	}
	digest, ok := value.(string)
	if !ok || !idPattern.MatchString(digest) {
		return "", fmt.Errorf("%w: malformed %s", ErrInvalid, field)
	}
	return digest, nil
}

func rawDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// StorageChecksum commits the exact envelope/Capsule and complete artifact
// inventory, including original byte hashes. It survives intentional purge
// while detecting missing rows, changed bindings, or accidental corruption.
// The class is included only when it is not the default. This storage checksum
// is NOT an additional producer authentication claim.
//
// It marshals with encoding/json/v2, matching the rest of this library's JSON
// handling. v2 encodes an empty inventory as [] rather than v1's null, so the
// checksum agrees with a JavaScript reader's JSON.stringify over the same shape;
// a shared database therefore stays portable across the Go and TypeScript stores.
func (record Record) StorageChecksum() (string, error) {
	record.Artifacts = append([]Artifact(nil), record.Artifacts...)
	for i := range record.Artifacts {
		record.Artifacts[i].Content = nil
		if record.Artifacts[i].State == Purged {
			record.Artifacts[i].State = Present
		}
	}
	sort.Slice(record.Artifacts, func(i, j int) bool { return record.Artifacts[i].Name < record.Artifacts[j].Name })
	data, err := jsonv2.Marshal(record)
	if err != nil {
		return "", err
	}
	return rawDigest(data), nil
}

// Prepare copies a caller record's mutable slices, fills exact-byte checksums,
// and enforces the admission limits, with the default size limit. It does not
// check the class or authenticate a producer; backends use Config.Prepare.
func Prepare(record Record) (Record, error) {
	return prepare(record, DefaultMaxRecordBytes)
}

func prepare(record Record, maxRecordBytes int) (Record, error) {
	if record.Class.IsZero() {
		record.Class = ""
	}
	// Non-nil copies, so SQL drivers store empty bytes rather than NULL.
	record.Capsule = append([]byte{}, record.Capsule...)
	record.ProducerEnvelope = append([]byte{}, record.ProducerEnvelope...)
	record.Artifacts = append([]Artifact(nil), record.Artifacts...)
	size := len(record.Capsule) + len(record.ProducerEnvelope)
	if len(record.Artifacts) > 64 || len(record.ProducerEnvelope) > 65535 {
		return Record{}, fmt.Errorf("%w: record limits", ErrInvalid)
	}
	for i := range record.Artifacts {
		a := &record.Artifacts[i]
		if a.State == Purged {
			return Record{}, ErrPurged
		}
		size += len(a.Content)
		if a.Content != nil {
			a.Content = append([]byte{}, a.Content...)
		}
		if a.State == Present {
			digest := rawDigest(a.Content)
			if a.ContentSHA256 != "" && a.ContentSHA256 != digest {
				return Record{}, ErrCorrupt
			}
			a.ContentSHA256 = digest
		}
	}
	if size > maxRecordBytes {
		return Record{}, fmt.Errorf("%w: record exceeds %d bytes", ErrInvalid, maxRecordBytes)
	}
	return record, nil
}
