// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/envelope"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/veraison/go-cose"
)

// VerifyRecord checks one record the exporter wrote: AAC Class 1 over the
// Capsule (emit.VerifyCapsule), the Producer Envelope in `signature` over the
// recomputed capsule_id (agent-action-capsule), and that the envelope's `kid`
// is the record's `key_id` and, when trusted is not nil, that
// key. It returns the capsule_id.
func VerifyRecord(line []byte, trusted ed25519.PublicKey) (string, error) {
	id, signer, err := verifySigned(line, nil)
	if err != nil {
		return "", err
	}
	if trusted != nil && !bytes.Equal(trusted, signer) {
		return "", fmt.Errorf("envelope is not signed by the trusted key")
	}
	return id, nil
}

// VerifyRecordTrusted is VerifyRecord with several trusted keys: the signing
// key must be one of them. With no key it accepts no record.
func VerifyRecordTrusted(line []byte, trusted []ed25519.PublicKey) (string, error) {
	keys := make([][]byte, 0, len(trusted))
	for _, key := range trusted {
		if len(key) == ed25519.PublicKeySize {
			keys = append(keys, key)
		}
	}
	return VerifyRecordTrustedKeys(line, keys)
}

// VerifyRecordTrustedKeys is VerifyRecordTrusted with raw public keys of any
// Producer Envelope algorithm: Ed25519, ML-DSA-65 or ML-DSA-87. An ML-DSA key
// is what resolves its signature as well as what is trusted.
func VerifyRecordTrustedKeys(line []byte, trusted [][]byte) (string, error) {
	id, signer, err := verifySigned(line, trusted)
	if err != nil {
		return "", err
	}
	for _, key := range trusted {
		if bytes.Equal(key, signer) {
			return id, nil
		}
	}
	if len(trusted) == 1 {
		return "", fmt.Errorf("envelope is not signed by the trusted key")
	}
	return "", fmt.Errorf("envelope is not signed by a trusted key")
}

// verifySigned is every check but trust: it returns the capsule_id and the key
// that signed the envelope.
func verifySigned(line []byte, keys [][]byte) (string, []byte, error) {
	class1, err := emit.VerifyCapsule(line)
	if err != nil {
		return "", nil, err
	}
	if class1.CapsuleID == nil {
		return "", nil, fmt.Errorf("capsule_id not computable")
	}
	var local struct {
		CapsuleID string `json:"capsule_id"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	if err := json.Unmarshal(line, &local); err != nil {
		return "", nil, err
	}
	if local.CapsuleID != *class1.CapsuleID {
		return "", nil, fmt.Errorf("capsule_id does not match the recomputed id")
	}
	envelope, err := hex.DecodeString(local.Signature)
	if err != nil {
		return "", nil, fmt.Errorf("signature is not hex: %w", err)
	}
	result, err := verifyEnvelope(*class1.CapsuleID, envelope, keys)
	if err != nil {
		return "", nil, err
	}
	// key_id is the envelope's kid: the raw key for Ed25519, the thumbprint
	// for ML-DSA.
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(envelope); err != nil {
		return "", nil, fmt.Errorf("decode the envelope: %w", err)
	}
	kid, _ := message.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	keyID, err := hex.DecodeString(local.KeyID)
	if err != nil || len(kid) == 0 || !bytes.Equal(keyID, kid) {
		return "", nil, fmt.Errorf("key_id is not the key that signed the envelope")
	}
	return *class1.CapsuleID, result.PublicKey, nil
}

// verifyEnvelope is agent-action-capsule's verification, with the ML-DSA keys
// among keys as its candidates.
func verifyEnvelope(capsuleID string, data []byte, keys [][]byte) (envelope.VerificationResult, error) {
	var candidates []cosekey.Key
	for _, key := range keys {
		switch len(key) {
		case mldsa.MLDSA65PublicKeySize:
			candidates = append(candidates, cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65, Pub: key})
		case mldsa.MLDSA87PublicKeySize:
			candidates = append(candidates, cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA87, Pub: key})
		}
	}
	result := envelope.VerifyWithKeys(capsuleID, data, candidates)
	if !result.OK {
		parts := make([]string, 0, len(result.Findings))
		for _, finding := range result.Findings {
			parts = append(parts, finding.Code+": "+finding.Detail)
		}
		return result, fmt.Errorf("Producer Envelope verification failed: %s", strings.Join(parts, "; "))
	}
	return result, nil
}

// blockFields are the members a producer can put in the block (BuildBlock,
// and Python's capsule_emit.otel.allowlist.BLOCK_FIELDS).
var blockFields = map[string]bool{
	"trace_id": true, "span_id": true, "parent_span_id": true, "trace_flags": true,
	"tracestate_digest": true, "span_name": true, "resource": true, "semconv": true,
}

var (
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	traceFlagsPattern = regexp.MustCompile(`^[0-9a-f]{2}$`)
)

// RecordBlockProblems reads the `org.agentactioncapsule.otel` block of one
// record line. present says the record carries the block member at all (a
// JSON null included); problems is BlockProblems of its value. A line that
// is not a JSON object with that member is reported as not present: whether
// the record itself is valid is VerifyRecord's question, not this one's.
func RecordBlockProblems(line []byte) (present bool, problems []string) {
	block, present, decoded := recordBlock(line)
	switch {
	case !present:
		return false, nil
	case !decoded:
		return true, []string{"block_not_object"}
	}
	return true, BlockProblems(block)
}

// recordBlock reads the block's decoded value from one record line. present
// says the record carries the member; decoded is false when its value is not
// decodable JSON.
func recordBlock(line []byte) (block any, present, decoded bool) {
	// Members are matched by their exact names, as the verifier matches them,
	// not case-insensitively as encoding/json matches struct fields.
	raw := json.RawMessage(line)
	for _, key := range []string{"model_attestation", "compute_attestation", BlockKey} {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return nil, false, false
		}
		if raw, present = object[key]; !present {
			return nil, false, false
		}
	}
	// UseNumber keeps an out-of-range number a json.Number, so a numeric id
	// reads as a malformed id rather than as an undecodable block.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&block); err != nil {
		return nil, true, false
	}
	return block, true, true
}

// BlockProblems says what is wrong with a sealed block (a decoded JSON
// value), as sorted problem codes; none when a producer could have sealed it.
// The checks are BuildBlock's, read back: each id is lowercase hex of its
// W3C length and not all zeros (validID's check, on the value as sealed) or a
// SHA-256 digest; the ids are all clear or all digest, and span_name, a
// non-empty string, appears only with clear ids; trace_flags is 2 and
// tracestate_digest 64 lowercase hex; tracestate never appears in clear and
// no member outside blockFields appears; a non-empty semconv names its source
// as a string and holds at least one attribute, each a row of the allow-list
// a producer emits (any conditional row, since a reader cannot know which the
// deployment admitted), a digest-only row holding a digest and any other a
// clear value; every resource member is a clear-safe row holding a clear
// value. A clear value is what clearValue writes: a string, a bool, an
// integer within +/-(2^53-1), or an array of those.
//
// A reader does not use a block with problems, and they never change the
// record's verification verdict. The codes never carry the offending value.
// Python's capsule_emit.otel.block.block_problems returns the same codes;
// test-vectors/otel/malformed pins both.
func BlockProblems(value any) []string {
	block, ok := value.(map[string]any)
	if !ok {
		return []string{"block_not_object"}
	}
	found := map[string]bool{}
	forms := map[string]bool{}
	for _, field := range []struct {
		name    string
		pattern *regexp.Regexp
	}{{"trace_id", traceIDPattern}, {"span_id", spanIDPattern}, {"parent_span_id", spanIDPattern}} {
		raw, present := block[field.name]
		if !present && field.name == "parent_span_id" {
			continue
		}
		form := idForm(raw, field.pattern)
		if form == "" {
			found[field.name+"_malformed"] = true
		} else {
			forms[form] = true
		}
	}
	if raw, present := block["trace_flags"]; present && !matches(raw, traceFlagsPattern) {
		found["trace_flags_malformed"] = true
	}
	if raw, present := block["tracestate_digest"]; present && !matches(raw, digestPattern) {
		found["tracestate_digest_malformed"] = true
	}
	if raw, present := block["span_name"]; present {
		forms["clear"] = true
		if name, ok := raw.(string); !ok || name == "" {
			found["span_name_malformed"] = true
		}
	}
	if len(forms) > 1 {
		found["mixed_id_forms"] = true
	}
	for key := range block {
		switch {
		case key == "tracestate":
			found["tracestate_in_clear"] = true
		case !blockFields[key]:
			found["block_member_not_allowed"] = true
		}
	}
	if raw, present := block["semconv"]; present {
		semconvProblems(raw, found)
	}
	if raw, present := block["resource"]; present {
		resource, ok := raw.(map[string]any)
		if !ok || len(resource) == 0 {
			found["resource_malformed"] = true
		}
		for key, value := range resource {
			if resourceAttributes[key] != ClearSafe {
				found["resource_member_not_allowed"] = true
			} else if !isClearValue(value) {
				found["resource_malformed"] = true
			}
		}
	}
	problems := make([]string, 0, len(found))
	for code := range found {
		problems = append(problems, code)
	}
	sort.Strings(problems)
	return problems
}

func semconvProblems(raw any, found map[string]bool) {
	semconv, ok := raw.(map[string]any)
	_, hasSource := semconv["source"]
	// A producer writes semconv only with at least one attribute.
	if !ok || len(semconv) == 0 || (len(semconv) == 1 && hasSource) {
		found["semconv_malformed"] = true
		return
	}
	if _, ok := semconv["source"].(string); !ok {
		found["semconv_malformed"] = true
	}
	for key, value := range semconv {
		if key == "source" {
			continue
		}
		switch semconvAttributes[key] {
		case ClearSafe, ClearSafeConditional:
			if !isClearValue(value) {
				found["semconv_malformed"] = true
			}
		case DigestOnly:
			if !matches(value, digestPattern) {
				found["semconv_malformed"] = true
			}
		default:
			found["semconv_member_not_allowed"] = true
		}
	}
}

// isClearValue reports whether value (decoded from JSON) is one clearValue
// can write. A number must be an integer within +/-(2^53-1): floats are
// written as strings.
func isClearValue(value any) bool {
	switch v := value.(type) {
	case string, bool:
		return true
	case json.Number:
		n, err := v.Int64()
		return err == nil && n >= -maxSafeInteger && n <= maxSafeInteger
	case float64:
		return v == math.Trunc(v) && math.Abs(v) <= maxSafeInteger
	case []any:
		for _, item := range v {
			if !isClearValue(item) {
				return false
			}
		}
		return true
	}
	return false
}

const maxSafeInteger = 1<<53 - 1

// idForm is "clear" or "digest" for an id a producer could have sealed, else "".
func idForm(raw any, pattern *regexp.Regexp) string {
	value, ok := raw.(string)
	switch {
	case !ok:
		return ""
	case digestPattern.MatchString(value):
		return "digest"
	case pattern.MatchString(value) && strings.Trim(value, "0") != "":
		return "clear"
	}
	return ""
}

func matches(raw any, pattern *regexp.Regexp) bool {
	value, ok := raw.(string)
	return ok && pattern.MatchString(value)
}
