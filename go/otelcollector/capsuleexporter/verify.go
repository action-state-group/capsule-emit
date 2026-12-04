// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"

	emit "github.com/action-state-group/capsule-emit/go"
)

// VerifyRecord checks one record the exporter wrote: AAC Class 1 over the
// Capsule (emit.VerifyCapsule), the Producer Envelope in `signature` over the
// recomputed capsule_id (emit.VerifyEnvelope), and that the envelope's
// signing key is the record's `key_id` and, when trusted is not nil, that
// key. It returns the capsule_id.
func VerifyRecord(line []byte, trusted ed25519.PublicKey) (string, error) {
	class1, err := emit.VerifyCapsule(line)
	if err != nil {
		return "", err
	}
	if class1.CapsuleID == nil {
		return "", fmt.Errorf("capsule_id not computable")
	}
	var local struct {
		CapsuleID string `json:"capsule_id"`
		Signature string `json:"signature"`
		KeyID     string `json:"key_id"`
	}
	if err := json.Unmarshal(line, &local); err != nil {
		return "", err
	}
	if local.CapsuleID != *class1.CapsuleID {
		return "", fmt.Errorf("capsule_id does not match the recomputed id")
	}
	envelope, err := hex.DecodeString(local.Signature)
	if err != nil {
		return "", fmt.Errorf("signature is not hex: %w", err)
	}
	result, err := emit.VerifyEnvelope(*class1.CapsuleID, envelope)
	if err != nil {
		return "", err
	}
	keyID, err := hex.DecodeString(local.KeyID)
	if err != nil || !bytes.Equal(keyID, result.PublicKey) {
		return "", fmt.Errorf("key_id is not the key that signed the envelope")
	}
	if trusted != nil && !bytes.Equal(trusted, result.PublicKey) {
		return "", fmt.Errorf("envelope is not signed by the trusted key")
	}
	return *class1.CapsuleID, nil
}
