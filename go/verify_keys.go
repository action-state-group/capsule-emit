// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"strings"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
)

// VerifyEnvelopeWithKeys is VerifyEnvelope with the raw public keys that
// resolve an ML-DSA envelope, which names its key by thumbprint: ML-DSA-65 or
// ML-DSA-87 keys by their length. An Ed25519 envelope carries its key, so an
// Ed25519 key may be listed and is not needed; any other length is an error.
// A supplied key only resolves a signature: whether the signer is authorized is
// the caller's separate decision about result.PublicKey.
func VerifyEnvelopeWithKeys(capsuleID string, data []byte, publicKeys ...[]byte) (upstreamenvelope.VerificationResult, error) {
	candidates := make([]cosekey.Key, 0, len(publicKeys))
	for _, key := range publicKeys {
		switch len(key) {
		case ed25519.PublicKeySize:
		case mldsa.MLDSA65PublicKeySize:
			candidates = append(candidates, cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA65, Pub: key})
		case mldsa.MLDSA87PublicKeySize:
			candidates = append(candidates, cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA87, Pub: key})
		default:
			return upstreamenvelope.VerificationResult{}, fmt.Errorf("a public key is an Ed25519, ML-DSA-65 or ML-DSA-87 key, not %d bytes", len(key))
		}
	}
	result := upstreamenvelope.VerifyWithKeys(capsuleID, data, candidates)
	if !result.OK {
		parts := make([]string, 0, len(result.Findings))
		for _, finding := range result.Findings {
			parts = append(parts, finding.Code+": "+finding.Detail)
		}
		return result, fmt.Errorf("Producer Envelope verification failed: %s", strings.Join(parts, "; "))
	}
	return result, nil
}
