// SPDX-License-Identifier: Apache-2.0

package emit

import (
	"crypto/mldsa"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyEnvelopeWithKeys(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	sealed, err := Seal(SealInput{
		Capsule:  Input{ActionType: ActionTypeFYI, Operator: "o", Developer: "d", ActionID: "a", Timestamp: time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)},
		Identity: identity,
	})
	require.NoError(t, err)

	result, err := VerifyEnvelopeWithKeys(sealed.CapsuleID, sealed.Envelope, identity.PublicKey())
	require.NoError(t, err)
	assert.Equal(t, identity.PublicKey(), result.PublicKey)
	_, err = VerifyEnvelope(sealed.CapsuleID, sealed.Envelope)
	assert.ErrorContains(t, err, "envelope_key_unresolved")
	_, err = VerifyEnvelopeWithKeys(sealed.CapsuleID, sealed.Envelope, make([]byte, 1312))
	assert.ErrorContains(t, err, "1312 bytes")
}
