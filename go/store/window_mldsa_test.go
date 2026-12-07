// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/mldsa"
	"testing"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A chain whose records an ML-DSA key signed verifies with that key supplied.
// The envelope is not part of a log leaf, so a real chain's records are
// re-signed in place.
func TestAWindowChainSignedWithMLDSA(t *testing.T) {
	r := newWindowReport(t)
	chain, err := r.holder.WindowChain(context.Background(), "2026-10", "2026-12", WindowChainOptions{})
	require.NoError(t, err)

	identity := func(seed byte) emit.SigningIdentity {
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), append(make([]byte, 31), seed))
		require.NoError(t, err)
		id, err := emit.NewMLDSA65SigningIdentity(key)
		require.NoError(t, err)
		return id
	}
	signer, other := identity(1), identity(2)
	resign := func(sr *StoredRecord) {
		if len(sr.Envelope) == 0 {
			return
		}
		envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: sr.RecordID, JSON: sr.Capsule}, signer)
		require.NoError(t, err)
		sr.Envelope = envelope
	}
	for i := range chain.Windows {
		w := &chain.Windows[i]
		resign(&w.Open)
		resign(&w.Close)
		if w.Boundary != nil {
			for j := range w.Boundary.Tail {
				resign(&w.Boundary.Tail[j].Record)
			}
		}
	}

	verify := func(keys ...[]byte) ([]VerifiedWindow, []ChainFinding) {
		return VerifyWindowChain(chain, VerifyChainOptions{CheckpointKey: r.keys.Checkpoint, ProducerKeys: keys})
	}
	verified, findings := verify(signer.PublicKey())
	require.Empty(t, findings)
	require.Len(t, verified, 3)
	for _, keys := range [][][]byte{nil, {other.PublicKey()}} {
		_, findings = verify(keys...)
		assert.NotEmpty(t, findings)
	}
}
