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

	signer, other := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	resignChain(t, &chain, signer)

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

func mldsaIdentity(t *testing.T, seed byte) emit.SigningIdentity {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), append(make([]byte, 31), seed))
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	return identity
}

// resignChain re-signs every record of chain, its predecessor's close included.
func resignChain(t *testing.T, chain *WindowChain, signer emit.SigningIdentity) {
	t.Helper()
	resign := func(sr *StoredRecord) {
		envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: sr.RecordID, JSON: sr.Capsule}, signer)
		require.NoError(t, err)
		sr.Envelope = envelope
	}
	if chain.Predecessor != nil {
		resign(&chain.Predecessor.Close)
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
}

func TestAPredecessorSignedWithMLDSA(t *testing.T) {
	_, f, _, chain := convertedChain(t, nil)
	require.NotNil(t, chain.Predecessor)
	signer, other := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	// The predecessor's close and the windows share one signer, as the chain
	// requires.
	resignChain(t, &chain, signer)

	opts := VerifyChainOptions{CheckpointKey: shelfCheckpointKey(f), ProducerKeys: [][]byte{signer.PublicKey()}}
	_, findings := VerifyWindowChain(chain, opts)
	require.Empty(t, findings)
	for _, keys := range [][][]byte{nil, {other.PublicKey()}} {
		opts.ProducerKeys = keys
		_, findings = VerifyWindowChain(chain, opts)
		assert.NotEmpty(t, findings)
	}
}

func TestReportCoverageOverAnMLDSAChain(t *testing.T) {
	ctx := context.Background()
	r := newWindowReport(t)
	chain, err := r.holder.WindowChain(ctx, "2026-10", "2026-12", WindowChainOptions{})
	require.NoError(t, err)
	signer, other := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	resignChain(t, &chain, signer)
	opts := VerifyChainOptions{CheckpointKey: r.keys.Checkpoint, ProducerKeys: [][]byte{signer.PublicKey()}}

	chainRecord, err := r.requester.RecordWindowChain(ctx, chain, opts)
	require.NoError(t, err)
	var responses []string
	for i, label := range []string{"2026-10", "2026-11", "2026-12"} {
		responses = append(responses, r.answer(t, label, i+1).RecordID)
	}
	report, err := r.requester.ReportFromWindows(ctx, chainRecord.RecordID, responses, evaluateWindows(responses),
		ReportOptions{Derivation: r.pack}, VerifyChainOptions{ProducerKeys: opts.ProducerKeys})
	require.NoError(t, err)

	coverage, err := VerifyReportCoverage(report.Bundle.JSON, CoverageOptions{CheckpointKey: r.keys.Checkpoint, ProducerKeys: opts.ProducerKeys})
	require.NoError(t, err)
	assert.Empty(t, coverage.Findings)
	for _, keys := range [][][]byte{nil, {other.PublicKey()}} {
		coverage, err = VerifyReportCoverage(report.Bundle.JSON, CoverageOptions{CheckpointKey: r.keys.Checkpoint, ProducerKeys: keys})
		require.NoError(t, err)
		assert.NotEmpty(t, coverage.Findings)
	}
}
