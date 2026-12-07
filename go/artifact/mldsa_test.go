// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"path/filepath"
	"testing"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mldsaRecord(t *testing.T, params mldsa.Parameters, cnsa2 bool) (artifact.Record, []byte, []byte) {
	t.Helper()
	identity := func() emit.SigningIdentity {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		build := emit.NewMLDSA65SigningIdentity
		if params == mldsa.MLDSA87() {
			build = emit.NewMLDSA87SigningIdentity
		}
		id, err := build(key)
		require.NoError(t, err)
		if cnsa2 {
			id, err = id.WithCNSA2()
			require.NoError(t, err)
		}
		return id
	}
	signer, other := identity(), identity()
	record, _ := testutil.Record(t, "mldsa")
	envelope, err := emit.Sign(emit.BuiltPayload{CapsuleID: record.CapsuleID, JSON: record.Capsule}, signer)
	require.NoError(t, err)
	record.ProducerEnvelope = envelope
	return record, signer.PublicKey(), other.PublicKey()
}

func TestMLDSARecords(t *testing.T) {
	for _, test := range []struct {
		name   string
		params mldsa.Parameters
		cnsa2  bool
	}{{"ML-DSA-65", mldsa.MLDSA65(), false}, {"ML-DSA-87", mldsa.MLDSA87(), false}, {"ML-DSA-87 CNSA 2.0", mldsa.MLDSA87(), true}} {
		t.Run(test.name, func(t *testing.T) {
			record, key, other := mldsaRecord(t, test.params, test.cnsa2)
			ed, _, err := ed25519.GenerateKey(nil)
			require.NoError(t, err)

			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(key))
			require.NoError(t, err)
			_, err = artifact.Verify(record, nil, artifact.AnySigner(), artifact.ResolveKeys(key))
			require.NoError(t, err)

			_, err = artifact.Verify(record, []ed25519.PublicKey{ed})
			assert.ErrorIs(t, err, artifact.ErrInvalid, "no key to resolve the signature")
			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(other))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "wrong key")
			_, err = artifact.Verify(record, []ed25519.PublicKey{ed}, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner, "a resolving key authorizes nothing")
			_, err = artifact.Verify(record, nil, artifact.AnySigner(), artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(record, nil, artifact.TrustMLDSA(make([]byte, 1312)))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "ML-DSA-44")
		})
	}
}

func TestMLDSAStoreWritesAndReopens(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	open := func() *jsonl.Store {
		store, err := jsonl.New(path, "ns", nil, artifact.TrustMLDSA(key))
		require.NoError(t, err)
		require.NoError(t, store.Init(ctx))
		return store
	}
	require.NoError(t, open().Put(ctx, record))
	got, err := open().Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
}
