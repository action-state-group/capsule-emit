// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	"github.com/action-state-group/capsule-emit/go/artifact/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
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

const storedKeyName = "producer_public_key"

func withStoredKey(record artifact.Record, a artifact.Artifact) artifact.Record {
	a.Name = storedKeyName
	record.Artifacts = append(append([]artifact.Artifact(nil), record.Artifacts...), a)
	return record
}

func present(key []byte) artifact.Artifact {
	return artifact.Artifact{Content: key, State: artifact.Present}
}

func TestResolveStoredKeys(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			record, key, other := mldsaRecord(t, params, false)
			ed, _, err := ed25519.GenerateKey(nil)
			require.NoError(t, err)
			trusted := []ed25519.PublicKey{ed}
			on := artifact.ResolveStoredKeys()
			good := withStoredKey(record, present(key))
			wrong := withStoredKey(record, present(other))

			_, err = artifact.Verify(good, nil, on, artifact.AnySigner())
			require.NoError(t, err)
			_, err = artifact.Verify(good, nil, on, artifact.TrustMLDSA(key))
			require.NoError(t, err)
			_, err = artifact.Verify(good, trusted, on)
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner, "a stored key authorizes nothing")
			_, err = artifact.Verify(good, trusted, on, artifact.TrustMLDSA(other))
			assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)

			_, err = artifact.Verify(wrong, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "the right key never covers a wrong stored one")
			_, err = artifact.Verify(withStoredKey(record, present([]byte("short"))), nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(withStoredKey(record, present(make([]byte, 32))), nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "an Ed25519-sized stored key resolves nothing")

			// Only a present, unbound artifact is a stored key.
			bound := withStoredKey(record, artifact.Artifact{Content: key, Binding: artifact.PayloadDigest, State: artifact.Present})
			_, err = artifact.Verify(bound, nil, on, artifact.TrustMLDSA(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid, "a bound key is refused, not skipped")
			_, err = artifact.Verify(bound, trusted, on, artifact.ResolveKeys(key))
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(withStoredKey(wrong, present(key)), trusted, on)
			assert.ErrorIs(t, err, artifact.ErrInvalid, "two stored keys")
			purged := withStoredKey(record, artifact.Artifact{State: artifact.Purged, ContentSHA256: strings.Repeat("0", 64)})
			_, err = artifact.Verify(purged, nil, on, artifact.TrustMLDSA(key))
			require.NoError(t, err, "a purged key falls back to the caller's")
			_, err = artifact.Verify(purged, nil, on, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)

			// Off by default: the stored key is an ordinary attachment.
			_, err = artifact.Verify(good, nil, artifact.AnySigner())
			assert.ErrorIs(t, err, artifact.ErrInvalid)
			_, err = artifact.Verify(wrong, nil, artifact.TrustMLDSA(key))
			require.NoError(t, err)
		})
	}
}

func TestResolveStoredKeysOtherRecords(t *testing.T) {
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	on := artifact.ResolveStoredKeys()

	edRecord, edKey := testutil.Record(t, "ed")
	_, err := artifact.Verify(withStoredKey(edRecord, present(key)), []ed25519.PublicKey{edKey}, on)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "a stored key beside an Ed25519 envelope")
	_, err = artifact.Verify(edRecord, []ed25519.PublicKey{edKey}, on)
	require.NoError(t, err)

	unsigned := record
	unsigned.Class, unsigned.ProducerEnvelope = artifact.ClassUnsignedCapsule, nil
	admit := artifact.Admit(artifact.ClassUnsignedCapsule)
	_, err = artifact.Verify(unsigned, []ed25519.PublicKey{edKey}, on, admit)
	require.NoError(t, err)
	for _, a := range []artifact.Artifact{present(key), {State: artifact.Purged, ContentSHA256: strings.Repeat("0", 64)}} {
		_, err = artifact.Verify(withStoredKey(unsigned, a), []ed25519.PublicKey{edKey}, on, admit)
		assert.ErrorIs(t, err, artifact.ErrInvalid)
	}
}

func TestResolveStoredKeysSQLStore(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	record = withStoredKey(record, present(key))
	ed, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ledger.db"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	open := func(trusted []ed25519.PublicKey, opts ...artifact.Option) *sqlite.Store {
		store, err := sqlite.New(db, "ns", trusted, opts...)
		require.NoError(t, err)
		require.NoError(t, store.Init(ctx))
		return store
	}
	require.NoError(t, open(nil, artifact.TrustMLDSA(key)).Put(ctx, record))

	_, err = open(nil, artifact.AnySigner()).Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "option off")
	reader := open(nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	got, err := reader.Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.ProducerEnvelope, got.ProducerEnvelope)
	unlisted := open([]ed25519.PublicKey{ed}, artifact.ResolveStoredKeys())
	_, err = unlisted.Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)

	require.NoError(t, unlisted.Purge(ctx, record.CapsuleID))
	assert.ErrorIs(t, reader.Put(ctx, record), artifact.ErrInvalid, "the purged record no longer verifies")
	_, err = reader.Get(ctx, record.CapsuleID)
	assert.ErrorIs(t, err, artifact.ErrInvalid, "the stored key was purged")
	keyed := open(nil, artifact.TrustMLDSA(key), artifact.ResolveStoredKeys())
	_, err = keyed.Get(ctx, record.CapsuleID)
	require.NoError(t, err)
	assert.ErrorIs(t, keyed.Put(ctx, record), artifact.ErrPurged)
}

func TestResolveStoredKeysJSONLPutAfterPurge(t *testing.T) {
	ctx := context.Background()
	record, key, _ := mldsaRecord(t, mldsa.MLDSA65(), false)
	record = withStoredKey(record, present(key))
	store, err := jsonl.New(filepath.Join(t.TempDir(), "artifacts.jsonl"), "ns", nil, artifact.AnySigner(), artifact.ResolveStoredKeys())
	require.NoError(t, err)
	require.NoError(t, store.Init(ctx))
	require.NoError(t, store.Put(ctx, record))
	require.NoError(t, store.Put(ctx, record))
	require.NoError(t, store.Purge(ctx, record.CapsuleID))
	assert.ErrorIs(t, store.Put(ctx, record), artifact.ErrInvalid, "the purged record no longer verifies")
}
