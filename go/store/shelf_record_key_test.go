// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShelfRecordKeyOfAnEd25519Shelf(t *testing.T) {
	f := newShelfFixture(t)
	shelf := f.open(t)
	key := shelf.RecordKey()
	assert.Equal(t, cosekey.KtyOKP, key.Kty)
	assert.Equal(t, cosekey.AlgEdDSA, key.Alg)
	assert.Equal(t, []byte(f.cfg.Signer.PublicKey()), key.Pub)

	// The key it names is the one a record it seals verifies under.
	assertRecordVerifiesUnder(t, shelf, key)
}

func TestShelfRecordKeyOfAnMLDSAShelf(t *testing.T) {
	for name, identity := range map[string]emit.SigningIdentity{
		"ML-DSA-65": mldsaIdentity(t, 1),
		"ML-DSA-87": mldsa87Identity(t, 2, false),
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelfFixture(t)
			originals, err := OpenOriginalsFileWithOptions(context.Background(), filepath.Join(t.TempDir(), "o.jsonl"), "profile", nil, artifact.TrustMLDSA(identity.PublicKey()))
			require.NoError(t, err)
			f.cfg.Originals, f.cfg.RecordIdentity = originals, &identity
			shelf := f.open(t)
			key := shelf.RecordKey()
			assert.Equal(t, candidateKey(identity), key)
			assertRecordVerifiesUnder(t, shelf, key)

			// The caller's copy is its own.
			key.Pub[0] ^= 1
			assert.Equal(t, identity.PublicKey(), shelf.RecordKey().Pub)
		})
	}
}

func assertRecordVerifiesUnder(t *testing.T, shelf *Shelf, key cosekey.Key) {
	t.Helper()
	book := mustOpenBook(t, shelf, "deal/deal-a")
	record := mustAppend(t, book, observation("a", "a1"))
	stored, err := book.store.GetRecord(context.Background(), record.RecordID)
	require.NoError(t, err)
	var keys [][]byte
	if key.Kty == cosekey.KtyAKP {
		keys = [][]byte{key.Pub}
	}
	verified, err := emit.VerifyEnvelopeWithKeys(record.RecordID, stored.Envelope, keys...)
	require.NoError(t, err)
	assert.Equal(t, key.Pub, []byte(verified.PublicKey))
}
