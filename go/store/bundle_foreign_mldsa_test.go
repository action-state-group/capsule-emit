// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"testing"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func candidateKey(identity emit.SigningIdentity) cosekey.Key {
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
}

// mldsaForeign is an ML-DSA book of two records as a holder of its log
// received it.
func mldsaForeign(t *testing.T, identity emit.SigningIdentity) ([]ForeignRecord, []byte, []Record) {
	t.Helper()
	book := openConfig(t, mldsaConfig(t, newFixture(t, "book-a", 1), identity))
	mustAppend(t, book, observation("s", `{"n":1}`))
	mustAppend(t, book, observation("s", `{"n":2}`))
	return foreignOf(t, book)
}

// assertStrictOnlyWith checks the bundle's record signatures verify under
// keys, and not without them: VerifyBundle does not check them.
func assertStrictOnlyWith(t *testing.T, data []byte, keys []cosekey.Key, wrong cosekey.Key) {
	t.Helper()
	vb, err := VerifyBundle(data)
	require.NoError(t, err)
	require.NoError(t, vb.FullyVerified())
	decoded, err := decodeJSON(data)
	require.NoError(t, err)
	strict := func(keys ...cosekey.Key) aacbundle.StrictResult {
		return aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: keys}})
	}
	assert.Equal(t, aacbundle.VerdictValid, strict(keys...).Verdict)
	assert.NotEqual(t, aacbundle.VerdictValid, strict().Verdict)
	assert.NotEqual(t, aacbundle.VerdictValid, strict(wrong).Verdict)
}

func TestForeignBundleWithKeys(t *testing.T) {
	ctx := context.Background()
	for name, identity := range map[string]emit.SigningIdentity{
		"ML-DSA-65":           mldsaIdentity(t, 1),
		"ML-DSA-87":           mldsa87Identity(t, 2, false),
		"ML-DSA-87, CNSA 2.0": mldsa87Identity(t, 3, true),
	} {
		t.Run(name, func(t *testing.T) {
			records, statement, recs := mldsaForeign(t, identity)
			root := recs[0].RecordID
			key, wrong := candidateKey(identity), candidateKey(mldsaOther(t, identity))

			data, err := ForeignBundleWithKeys(ctx, statement, records, root, []cosekey.Key{key})
			require.NoError(t, err)
			assertStrictOnlyWith(t, data, []cosekey.Key{key}, wrong)

			for who, keys := range map[string][]cosekey.Key{"a wrong key": {wrong}, "no key": nil} {
				_, err = ForeignBundleWithKeys(ctx, statement, records, root, keys)
				assert.ErrorIs(t, err, ErrInvalid, who)
				assert.ErrorContains(t, err, "no candidate key matches its kid", who)
			}
			_, err = ForeignBundle(ctx, statement, records, root)
			assert.ErrorIs(t, err, ErrInvalid)
			assert.ErrorContains(t, err, "ForeignBundleWithKeys")
		})
	}
}

// Every record is carried and checked, so a log with two ML-DSA signers needs
// both keys, not only the root's.
func TestForeignBundleWithKeysNeedsEverySigner(t *testing.T) {
	ctx := context.Background()
	first, second := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	records, statement, recs := mldsaForeign(t, first)
	var c struct {
		CapsuleID string `json:"capsule_id"`
	}
	require.NoError(t, json.Unmarshal(records[1].Capsule, &c))
	var err error
	records[1].Envelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: c.CapsuleID, JSON: records[1].Capsule}, second)
	require.NoError(t, err)
	root := recs[0].RecordID
	both := []cosekey.Key{candidateKey(first), candidateKey(second)}

	data, err := ForeignBundleWithKeys(ctx, statement, records, root, both)
	require.NoError(t, err)
	assertStrictOnlyWith(t, data, both, candidateKey(mldsaIdentity(t, 99)))

	_, err = ForeignBundleWithKeys(ctx, statement, records, root, []cosekey.Key{candidateKey(first)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, c.CapsuleID)
}

// A key that resolves the envelope does not excuse a signature that is wrong.
func TestForeignBundleWithKeysRefusesABadSignature(t *testing.T) {
	identity := mldsaIdentity(t, 1)
	records, statement, recs := mldsaForeign(t, identity)
	records[1].Envelope[len(records[1].Envelope)-1] ^= 1
	_, err := ForeignBundleWithKeys(context.Background(), statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(identity)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "does not verify")
}

// An envelope of another record is refused as such, not as a missing key.
func TestForeignBundleReportsAnotherRecordsEnvelope(t *testing.T) {
	identity := mldsaIdentity(t, 1)
	records, statement, recs := mldsaForeign(t, identity)
	var err error
	// Signed over the first record's id, by a key that is not given.
	records[1].Envelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: recs[0].RecordID, JSON: records[0].Capsule}, mldsaIdentity(t, 2))
	require.NoError(t, err)
	_, err = ForeignBundleWithKeys(context.Background(), statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(identity)})
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "does not verify")
}

// An Ed25519 log needs no key, and one it does not need changes nothing.
func TestForeignBundleWithKeysLeavesEd25519Alone(t *testing.T) {
	ctx := context.Background()
	records, statement, recs := foreignOf(t, checkpointedBook(t, "foreign", 7))
	want, err := ForeignBundle(ctx, statement, records, recs[0].RecordID)
	require.NoError(t, err)
	got, err := ForeignBundleWithKeys(ctx, statement, records, recs[0].RecordID, []cosekey.Key{candidateKey(mldsaIdentity(t, 1))})
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
