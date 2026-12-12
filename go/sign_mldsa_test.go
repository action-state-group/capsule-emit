package emit

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// stubSigner claims an algorithm and signs nothing.
type stubSigner struct {
	algorithm cose.Algorithm
	signature []byte
}

func (s stubSigner) Algorithm() cose.Algorithm              { return s.algorithm }
func (s stubSigner) Sign(io.Reader, []byte) ([]byte, error) { return s.signature, nil }

func mldsaIdentity(t *testing.T, algorithm cose.Algorithm, seedByte byte) SigningIdentity {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsaParameters(algorithm), bytes.Repeat([]byte{seedByte}, 32))
	require.NoError(t, err)
	constructor := NewMLDSA65SigningIdentity
	if algorithm == AlgorithmMLDSA87 {
		constructor = NewMLDSA87SigningIdentity
	}
	identity, err := constructor(key)
	require.NoError(t, err)
	return identity
}

func candidate(identity SigningIdentity) cosekey.Key {
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
}

func TestMLDSASealVerifiesWithTheAACVerifier(t *testing.T) {
	cnsa2, err := mldsaIdentity(t, AlgorithmMLDSA87, 3).WithCNSA2()
	require.NoError(t, err)
	tests := []struct {
		name     string
		identity SigningIdentity
		hash     crypto.Hash
	}{
		{"ML-DSA-65", mldsaIdentity(t, AlgorithmMLDSA65, 1), crypto.SHA256},
		{"ML-DSA-87", mldsaIdentity(t, AlgorithmMLDSA87, 2), crypto.SHA256},
		{"ML-DSA-87 CNSA 2.0", cnsa2, crypto.SHA384},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			identity := test.identity
			assert.Equal(t, cosekey.Thumbprint(candidate(identity), test.hash), identity.KeyID())

			result, err := Seal(SealInput{Capsule: validInput(), Payload: map[string]any{"ok": true}, Identity: identity})
			require.NoError(t, err)

			verified := upstreamenvelope.VerifyWithKeys(result.CapsuleID, result.Envelope, []cosekey.Key{candidate(identity)})
			require.True(t, verified.OK, "%v", verified.Findings)
			assert.Equal(t, int64(identity.Algorithm()), verified.Alg)
			assert.Equal(t, identity.PublicKey(), verified.PublicKey)

			other := candidate(mldsaIdentity(t, identity.Algorithm(), 9))
			for _, candidates := range [][]cosekey.Key{{other}, nil} {
				refused := upstreamenvelope.VerifyWithKeys(result.CapsuleID, result.Envelope, candidates)
				assert.False(t, refused.OK)
				require.Len(t, refused.Findings, 1)
				assert.Equal(t, "envelope_key_unresolved", refused.Findings[0].Code)
			}
		})
	}
}

func TestSigningIdentityAccessorsReturnCopies(t *testing.T) {
	identity := mldsaIdentity(t, AlgorithmMLDSA65, 1)
	publicKey, keyID := identity.PublicKey(), identity.KeyID()
	publicKey[0]++
	keyID[0]++
	assert.NotEqual(t, publicKey, identity.PublicKey())
	assert.NotEqual(t, keyID, identity.KeyID())

	seed := make([]byte, ed25519.SeedSize)
	ed, err := NewEd25519SigningIdentity(ed25519.NewKeyFromSeed(seed))
	require.NoError(t, err)
	assert.Equal(t, cose.AlgorithmEdDSA, ed.Algorithm())
	assert.Equal(t, ed.PublicKey(), ed.KeyID())
}

func TestProducerProtectedHeaders(t *testing.T) {
	contentType := "03" + "7823" + hex.EncodeToString([]byte(ContentType))
	kid32 := bytes.Repeat([]byte{0xaa}, 32)
	kid48 := bytes.Repeat([]byte{0xbb}, 48)
	long := bytes.Repeat([]byte{0xcc}, 300)
	tests := []struct {
		name      string
		algorithm cose.Algorithm
		kid       []byte
		want      string
	}{
		{"EdDSA", cose.AlgorithmEdDSA, kid32, "584c" + "a3" + contentType + "045820" + hex.EncodeToString(kid32) + "0127"},
		{"ML-DSA-65", AlgorithmMLDSA65, kid32, "584d" + "a3" + contentType + "045820" + hex.EncodeToString(kid32) + "013830"},
		{"ML-DSA-87 CNSA 2.0", AlgorithmMLDSA87, kid48, "585d" + "a3" + contentType + "045830" + hex.EncodeToString(kid48) + "013831"},
		// Past 255 bytes the byte string length takes two bytes.
		{"long header", AlgorithmMLDSA87, long, "59015a" + "a3" + contentType + "0459012c" + hex.EncodeToString(long) + "013831"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := producerProtectedHeaders(test.algorithm, test.kid)
			require.NoError(t, err)
			assert.Equal(t, test.want, hex.EncodeToString(got))
		})
	}
}

func TestSigningIdentityRefusals(t *testing.T) {
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	key87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	_, err = NewMLDSA65SigningIdentity(nil)
	assert.ErrorContains(t, err, "ML-DSA-65 private key")
	_, err = NewMLDSA65SigningIdentity(new(mldsa.PrivateKey))
	assert.ErrorContains(t, err, "ML-DSA-65 private key")
	_, err = NewMLDSA87SigningIdentity(new(mldsa.PrivateKey))
	assert.ErrorContains(t, err, "ML-DSA-87 private key")
	_, err = NewMLDSA65SigningIdentity(key87)
	assert.ErrorContains(t, err, "ML-DSA-65 private key")
	_, err = NewMLDSA87SigningIdentity(key65)
	assert.ErrorContains(t, err, "ML-DSA-87 private key")

	for _, algorithm := range []cose.Algorithm{cose.AlgorithmES256, cose.Algorithm(-48), cose.Algorithm(-19)} {
		_, err = NewSigningIdentity(stubSigner{algorithm: algorithm}, key65.PublicKey().Bytes())
		assert.ErrorContains(t, err, "must use EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)")
	}
	_, err = NewSigningIdentity(stubSigner{algorithm: cose.AlgorithmEdDSA}, key65.PublicKey().Bytes())
	assert.ErrorContains(t, err, "wrong size")
	_, err = NewSigningIdentity(stubSigner{algorithm: AlgorithmMLDSA65}, key87.PublicKey().Bytes())
	assert.ErrorContains(t, err, "does not fit")
	_, err = NewSigningIdentity(stubSigner{algorithm: AlgorithmMLDSA87}, make([]byte, ed25519.PublicKeySize))
	assert.ErrorContains(t, err, "does not fit")

	ed, err := NewEd25519SigningIdentity(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	require.NoError(t, err)
	for _, identity := range []SigningIdentity{{}, ed, mldsaIdentity(t, AlgorithmMLDSA65, 1)} {
		_, err = identity.WithCNSA2()
		assert.ErrorContains(t, err, "ML-DSA-87")
	}
}

func TestMLDSASelfCheckRefusesAWrongSignature(t *testing.T) {
	built := mustBuild(t, validInput())

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity := mldsaIdentity(t, AlgorithmMLDSA65, 1)
	wrongPair, err := NewSigningIdentity(identity.signer, other.PublicKey().Bytes())
	require.NoError(t, err)
	_, err = Sign(built, wrongPair)
	assert.ErrorContains(t, err, "does not match public key")
	assert.ErrorContains(t, err, "envelope_signature_invalid")

	short, err := NewSigningIdentity(stubSigner{algorithm: AlgorithmMLDSA65, signature: []byte("short")}, other.PublicKey().Bytes())
	require.NoError(t, err)
	_, err = Sign(built, short)
	assert.ErrorContains(t, err, "envelope_signature_invalid")
}

// TestMLDSAOfficialVectors runs agent-action-capsule's envelope vectors: the
// verifier signing relies on gives every expected verdict, and this package
// derives each valid ML-DSA envelope's kid from its public key.
func TestMLDSAOfficialVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(upstreamRepository(t), "vectors", "pq-mldsa", "envelope", "vectors.json"))
	require.NoError(t, err)
	var corpus struct {
		Count int `json:"count"`
		Cases []struct {
			Name      string   `json:"name"`
			CapsuleID string   `json:"capsule_id"`
			Envelope  string   `json:"envelope"`
			Keys      []string `json:"keys"`
			Expected  struct {
				OK           bool     `json:"ok"`
				FindingCodes []string `json:"finding_codes"`
				PublicKeyHex *string  `json:"public_key_hex"`
			} `json:"expected"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &corpus))
	require.NotEmpty(t, corpus.Cases)
	require.Len(t, corpus.Cases, corpus.Count)

	derived := 0
	for _, vector := range corpus.Cases {
		envelope, err := hex.DecodeString(vector.Envelope)
		require.NoError(t, err, vector.Name)
		var keys []cosekey.Key
		for _, encoded := range vector.Keys {
			raw, err := hex.DecodeString(encoded)
			require.NoError(t, err, vector.Name)
			key, err := cosekey.Parse(raw)
			require.NoError(t, err, vector.Name)
			keys = append(keys, key)
		}
		result := upstreamenvelope.VerifyWithKeys(vector.CapsuleID, envelope, keys)
		assert.Equal(t, vector.Expected.OK, result.OK, vector.Name)
		codes := []string{}
		for _, finding := range result.Findings {
			codes = append(codes, finding.Code)
		}
		assert.Equal(t, vector.Expected.FindingCodes, codes, vector.Name)
		if !result.OK || result.Alg == int64(cose.AlgorithmEdDSA) {
			continue
		}
		identity, err := NewSigningIdentity(stubSigner{algorithm: cose.Algorithm(result.Alg)}, result.PublicKey)
		require.NoError(t, err, vector.Name)
		var message cose.Sign1Message
		require.NoError(t, message.UnmarshalCBOR(envelope), vector.Name)
		kid, ok := message.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
		require.True(t, ok, vector.Name)
		if len(kid) == 48 {
			identity, err = identity.WithCNSA2()
			require.NoError(t, err, vector.Name)
		}
		assert.Equal(t, kid, identity.KeyID(), vector.Name)
		derived++
	}
	assert.Equal(t, 3, derived)
}

// TestMLDSACrossRuntime holds Go to the bytes Python signs for the same key and
// Capsule ID, and verifies the envelope Python produced.
func TestMLDSACrossRuntime(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "producer-mldsa", "envelopes.json"))
	require.NoError(t, err)
	var fixture struct {
		Cases []struct {
			Name           string `json:"name"`
			Alg            int64  `json:"alg"`
			CNSA2          bool   `json:"cnsa2"`
			SeedHex        string `json:"seed_hex"`
			CapsuleID      string `json:"capsule_id"`
			KidHex         string `json:"kid_hex"`
			ProtectedHex   string `json:"protected_hex"`
			SigStructure   string `json:"sig_structure_hex"`
			PythonEnvelope string `json:"python_envelope_hex"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &fixture))
	require.Len(t, fixture.Cases, 3)

	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			algorithm := cose.Algorithm(test.Alg)
			seed, err := hex.DecodeString(test.SeedHex)
			require.NoError(t, err)
			key, err := mldsa.NewPrivateKey(mldsaParameters(algorithm), seed)
			require.NoError(t, err)
			identity, err := newMLDSASigningIdentity(algorithm, key)
			require.NoError(t, err)
			if test.CNSA2 {
				identity, err = identity.WithCNSA2()
				require.NoError(t, err)
			}
			assert.Equal(t, test.KidHex, hex.EncodeToString(identity.KeyID()))

			payload, err := hex.DecodeString(test.CapsuleID)
			require.NoError(t, err)
			ours, err := signCapsuleID(payload, identity)
			require.NoError(t, err)
			theirs, err := hex.DecodeString(test.PythonEnvelope)
			require.NoError(t, err)
			for _, envelope := range [][]byte{ours, theirs} {
				var message cose.Sign1Message
				require.NoError(t, message.UnmarshalCBOR(envelope))
				var protected []byte
				require.NoError(t, cbor.Unmarshal(message.Headers.RawProtected, &protected))
				assert.Equal(t, test.ProtectedHex, hex.EncodeToString(protected))
				assert.Equal(t, payload, message.Payload)
				toBeSigned, err := cbor.Marshal([]any{"Signature1", protected, []byte{}, message.Payload})
				require.NoError(t, err)
				assert.Equal(t, test.SigStructure, hex.EncodeToString(toBeSigned))
				verified := upstreamenvelope.VerifyWithKeys(test.CapsuleID, envelope, []cosekey.Key{candidate(identity)})
				assert.True(t, verified.OK, "%v", verified.Findings)
			}
		})
	}
}

func TestGenerateSigningIdentityIsMLDSA65AndRestorable(t *testing.T) {
	identity, privateKey, err := GenerateSigningIdentity()
	require.NoError(t, err)
	assert.Equal(t, AlgorithmMLDSA65, identity.Algorithm())

	restored, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), privateKey.Bytes())
	require.NoError(t, err)
	again, err := NewMLDSA65SigningIdentity(restored)
	require.NoError(t, err)
	assert.Equal(t, identity.KeyID(), again.KeyID())

	other, _, err := GenerateSigningIdentity()
	require.NoError(t, err)
	assert.NotEqual(t, identity.KeyID(), other.KeyID())
}
