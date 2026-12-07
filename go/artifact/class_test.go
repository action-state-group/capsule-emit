package artifact_test

import (
	"crypto/ed25519"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"os"
	"testing"

	"github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	"github.com/action-state-group/capsule-emit/go/artifact/memory"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type classChoice struct {
	Name      string  `json:"name"`
	Writer    string  `json:"writer"`
	CapsuleID string  `json:"capsule_id"`
	Body      []byte  `json:"body"`
	Signature *string `json:"signature"`
	KeyID     *string `json:"key_id"`
	Envelope  string  `json:"envelope"`
	Content   string  `json:"content"`
	Expect    string  `json:"expect"`
}

func envelopeValidity(v classChoice) string {
	if v.Signature == nil && v.KeyID == nil {
		return "absent"
	}
	signature := ""
	if v.Signature != nil {
		signature = *v.Signature
	}
	envelope, err := hex.DecodeString(signature)
	if err != nil {
		return "undecodable"
	}
	var tag cbor.RawTag
	var members []cbor.RawMessage
	if cbor.Unmarshal(envelope, &tag) != nil || tag.Number != 18 || cbor.Unmarshal(tag.Content, &members) != nil || len(members) != 4 {
		return "undecodable"
	}
	verified, err := emit.VerifyEnvelope(v.CapsuleID, envelope)
	if err != nil || v.KeyID == nil || hex.EncodeToString(verified.PublicKey) != *v.KeyID {
		return "failed"
	}
	return "verified"
}

func contentValidity(v classChoice) string {
	record := artifact.Record{CapsuleID: v.CapsuleID, Capsule: v.Body}
	decoded, err := emit.DecodePayload(v.Body)
	padding := err == nil && decoded["record_type"] == artifact.PaddingRecordType
	if !padding {
		record.Class = artifact.ClassUnsignedCapsule
	}
	if artifact.VerifyContent(record) != nil {
		return "invalid"
	}
	if padding {
		return "padding"
	}
	return "capsule"
}

// TestClassChoiceVectors checks signature validity and content validity
// separately, then that an admitting store accepts the expected class. Picking
// the class is the ledger writer's job, not the store's.
func TestClassChoiceVectors(t *testing.T) {
	data, err := os.ReadFile("artifacttest/vectors.json")
	require.NoError(t, err)
	var vectors struct {
		Keys        map[string]string `json:"keys"`
		ClassChoice []classChoice     `json:"class_choice"`
	}
	require.NoError(t, jsonv2.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.ClassChoice)
	trusted, err := hex.DecodeString(vectors.Keys["trusted"])
	require.NoError(t, err)
	for _, v := range vectors.ClassChoice {
		t.Run(v.Name, func(t *testing.T) {
			if v.Writer == "capsule" {
				assert.Equal(t, v.Envelope, envelopeValidity(v))
				assert.Equal(t, v.Content, contentValidity(v))
			}
			if v.Expect == "refused" {
				assert.Equal(t, "failed", v.Envelope)
				return
			}
			record := artifact.Record{CapsuleID: v.CapsuleID, Capsule: v.Body, Class: artifact.Class(v.Expect)}
			if record.Class == artifact.ClassCapsule {
				envelope, err := hex.DecodeString(*v.Signature)
				require.NoError(t, err)
				record.ProducerEnvelope = envelope
			}
			store, err := memory.New("conformance", []ed25519.PublicKey{trusted}, artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry))
			require.NoError(t, err)
			require.NoError(t, store.Put(t.Context(), record))
			got, err := store.Get(t.Context(), v.CapsuleID)
			require.NoError(t, err)
			assert.Empty(t, artifacttest.Diff(record, got))
		})
	}
}

func TestVerifyOptions(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	key, err := hex.DecodeString(v.Keys["trusted"])
	require.NoError(t, err)
	trusted := []ed25519.PublicKey{key}
	for _, name := range []string{"class.entry", "class.unsigned"} {
		_, err := artifact.Verify(v.Records[name], trusted)
		require.ErrorIs(t, err, artifact.ErrUnsupported, name)
	}
	results, err := artifact.Verify(v.Records["class.entry"], trusted, artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	assert.Empty(t, results)
	results, err = artifact.Verify(v.Records["class.unsigned"], trusted, artifact.Admit(artifact.ClassUnsignedCapsule))
	require.NoError(t, err)
	assert.True(t, results["payload"].Verified)

	untrusted := v.Records["untrusted"]
	_, err = artifact.Verify(untrusted, nil)
	require.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	_, err = artifact.Verify(untrusted, nil, artifact.AnySigner())
	require.NoError(t, err)
	_, err = artifact.Verify(untrusted, trusted, artifact.AnySigner())
	require.ErrorIs(t, err, artifact.ErrInvalid, "pinned keys are never ignored")
	broken := untrusted
	broken.ProducerEnvelope = []byte("not an envelope")
	_, err = artifact.Verify(broken, nil, artifact.AnySigner())
	require.ErrorIs(t, err, artifact.ErrInvalid)
	_, err = artifact.Verify(untrusted, trusted, artifact.Admit("archived"))
	require.ErrorIs(t, err, artifact.ErrInvalid)
}

// A wire or stored class written as "" names no class.
func TestClassDecoding(t *testing.T) {
	for _, c := range []struct {
		line string
		want artifact.Class
	}{
		{`{}`, ""}, {`{"class":"capsule"}`, ""}, {`{"class":"entry"}`, artifact.ClassEntry},
	} {
		var r artifact.Record
		require.NoError(t, jsonv2.Unmarshal([]byte(c.line), &r), c.line)
		assert.Equal(t, c.want, r.Class, c.line)
	}
	var empty artifact.Record
	require.NoError(t, jsonv2.Unmarshal([]byte(`{"class":""}`), &empty))
	assert.False(t, empty.Class.IsZero())
	assert.False(t, artifact.StoredClass("").IsZero())
	for _, line := range []string{`{"class":null}`, `{"class":1}`} {
		var r artifact.Record
		assert.Error(t, jsonv2.Unmarshal([]byte(line), &r), line)
	}
}

func TestNilOptionIsInvalid(t *testing.T) {
	_, err := artifact.NewConfig("ns", nil, artifact.AnySigner(), nil)
	require.ErrorIs(t, err, artifact.ErrInvalid)
}
