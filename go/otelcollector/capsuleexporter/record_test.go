// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestSealer(t *testing.T, options BlockOptions) (*Sealer, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sealer, err := NewSealer("acme", "agent@v1", key, options)
	require.NoError(t, err)
	return sealer, key
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(line, &out))
	return out
}

func TestSealRecordShapeAndVerification(t *testing.T) {
	sealer, key := newTestSealer(t, BlockOptions{})
	for _, statusError := range []bool{false, true} {
		facts := baseFacts()
		facts.Attributes = map[string]any{"http.request.method": "POST"}
		facts.StatusError = statusError
		line, err := sealer.Seal(facts)
		require.NoError(t, err)
		id, err := VerifyRecord(line, key.Public().(ed25519.PublicKey))
		require.NoError(t, err)

		record := decode(t, line)
		assert.Equal(t, id, record["capsule_id"])
		assert.Equal(t, "collector", record["provenance"])
		assert.Equal(t, "fyi", record["action_type"])
		assert.NotContains(t, record, "effect", "a telemetry tap claims no effect")
		assert.True(t, strings.HasPrefix(record["action_id"].(string), Digest("op")+"/"), "span name only as a digest")
		compute := record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)
		assert.Equal(t, Runtime, compute["runtime"])
		assert.Contains(t, compute, "agent_output_digest")
		assert.Equal(t, Digest("00f067aa0ba902b7"), compute[BlockKey].(map[string]any)["span_id"])
		assert.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)), record["key_id"])
	}
}

func TestSealStatusCommittedInOutputDigest(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{})
	facts := baseFacts()
	ok, err := sealer.Seal(facts)
	require.NoError(t, err)
	facts.StatusError = true
	failed, err := sealer.Seal(facts)
	require.NoError(t, err)
	digest := func(line []byte) any {
		return decode(t, line)["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)["agent_output_digest"]
	}
	assert.NotEqual(t, digest(ok), digest(failed))
}

func TestSealObservationAndInvalid(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{})
	facts := baseFacts()
	facts.Attributes = map[string]any{"http.request.method": "GET"}
	line, err := sealer.Seal(facts)
	require.NoError(t, err)
	assert.Nil(t, line)

	facts = baseFacts()
	facts.SpanID = "0000000000000000"
	_, err = sealer.Seal(facts)
	var invalid *invalidSpanError
	require.ErrorAs(t, err, &invalid)
}

func TestSealClearTraceContextAndUnnamedSpan(t *testing.T) {
	sealer, _ := newTestSealer(t, BlockOptions{ClearTraceContext: true})
	facts := baseFacts()
	facts.Name = ""
	line, err := sealer.Seal(facts)
	require.NoError(t, err)
	record := decode(t, line)
	assert.True(t, strings.HasPrefix(record["action_id"].(string), "unknown/"))
	block := record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)[BlockKey].(map[string]any)
	assert.Equal(t, "00f067aa0ba902b7", block["span_id"])
	assert.NotContains(t, block, "span_name", "an empty name is not carried")
}

func TestVerifyRecordRejectsTampering(t *testing.T) {
	sealer, key := newTestSealer(t, BlockOptions{})
	line, err := sealer.Seal(baseFacts())
	require.NoError(t, err)
	trusted := key.Public().(ed25519.PublicKey)

	other, otherKey := newTestSealer(t, BlockOptions{})
	otherLine, err := other.Seal(baseFacts())
	require.NoError(t, err)
	_, err = VerifyRecord(otherLine, trusted)
	require.ErrorContains(t, err, "not signed by the trusted key")

	record := decode(t, line)
	record["key_id"] = hex.EncodeToString(otherKey.Public().(ed25519.PublicKey))
	changed, _ := json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.ErrorContains(t, err, "key_id is not the key")

	record = decode(t, line)
	record["signature"] = decode(t, otherLine)["signature"]
	changed, _ = json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.Error(t, err, "an envelope over another capsule_id")

	record = decode(t, line)
	record["model_attestation"].(map[string]any)["compute_attestation"].(map[string]any)[BlockKey].(map[string]any)["span_id"] = Digest("x")
	changed, _ = json.Marshal(record)
	_, err = VerifyRecord(changed, nil)
	require.Error(t, err, "a changed block breaks capsule_id")
}
