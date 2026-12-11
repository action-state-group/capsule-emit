// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto/mldsa"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/store/adapter"
)

// resignMLDSA re-signs every served capsule with an ML-DSA-65 key, which
// leaves each capsule_id as it was.
func resignMLDSA(t *testing.T, w *elWorld) {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	require.NoError(t, err)
	identity, err := emit.NewMLDSA65SigningIdentity(key)
	require.NoError(t, err)
	for _, c := range w.capsules {
		m := c.(map[string]any)
		body := map[string]any{}
		for k, v := range m {
			if k != "signature" && k != "key_id" {
				body[k] = v
			}
		}
		data, err := canonical.JCS(body)
		require.NoError(t, err)
		env, err := emit.Sign(emit.BuiltPayload{CapsuleID: m["capsule_id"].(string), JSON: data}, identity)
		require.NoError(t, err)
		m["signature"] = hex.EncodeToString(env)
		m["key_id"] = hex.EncodeToString(identity.KeyID())
	}
}

// The adapter has no ML-DSA key, so an ML-DSA signature is unchecked, not
// invalid.
func TestExtensionMLDSASignatureIsUnresolved(t *testing.T) {
	w := newWorld(t)
	resignMLDSA(t, w)
	rs := checkBody(t, w.held, w.policy(t, true))
	signature := rowOf(t, rs, PropELSignature, "terms")
	assert.Equal(t, adapter.NotChecked, signature.Status)
	assert.Contains(t, signature.Detail, "envelope_key_unresolved")
	assert.Equal(t, adapter.NotChecked, status(t, rs, PropELKeyID, "terms"))
	assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, "terms"))
	assert.Equal(t, adapter.Pass, status(t, rs, PropELCapsuleID, "terms"))
}

// A key_id that is not the envelope's kid is wrong whatever the key is.
func TestExtensionMLDSARewrittenKeyIDFails(t *testing.T) {
	for name, keyID := range map[string]string{"another thumbprint": strings.Repeat("0", 64), "not hexadecimal": "zz", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			resignMLDSA(t, w)
			for _, c := range w.capsules {
				c.(map[string]any)["key_id"] = keyID
			}
			rs := checkBody(t, w.held, w.policy(t, true))
			assert.Equal(t, adapter.NotChecked, status(t, rs, PropELSignature, "terms"))
			assert.Equal(t, adapter.Fail, status(t, rs, PropELKeyID, "terms"))
			assert.Equal(t, adapter.Fail, status(t, rs, PropELAttribution, "terms"))
		})
	}
}

// A malformed ML-DSA envelope is still a failure.
func TestExtensionMalformedMLDSASignatureFails(t *testing.T) {
	w := newWorld(t)
	resignMLDSA(t, w)
	for _, c := range w.capsules {
		m := c.(map[string]any)
		sig := m["signature"].(string)
		m["signature"] = sig[:len(sig)-2]
	}
	rs := checkBody(t, w.held, w.policy(t, true))
	assert.Equal(t, adapter.Fail, status(t, rs, PropELSignature, "terms"))
}
