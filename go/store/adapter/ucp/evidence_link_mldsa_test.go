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

func mldsaIdentity(t *testing.T, parameters mldsa.Parameters) emit.SigningIdentity {
	t.Helper()
	key, err := mldsa.NewPrivateKey(parameters, make([]byte, 32))
	require.NoError(t, err)
	newIdentity := emit.NewMLDSA65SigningIdentity
	if parameters == mldsa.MLDSA87() {
		newIdentity = emit.NewMLDSA87SigningIdentity
	}
	identity, err := newIdentity(key)
	require.NoError(t, err)
	return identity
}

// resignMLDSA re-signs every served capsule with identity, which leaves each
// capsule_id as it was.
func resignMLDSA(t *testing.T, w *elWorld, identity emit.SigningIdentity) {
	t.Helper()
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
	for name, parameters := range map[string]mldsa.Parameters{"ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			resignMLDSA(t, w, mldsaIdentity(t, parameters))
			rs := checkBody(t, w.held, w.policy(t, true))
			signature := rowOf(t, rs, PropELSignature, "terms")
			assert.Equal(t, adapter.NotChecked, signature.Status)
			assert.Contains(t, signature.Detail, "envelope_key_unresolved")
			assert.Equal(t, adapter.NotChecked, status(t, rs, PropELKeyID, "terms"))
			assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, "terms"))
			assert.Equal(t, adapter.Pass, status(t, rs, PropELCapsuleID, "terms"))
		})
	}
}

// One ML-DSA-87 key has a thumbprint in each hash, and key_id need not use the
// envelope's. A key_id that cannot name the envelope's key fails.
func TestExtensionMLDSAKeyID(t *testing.T) {
	ml65, ml87 := mldsaIdentity(t, mldsa.MLDSA65()), mldsaIdentity(t, mldsa.MLDSA87())
	cnsa, err := ml87.WithCNSA2()
	require.NoError(t, err)
	sha256ID, sha384ID := hex.EncodeToString(ml87.KeyID()), hex.EncodeToString(cnsa.KeyID())
	require.Len(t, sha384ID, 96)
	for name, tc := range map[string]struct {
		identity emit.SigningIdentity
		keyID    string
		want     adapter.Status
	}{
		"ML-DSA-87, SHA-256 kid, SHA-384 key_id": {ml87, sha384ID, adapter.NotChecked},
		"ML-DSA-87, SHA-384 kid, SHA-256 key_id": {cnsa, sha256ID, adapter.NotChecked},
		"ML-DSA-65, a 48-byte key_id":            {ml65, sha384ID, adapter.Fail},
		"another thumbprint of the kid's length": {ml65, strings.Repeat("0", 64), adapter.Fail},
		"a length no hash has":                   {ml65, "00", adapter.Fail},
		"not hexadecimal":                        {ml65, "zz", adapter.Fail},
		"empty":                                  {ml65, "", adapter.Fail},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			resignMLDSA(t, w, tc.identity)
			for _, c := range w.capsules {
				c.(map[string]any)["key_id"] = tc.keyID
			}
			rs := checkBody(t, w.held, w.policy(t, true))
			assert.Equal(t, tc.want, status(t, rs, PropELSignature, "terms"))
			assert.Equal(t, tc.want, status(t, rs, PropELKeyID, "terms"))
			assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, "terms"))
		})
	}
}

// A malformed ML-DSA envelope is still a failure.
func TestExtensionMalformedMLDSASignatureFails(t *testing.T) {
	w := newWorld(t)
	resignMLDSA(t, w, mldsaIdentity(t, mldsa.MLDSA65()))
	for _, c := range w.capsules {
		m := c.(map[string]any)
		sig := m["signature"].(string)
		m["signature"] = sig[:len(sig)-2]
	}
	rs := checkBody(t, w.held, w.policy(t, true))
	assert.Equal(t, adapter.Fail, status(t, rs, PropELSignature, "terms"))
}
