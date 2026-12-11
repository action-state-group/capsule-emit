// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/store/adapter"
)

// The example's Ed25519 record key.
const ed25519Kid = "records-2026"

var mldsaSets = []struct {
	name       string
	parameters mldsa.Parameters
}{{"ML-DSA-65", mldsa.MLDSA65()}, {"ML-DSA-87", mldsa.MLDSA87()}}

func akpJWK(t *testing.T, kid, alg string, seed byte) map[string]any {
	t.Helper()
	parameters := mldsa.MLDSA65()
	if alg == "ML-DSA-87" {
		parameters = mldsa.MLDSA87()
	}
	raw := make([]byte, 32)
	raw[0] = seed
	key, err := mldsa.NewPrivateKey(parameters, raw)
	require.NoError(t, err)
	return map[string]any{"kid": kid, "kty": "AKP", "alg": alg, "use": "sig",
		"pub": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}
}

// publish adds entries to keys[] and sets config.record_kids.
func (w *elWorld) publish(kids []any, entries ...map[string]any) {
	keys := w.profile["keys"].([]any)
	for _, e := range entries {
		keys = append(keys, e)
	}
	w.profile["keys"] = keys
	cfg := w.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
	cfg["record_kids"] = kids
}

// signedByMLDSA is the example with every record signed by the identity of
// mldsaIdentity (the zero seed).
func signedByMLDSA(t *testing.T, identity emit.SigningIdentity) *elWorld {
	t.Helper()
	w := newWorld(t)
	resignMLDSA(t, w, identity)
	return w
}

// recordRows asserts the signature, key_id and attribution rows of every
// record an order references.
func recordRows(t *testing.T, rs []adapter.PropertyResult, signature, keyID, attribution adapter.Status) {
	t.Helper()
	for _, role := range []string{"deal", "fulfillment_event/evt_2", "adjustment/adj_1"} {
		for check, want := range map[string]adapter.Status{PropELSignature: signature, PropELKeyID: keyID, PropELAttribution: attribution} {
			r := rowOf(t, rs, check, role)
			assert.Equal(t, want, r.Status, "%s %s: %s", check, role, r.Detail)
		}
	}
}

func TestRecordKeyMLDSA(t *testing.T) {
	const pass, fail, unchecked = adapter.Pass, adapter.Fail, adapter.NotChecked
	for _, set := range mldsaSets {
		t.Run(set.name, func(t *testing.T) {
			signed := signedByMLDSA(t, mldsaIdentity(t, set.parameters))

			t.Run("the right key attributes", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"pq"}, akpJWK(t, "pq", set.name, 0))
				rs := checkBody(t, w.returned, w.policy(t, true))
				recordRows(t, rs, pass, pass, pass)
				assert.Equal(t, `record key "pq"`, rowOf(t, rs, PropELAttribution, "deal").Detail)
				assert.Equal(t, "https://shop.example", rowOf(t, rs, PropELProfile, "").Detail)
			})
			t.Run("the signature row names which key of a shared kid signed", func(t *testing.T) {
				identity := mldsaIdentity(t, set.parameters)
				w := signed.clone(t)
				w.publish([]any{"pq"}, akpJWK(t, "pq", set.name, 1), akpJWK(t, "pq", set.name, 0))
				rs := checkBody(t, w.returned, w.policy(t, true))
				assert.Equal(t, fmt.Sprintf(`verified under %x (record key "pq")`, identity.KeyID()), rowOf(t, rs, PropELSignature, "deal").Detail)
			})
			t.Run("the right key beside a wrong one is the one named", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"other", "pq"}, akpJWK(t, "other", set.name, 1), akpJWK(t, "pq", set.name, 0))
				rs := checkBody(t, w.returned, w.policy(t, true))
				recordRows(t, rs, pass, pass, pass)
				assert.Equal(t, `record key "pq"`, rowOf(t, rs, PropELAttribution, "deal").Detail)
			})
			t.Run("a wrong key leaves the record unchecked", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"other"}, akpJWK(t, "other", set.name, 1))
				rs := checkBody(t, w.returned, w.policy(t, true))
				recordRows(t, rs, unchecked, unchecked, unchecked)
				assert.Equal(t, pass, rowOf(t, rs, PropELProfile, "").Status)
			})
			t.Run("no ML-DSA key leaves the record unchecked", func(t *testing.T) {
				w := signed.clone(t)
				recordRows(t, checkBody(t, w.returned, w.policy(t, true)), unchecked, unchecked, unchecked)
			})
			t.Run("a key in keys[] that record_kids does not name is not used", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{ed25519Kid}, akpJWK(t, "pq", set.name, 0))
				recordRows(t, checkBody(t, w.returned, w.policy(t, true)), unchecked, unchecked, unchecked)
			})
			t.Run("a profile of another origin is not used", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"pq"}, akpJWK(t, "pq", set.name, 0))
				p := w.policy(t, true)
				p.Pins[PinProfileOrigin] = "https://other.example"
				recordRows(t, checkBody(t, w.returned, p), unchecked, unchecked, unchecked)
			})
			t.Run("a bad signature under the right key fails", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"pq"}, akpJWK(t, "pq", set.name, 0))
				for _, c := range w.capsules {
					m := c.(map[string]any)
					data, err := hex.DecodeString(m["signature"].(string))
					require.NoError(t, err)
					data[len(data)-1] ^= 1
					m["signature"] = hex.EncodeToString(data)
				}
				recordRows(t, checkBody(t, w.returned, w.policy(t, true)), fail, unchecked, unchecked)
			})
			t.Run("a rewritten key_id is not attributed", func(t *testing.T) {
				w := signed.clone(t)
				w.publish([]any{"pq"}, akpJWK(t, "pq", set.name, 0))
				for _, c := range w.capsules {
					c.(map[string]any)["key_id"] = hex.EncodeToString(make([]byte, 32))
				}
				recordRows(t, checkBody(t, w.returned, w.policy(t, true)), pass, fail, fail)
			})
		})
	}
}

// An ML-DSA-87 key has a thumbprint in each hash, and the envelope's kid and
// the record's key_id choose theirs separately.
func TestRecordKeyMLDSA87EitherThumbprint(t *testing.T) {
	sha256Kid := mldsaIdentity(t, mldsa.MLDSA87())
	sha384Kid, err := sha256Kid.WithCNSA2()
	require.NoError(t, err)
	for name, tc := range map[string]struct{ envelope, keyID emit.SigningIdentity }{
		"SHA-256 kid, SHA-384 key_id": {sha256Kid, sha384Kid},
		"SHA-384 kid, SHA-256 key_id": {sha384Kid, sha256Kid},
		"SHA-384 both":                {sha384Kid, sha384Kid},
	} {
		t.Run(name, func(t *testing.T) {
			w := signedByMLDSA(t, tc.envelope)
			for _, c := range w.capsules {
				c.(map[string]any)["key_id"] = hex.EncodeToString(tc.keyID.KeyID())
			}
			w.publish([]any{"pq"}, akpJWK(t, "pq", "ML-DSA-87", 0))
			recordRows(t, checkBody(t, w.returned, w.policy(t, true)), adapter.Pass, adapter.Pass, adapter.Pass)
		})
	}
}

// The envelope's kid names a key the profile does not list, and key_id names
// one it does, in the other hash: key_id cannot name the signer.
func TestRecordKeyIDOfAnotherListedKey(t *testing.T) {
	signer := mldsaIdentity(t, mldsa.MLDSA87())
	cnsa, err := signer.WithCNSA2()
	require.NoError(t, err)
	listed := akpJWK(t, "other", "ML-DSA-87", 1)
	pub, err := b64url.DecodeString(listed["pub"].(string))
	require.NoError(t, err)
	key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: cosekey.AlgMLDSA87, Pub: pub}
	for name, tc := range map[string]struct {
		identity emit.SigningIdentity
		keyID    crypto.Hash
	}{
		"SHA-256 kid, SHA-384 key_id": {signer, crypto.SHA384},
		"SHA-384 kid, SHA-256 key_id": {cnsa, crypto.SHA256},
	} {
		t.Run(name, func(t *testing.T) {
			w := signedByMLDSA(t, tc.identity)
			for _, c := range w.capsules {
				c.(map[string]any)["key_id"] = hex.EncodeToString(cosekey.Thumbprint(key, tc.keyID))
			}
			w.publish([]any{"other"}, listed)
			recordRows(t, checkBody(t, w.returned, w.policy(t, true)), adapter.Fail, adapter.Fail, adapter.NotChecked)
		})
	}
}

// An empty name does not reach an entry that has no kid, whatever the keys'
// kinds.
func TestRecordKeyEmptyName(t *testing.T) {
	mldsaEntry := akpJWK(t, "", "ML-DSA-65", 0)
	delete(mldsaEntry, "kid")
	edEntry := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 32))}
	for name, tc := range map[string]struct {
		world func() *elWorld
		kids  []any
		entry map[string]any
	}{
		"an ML-DSA entry":                  {func() *elWorld { return signedByMLDSA(t, mldsaIdentity(t, mldsa.MLDSA65())) }, []any{""}, mldsaEntry},
		"an Ed25519 entry":                 {func() *elWorld { return newWorld(t) }, []any{""}, edEntry},
		"an Ed25519 entry beside a listed": {func() *elWorld { return newWorld(t) }, []any{ed25519Kid, ""}, edEntry},
	} {
		t.Run(name, func(t *testing.T) {
			w := tc.world()
			w.publish(tc.kids, tc.entry)
			rs := checkBody(t, w.returned, w.policy(t, true))
			profile := rowOf(t, rs, PropELProfile, "")
			assert.Equal(t, adapter.Fail, profile.Status)
			assert.Equal(t, "config.record_kids has an empty member", profile.Detail)
			assert.Equal(t, adapter.NotChecked, rowOf(t, rs, PropELAttribution, "deal").Status)
		})
	}
}

// After a rotation both keys stay listed, and records signed by either are
// the merchant's.
func TestRecordKeyRotationToMLDSA(t *testing.T) {
	for _, set := range mldsaSets {
		t.Run(set.name, func(t *testing.T) {
			w := newWorld(t)
			// The deal record is signed after the rotation, the others before.
			rotated := signedByMLDSA(t, mldsaIdentity(t, set.parameters))
			const deal = "https://shop.example/records/deal-7f3a1c.json"
			w.capsules[deal] = rotated.capsules[deal]
			w.publish([]any{ed25519Kid, "pq"}, akpJWK(t, "pq", set.name, 0))
			rs := checkBody(t, w.returned, w.policy(t, true))
			recordRows(t, rs, adapter.Pass, adapter.Pass, adapter.Pass)
			assert.Equal(t, `record key "pq"`, rowOf(t, rs, PropELAttribution, "deal").Detail)
			assert.Equal(t, `record key "records-2026"`, rowOf(t, rs, PropELAttribution, "fulfillment_event/evt_2").Detail)
		})
	}
}

// An entry that may not sign a record is passed over: the profile stands, the
// key attributes nothing, and the other keys still attribute.
func TestRecordKeyPassedOver(t *testing.T) {
	for _, set := range mldsaSets {
		good := akpJWK(t, "pq", set.name, 0)
		pub := good["pub"].(string)
		for name, tc := range map[string]struct {
			change func(map[string]any)
			why    string
		}{
			"pub one byte short":  {func(k map[string]any) { b, _ := b64url.DecodeString(pub); k["pub"] = b64url.EncodeToString(b[1:]) }, "pub is not the base64url of"},
			"pub with a newline":  {func(k map[string]any) { k["pub"] = pub[:10] + "\n" + pub[10:] }, "pub is not the base64url of"},
			"pub padded":          {func(k map[string]any) { k["pub"] = pub + "=" }, "pub is not the base64url of"},
			"no pub":              {func(k map[string]any) { delete(k, "pub") }, "pub is not the base64url of"},
			"priv present":        {func(k map[string]any) { k["priv"] = "AAAA" }, "it carries priv"},
			"priv null":           {func(k map[string]any) { k["priv"] = nil }, "it carries priv"},
			"unknown alg":         {func(k map[string]any) { k["alg"] = "ML-DSA-44" }, "alg is not ML-DSA-65 or ML-DSA-87"},
			"COSE numbers":        {func(k map[string]any) { k["kty"], k["alg"] = 7, -49 }, `is not a record key type`},
			"use enc":             {func(k map[string]any) { k["use"] = "enc" }, `use:"enc"`},
			"use of another kind": {func(k map[string]any) { k["use"] = "other" }, `use is not "sig"`},
			"key_ops sign only":   {func(k map[string]any) { k["key_ops"] = []any{"sign"} }, `key_ops without "verify"`},
		} {
			t.Run(set.name+", "+name, func(t *testing.T) {
				entry := copyJSON(t, good).(map[string]any)
				tc.change(entry)
				w := signedByMLDSA(t, mldsaIdentity(t, set.parameters))
				w.publish([]any{"pq", ed25519Kid}, entry)
				rs := checkBody(t, w.returned, w.policy(t, true))
				profile := rowOf(t, rs, PropELProfile, "")
				assert.Equal(t, adapter.Pass, profile.Status, profile.Detail)
				assert.Contains(t, profile.Detail, `passed over: "pq" (`)
				assert.Contains(t, profile.Detail, tc.why)
				recordRows(t, rs, adapter.NotChecked, adapter.NotChecked, adapter.NotChecked)

				// The Ed25519 records beside it are still attributed.
				ed := newWorld(t)
				ed.publish([]any{"pq", ed25519Kid}, entry)
				recordRows(t, checkBody(t, ed.returned, ed.policy(t, true)), adapter.Pass, adapter.Pass, adapter.Pass)
			})
		}
	}
}

// A kid shared by several entries gives every one that may sign, in either
// order.
func TestRecordKeySharedKid(t *testing.T) {
	good := akpJWK(t, "pq", "ML-DSA-65", 0)
	ec := map[string]any{"kid": "pq", "kty": "EC", "crv": "P-256"}
	enc := akpJWK(t, "pq", "ML-DSA-65", 1)
	enc["use"] = "enc"
	for name, entries := range map[string][]map[string]any{
		"EC first":             {ec, good},
		"EC last":              {good, ec},
		"encryption key first": {enc, good},
		"another key first":    {akpJWK(t, "pq", "ML-DSA-65", 1), good},
	} {
		t.Run(name, func(t *testing.T) {
			w := signedByMLDSA(t, mldsaIdentity(t, mldsa.MLDSA65()))
			w.publish([]any{"pq"}, entries...)
			recordRows(t, checkBody(t, w.returned, w.policy(t, true)), adapter.Pass, adapter.Pass, adapter.Pass)
		})
	}
}

// A list whose names all exist may yield no record key; a name that keys[]
// does not hold still fails the profile.
func TestRecordKeyList(t *testing.T) {
	signed := signedByMLDSA(t, mldsaIdentity(t, mldsa.MLDSA65()))

	t.Run("only a key of another kind", func(t *testing.T) {
		w := signed.clone(t)
		w.publish([]any{"rfc7515-appendix-a3"})
		rs := checkBody(t, w.returned, w.policy(t, true))
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELProfile, "").Status)
		recordRows(t, rs, adapter.NotChecked, adapter.NotChecked, adapter.NotChecked)
	})
	for name, kids := range map[string][]any{
		"a missing name beside an ML-DSA key": {"pq", "gone"},
		"a missing name alone":                {"gone"},
		"a member that is not a string":       {"pq", 1},
		"empty":                               {},
	} {
		t.Run(name, func(t *testing.T) {
			w := signed.clone(t)
			w.publish(kids, akpJWK(t, "pq", "ML-DSA-65", 0))
			rs := checkBody(t, w.returned, w.policy(t, true))
			assert.Equal(t, adapter.Fail, rowOf(t, rs, PropELProfile, "").Status)
			recordRows(t, rs, adapter.NotChecked, adapter.NotChecked, adapter.NotChecked)
		})
	}
}

// An Ed25519 key that may not verify fails a profile that names only Ed25519
// keys, as before; beside an ML-DSA key it is passed over, and a record it
// signed is not attributed to it.
func TestRecordKeyEd25519ThatMayNotVerify(t *testing.T) {
	for name, change := range map[string]struct {
		member       string
		value        any
		aloneProfile adapter.Status
		aloneRecord  adapter.Status
	}{
		"use enc":             {"use", "enc", adapter.Fail, adapter.NotChecked},
		"key_ops sign only":   {"key_ops", []any{"sign"}, adapter.Fail, adapter.NotChecked},
		"use of another kind": {"use", "other", adapter.Pass, adapter.Pass},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			for _, k := range w.profile["keys"].([]any) {
				if m := k.(map[string]any); m["kid"] == ed25519Kid {
					m[change.member] = change.value
				}
			}
			alone := w.clone(t)
			alone.publish([]any{ed25519Kid})
			rs := checkBody(t, alone.returned, alone.policy(t, true))
			assert.Equal(t, change.aloneProfile, rowOf(t, rs, PropELProfile, "").Status)
			assert.Equal(t, change.aloneRecord, rowOf(t, rs, PropELAttribution, "deal").Status)

			mixed := w.clone(t)
			mixed.publish([]any{ed25519Kid, "pq"}, akpJWK(t, "pq", "ML-DSA-65", 0))
			rs = checkBody(t, mixed.returned, mixed.policy(t, true))
			assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELProfile, "").Status)
			recordRows(t, rs, adapter.Pass, adapter.Pass, adapter.NotChecked)

			rotated := signedByMLDSA(t, mldsaIdentity(t, mldsa.MLDSA65()))
			rotated.profile = mixed.profile
			recordRows(t, checkBody(t, rotated.returned, rotated.policy(t, true)), adapter.Pass, adapter.Pass, adapter.Pass)
		})
	}
}

// An OKP entry whose x does not decode attributes nothing.
func TestRecordKeyBadEd25519X(t *testing.T) {
	bad := map[string]any{"kid": "bad", "kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
	w := newWorld(t)
	w.publish([]any{"bad"}, bad)
	rs := checkBody(t, w.returned, w.policy(t, true))
	assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELProfile, "").Status)
	assert.Equal(t, adapter.NotChecked, rowOf(t, rs, PropELAttribution, "deal").Status)
}
