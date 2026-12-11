// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// A record key is a keys[] entry that config.record_kids names and that may
// sign the merchant's capsules (extension note §3, §6): OKP/Ed25519, or an
// ML-DSA public JWK of RFC 9964.
type recordKey struct {
	kid string
	key cosekey.Key
}

var mldsaAlgorithms = map[string]int64{"ML-DSA-65": cosekey.AlgMLDSA65, "ML-DSA-87": cosekey.AlgMLDSA87}

// readRecordKeys resolves config.record_kids against keys[]. A member that is
// not a string, or that no entry carries as its kid, is an error, and so is an
// empty one beside entries of another kind: it would name an entry without a
// kid.
//
// An entry that may not sign a record is passed over and listed in passed with
// the reason; a name may so yield no key, or several when entries share it. A
// config that names only OKP/Ed25519 entries keeps the earlier rule instead:
// the first entry UCP lets verify is the name's key, and a name with none is
// an error.
func readRecordKeys(ks keySet, kids []any) (keys []recordKey, passed []string, err error) {
	onlyEd25519 := !slices.ContainsFunc(ks, func(entry jwk) bool {
		return !entry.isEd25519() && slices.Contains(kids, any(entry.kid))
	})
	for _, k := range kids {
		name, ok := k.(string)
		if !ok {
			return nil, nil, errors.New("config.record_kids has a member that is not a string")
		}
		var named keySet
		for _, entry := range ks {
			if entry.kid == name {
				named = append(named, entry)
			}
		}
		if onlyEd25519 {
			entry, ok, _ := named.lookup(name)
			if !ok {
				return nil, nil, notAmongKeys(name)
			}
			// An entry whose x does not decode attributes nothing.
			if key, why := entry.ed25519Key(); why == "" {
				keys = append(keys, recordKey{name, key})
			}
			continue
		}
		if name == "" {
			return nil, nil, errors.New("config.record_kids has an empty member")
		}
		if len(named) == 0 {
			return nil, nil, notAmongKeys(name)
		}
		for _, entry := range named {
			key, why := entry.recordKey()
			if why != "" {
				passed = append(passed, quote(name)+" ("+why+")")
				continue
			}
			keys = append(keys, recordKey{name, key})
		}
	}
	return keys, passed, nil
}

func notAmongKeys(name string) error {
	return errors.New("record_kids names " + quote(name) + ", which is not among keys[]")
}

func (k jwk) isEd25519() bool { return k.str("kty") == "OKP" && k.str("crv") == "Ed25519" }

func (k jwk) ed25519Key() (cosekey.Key, string) {
	pub, err := k.publicKey()
	if err != nil {
		return cosekey.Key{}, err.Error()
	}
	// publicKey gives an OKP/Ed25519 entry no other type.
	return cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: pub.(ed25519.PublicKey)}, ""
}

// recordKey reads the entry as a record key, or says why it is not one.
func (k jwk) recordKey() (cosekey.Key, string) {
	if _, ok, why := (keySet{k}).lookup(k.kid); !ok {
		return cosekey.Key{}, why
	}
	if use, present := k.raw["use"]; present && use != "sig" {
		return cosekey.Key{}, `use is not "sig"`
	}
	switch {
	case k.isEd25519():
		return k.ed25519Key()
	case k.str("kty") != "AKP":
		kind := "kty " + quote(k.str("kty"))
		if crv := k.str("crv"); crv != "" {
			kind += " crv " + quote(crv)
		}
		return cosekey.Key{}, kind + " is not a record key type: OKP/Ed25519 or AKP"
	}
	alg, ok := mldsaAlgorithms[k.str("alg")]
	if !ok {
		return cosekey.Key{}, "alg is not ML-DSA-65 or ML-DSA-87"
	}
	if _, present := k.raw["priv"]; present {
		return cosekey.Key{}, "it carries priv, the private key"
	}
	size := cosekey.PublicKeySize(alg)
	text := k.str("pub")
	pub, err := b64url.DecodeString(text)
	// The length of the text is checked too: the decoder skips CR and LF even
	// when strict.
	if err != nil || len(pub) != size || len(text) != b64url.EncodedLen(size) {
		return cosekey.Key{}, fmt.Sprintf("pub is not the base64url of %d bytes", size)
	}
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: alg, Pub: pub}, ""
}

// mldsaKeys are the candidates for an ML-DSA envelope, which does not carry
// its public key.
func (p *elProfile) mldsaKeys() []cosekey.Key {
	if p == nil {
		return nil
	}
	var out []cosekey.Key
	for _, k := range p.recordKeys {
		if k.key.Kty == cosekey.KtyAKP {
			out = append(out, k.key)
		}
	}
	return out
}

// kidOf returns the record_kids name of the record key with this type and
// public key.
func (p *elProfile) kidOf(kty int64, pub []byte) (string, bool) {
	for _, k := range p.recordKeys {
		if k.key.Kty == kty && bytes.Equal(k.key.Pub, pub) {
			return k.kid, true
		}
	}
	return "", false
}
