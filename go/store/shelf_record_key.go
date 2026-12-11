// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
)

// RecordKey is the public key that signs the records the shelf's books seal:
// ShelfConfig.RecordIdentity's ML-DSA key when the shelf has one, else
// Signer's Ed25519 key, never an empty value. Alg says which. A caller that
// can only use records of one algorithm checks it before it appends.
func (s *Shelf) RecordKey() cosekey.Key {
	if identity := s.cfg.RecordIdentity; identity != nil {
		return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: bytes.Clone(identity.PublicKey())}
	}
	return cosekey.Key{Kty: cosekey.KtyOKP, Alg: cosekey.AlgEdDSA, Crv: cosekey.CrvEd25519, Pub: bytes.Clone(s.cfg.Signer.PublicKey())}
}
