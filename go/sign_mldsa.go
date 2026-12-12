package emit

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
	"io"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/veraison/go-cose"
)

// The ML-DSA COSE algorithms of the Producer Envelope profile (RFC 9964).
// go-cose has no constants for them.
const (
	AlgorithmMLDSA65 = cose.Algorithm(-49)
	AlgorithmMLDSA87 = cose.Algorithm(-50)
)

// GenerateSigningIdentity makes a new signing identity with the default
// algorithm, ML-DSA-65, and returns its private key for the caller to keep (its
// Bytes are the 32-byte seed that mldsa.NewPrivateKey reads back). Verifiers
// need the identity's PublicKey. For an existing key use the matching
// constructor, such as NewEd25519SigningIdentity.
func GenerateSigningIdentity() (SigningIdentity, *mldsa.PrivateKey, error) {
	privateKey, err := mldsa.GenerateKey(mldsaParameters(AlgorithmMLDSA65))
	if err != nil {
		return SigningIdentity{}, nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	identity, err := NewMLDSA65SigningIdentity(privateKey)
	if err != nil {
		return SigningIdentity{}, nil, err
	}
	return identity, privateKey, nil
}

// NewMLDSA65SigningIdentity constructs a local ML-DSA-65 signing identity.
//
// Its envelopes name the key by thumbprint: verify them with
// VerifyEnvelopeWithKeys and the identity's PublicKey.
func NewMLDSA65SigningIdentity(privateKey *mldsa.PrivateKey) (SigningIdentity, error) {
	return newMLDSASigningIdentity(AlgorithmMLDSA65, privateKey)
}

// NewMLDSA87SigningIdentity constructs a local ML-DSA-87 signing identity. See
// NewMLDSA65SigningIdentity for verification, and WithCNSA2 for the CNSA 2.0
// profile.
func NewMLDSA87SigningIdentity(privateKey *mldsa.PrivateKey) (SigningIdentity, error) {
	return newMLDSASigningIdentity(AlgorithmMLDSA87, privateKey)
}

// WithCNSA2 returns a copy of an ML-DSA-87 identity under the CNSA 2.0 profile:
// its envelope kid is the SHA-384 COSE Key Thumbprint of the key. The profile is
// chosen per identity, so one key can appear under two kid values.
func (i SigningIdentity) WithCNSA2() (SigningIdentity, error) {
	if i.signer == nil || i.algorithm != AlgorithmMLDSA87 {
		return SigningIdentity{}, fmt.Errorf("the CNSA 2.0 profile needs an ML-DSA-87 signing identity")
	}
	i.keyID = cosekey.Thumbprint(i.coseKey(), crypto.SHA384)
	return i, nil
}

func newMLDSASigningIdentity(algorithm cose.Algorithm, privateKey *mldsa.PrivateKey) (SigningIdentity, error) {
	// A zero PrivateKey has no parameter set, and asking it for one panics.
	if privateKey == nil || *privateKey == (mldsa.PrivateKey{}) || privateKey.PublicKey().Parameters() != mldsaParameters(algorithm) {
		return SigningIdentity{}, fmt.Errorf("COSE algorithm %d needs a %s private key", algorithm, mldsaParameters(algorithm))
	}
	return NewSigningIdentity(mldsaSigner{algorithm: algorithm, key: privateKey}, privateKey.PublicKey().Bytes())
}

func mldsaParameters(algorithm cose.Algorithm) mldsa.Parameters {
	if algorithm == AlgorithmMLDSA87 {
		return mldsa.MLDSA87()
	}
	return mldsa.MLDSA65()
}

// mldsaSigner is the cose.Signer of a local ML-DSA key: pure ML-DSA over the
// Sig_structure with an empty context.
type mldsaSigner struct {
	algorithm cose.Algorithm
	key       *mldsa.PrivateKey
}

func (s mldsaSigner) Algorithm() cose.Algorithm { return s.algorithm }

func (s mldsaSigner) Sign(random io.Reader, content []byte) ([]byte, error) {
	return s.key.Sign(random, content, &mldsa.Options{})
}
