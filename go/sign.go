package emit

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect"

	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	upstreamenvelope "github.com/action-state-group/agent-action-capsule/go/envelope"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// SigningIdentity is an immutable signer, its COSE algorithm, its public key
// and the envelope kid that names the key. Keeping them together prevents
// rotation between header construction and signature creation.
type SigningIdentity struct {
	signer    cose.Signer
	algorithm cose.Algorithm
	publicKey []byte
	keyID     []byte
}

// Algorithm is the COSE algorithm the identity signs with: EdDSA (-8),
// ML-DSA-65 (-49) or ML-DSA-87 (-50).
func (i SigningIdentity) Algorithm() cose.Algorithm { return i.algorithm }

// PublicKey is a copy of the raw public key: the Ed25519 key, or the ML-DSA
// key's encoding (the AKP pub parameter).
func (i SigningIdentity) PublicKey() []byte { return bytes.Clone(i.publicKey) }

// KeyID is a copy of the envelope kid: the raw public key for EdDSA, and the
// RFC 9679 COSE Key Thumbprint of the key for ML-DSA.
func (i SigningIdentity) KeyID() []byte { return bytes.Clone(i.keyID) }

// NewEd25519SigningIdentity constructs a local Ed25519 signing identity.
func NewEd25519SigningIdentity(privateKey ed25519.PrivateKey) (SigningIdentity, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return SigningIdentity{}, fmt.Errorf("Ed25519 private key has wrong size")
	}
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, privateKey)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("create Ed25519 COSE signer: %w", err)
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return SigningIdentity{}, fmt.Errorf("derive Ed25519 public key")
	}
	return NewSigningIdentity(signer, publicKey)
}

// NewSigningIdentity binds a signer, for example one backed by a KMS or HSM, to
// its raw public key for one immutable Producer Envelope identity. The signer's
// algorithm must be EdDSA, AlgorithmMLDSA65 or AlgorithmMLDSA87, and publicKey
// must be a key of that algorithm. An ML-DSA signer signs the bytes it is given
// with pure ML-DSA and an empty context.
func NewSigningIdentity(signer cose.Signer, publicKey []byte) (SigningIdentity, error) {
	if signer == nil {
		return SigningIdentity{}, fmt.Errorf("Producer Envelope signer is required")
	}
	identity := SigningIdentity{signer: signer, algorithm: signer.Algorithm(), publicKey: bytes.Clone(publicKey)}
	switch identity.algorithm {
	case cose.AlgorithmEdDSA:
		if len(publicKey) != ed25519.PublicKeySize {
			return SigningIdentity{}, fmt.Errorf("Ed25519 public key has wrong size")
		}
		identity.keyID = identity.publicKey
	case AlgorithmMLDSA65, AlgorithmMLDSA87:
		if _, err := mldsa.NewPublicKey(mldsaParameters(identity.algorithm), publicKey); err != nil {
			return SigningIdentity{}, fmt.Errorf("ML-DSA public key does not fit COSE algorithm %d: %w", identity.algorithm, err)
		}
		identity.keyID = cosekey.Thumbprint(identity.coseKey(), crypto.SHA256)
	default:
		return SigningIdentity{}, fmt.Errorf("Producer Envelope signer must use EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)")
	}
	return identity, nil
}

// coseKey is the identity's public key as the AAC verifier reads it.
func (i SigningIdentity) coseKey() cosekey.Key {
	if i.algorithm == cose.AlgorithmEdDSA {
		return cosekey.Key{Kty: cosekey.KtyOKP, Crv: cosekey.CrvEd25519, Pub: i.publicKey}
	}
	return cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(i.algorithm), Pub: i.publicKey}
}

// Sign creates one Producer Envelope over an already-built Capsule ID.
func Sign(built BuiltPayload, identity SigningIdentity) ([]byte, error) {
	if identity.signer == nil {
		return nil, fmt.Errorf("valid signing identity is required")
	}
	if !hexDigestPattern.MatchString(built.CapsuleID) {
		return nil, fmt.Errorf("Capsule ID must be 64 lowercase hexadecimal characters")
	}
	verified, err := VerifyCapsule(built.JSON)
	if err != nil || verified.CapsuleID == nil || *verified.CapsuleID != built.CapsuleID {
		return nil, fmt.Errorf("built Capsule does not match Capsule ID")
	}
	payload, err := hex.DecodeString(built.CapsuleID)
	if err != nil {
		return nil, fmt.Errorf("decode Capsule ID: %w", err)
	}
	return signCapsuleID(payload, identity)
}

func signCapsuleID(payload []byte, identity SigningIdentity) ([]byte, error) {
	protected, err := producerProtectedHeaders(identity.algorithm, identity.keyID)
	if err != nil {
		return nil, fmt.Errorf("encode Producer Envelope header: %w", err)
	}
	message := cose.NewSign1Message()
	message.Headers.RawProtected = protected
	message.Headers.Protected.SetAlgorithm(identity.algorithm)
	message.Payload = payload
	if err := message.Sign(rand.Reader, nil, identity.signer); err != nil {
		return nil, fmt.Errorf("sign Producer Envelope: %w", err)
	}
	envelope, err := message.MarshalCBOR()
	if err != nil {
		return nil, fmt.Errorf("encode Producer Envelope: %w", err)
	}
	// The self-check is the agent-action-capsule verifier, with the identity's
	// own key as the one candidate.
	result := upstreamenvelope.VerifyWithKeys(hex.EncodeToString(payload), envelope, []cosekey.Key{identity.coseKey()})
	if !result.OK {
		return nil, fmt.Errorf("Producer Envelope signer does not match public key: %v", result.Findings)
	}
	return envelope, nil
}

// producerProtectedHeaders returns the protected header byte string, as encoded
// in the envelope. It preserves the order frozen by the upstream cross-runtime
// corpus: content type, kid, then alg. Every item is in its shortest form.
func producerProtectedHeaders(algorithm cose.Algorithm, keyID []byte) ([]byte, error) {
	header := []byte{0xa3}
	for _, item := range []any{3, ContentType, 4, keyID, 1, int64(algorithm)} {
		encoded, err := cbor.Marshal(item)
		if err != nil {
			return nil, err
		}
		header = append(header, encoded...)
	}
	return cbor.Marshal(header)
}

// Seal digest-commits caller-owned JSON, builds one signature-free Capsule,
// and attaches one Producer Envelope. It delegates canonicalization and
// signing to DigestJSON, Build or BuildComposition, and Sign.
func Seal(input SealInput) (Result, error) {
	if input.Capsule.Model != nil || input.Capsule.Compute != nil {
		return Result{}, fmt.Errorf("SealInput model and compute metadata must use Model and Runtime fields")
	}

	capsule := input.Capsule
	capsule.Model = input.Model
	var built BuiltPayload
	var err error
	if input.Members != nil {
		if !isAbsentJSONValue(input.Payload) || !isAbsentJSONValue(input.AgentOutput) {
			return Result{}, fmt.Errorf("composition Seal must not include payload or agent output")
		}
		if input.Capsule.ComputeMembers != nil {
			return Result{}, fmt.Errorf("composition Seal must not include compute members")
		}
		if input.Runtime != "" {
			capsule.Compute = &ComputeAttestation{Runtime: input.Runtime}
		}
		built, err = BuildComposition(capsule, input.Members...)
	} else {
		compute := &ComputeAttestation{
			Runtime: input.Runtime,
		}
		var digestErr error
		if !isAbsentJSONValue(input.Payload) {
			compute.AgentInputDigest, digestErr = DigestJSON(input.Payload)
			if digestErr != nil {
				return Result{}, fmt.Errorf("digest agent input: %w", digestErr)
			}
		}
		if !isAbsentJSONValue(input.AgentOutput) {
			compute.AgentOutputDigest, digestErr = DigestJSON(input.AgentOutput)
			if digestErr != nil {
				return Result{}, fmt.Errorf("digest agent output: %w", digestErr)
			}
		}
		if hasComputeAttestation(compute) {
			capsule.Compute = compute
		}
		built, err = Build(capsule)
	}
	if err != nil {
		return Result{}, err
	}
	envelope, err := Sign(built, input.Identity)
	if err != nil {
		return Result{}, err
	}
	return Result{CapsuleID: built.CapsuleID, Payload: append([]byte(nil), built.JSON...), Envelope: envelope}, nil
}

func isAbsentJSONValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
