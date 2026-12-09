// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/veraison/go-cose"
)

// Signer is the book's signing seam. A host plugs in any key custodian (a
// local key, an HSM, a KMS) that produces raw Ed25519 signatures; the book
// never holds or requires a particular key. Sign receives the exact bytes to
// be signed (for COSE, the Sig_structure), never a pre-hash. Respond signs
// without the book's lock, so Sign may be called concurrently.
type Signer interface {
	PublicKey() ed25519.PublicKey
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// KeyID is the lowercase hex encoding of the signer's raw public key, the
// same key_id convention the record envelopes and checkpoints use.
func KeyID(s Signer) string {
	return hex.EncodeToString(s.PublicKey())
}

// Ed25519Signer is the reference in-process Signer.
type Ed25519Signer struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
}

// NewEd25519Signer copies private so later mutation by the caller has no effect.
func NewEd25519Signer(private ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: Ed25519 private key has wrong size", ErrInvalid)
	}
	seeded := ed25519.NewKeyFromSeed(private.Seed())
	return &Ed25519Signer{private: seeded, public: append(ed25519.PublicKey(nil), seeded[ed25519.SeedSize:]...)}, nil
}

// PublicKey returns a copy of the verifying key.
func (s *Ed25519Signer) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.public...)
}

// Sign returns the Ed25519 signature over message.
func (s *Ed25519Signer) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(s.private, message), nil
}

// coseSigner adapts a Signer to go-cose so capsule-emit can build Producer
// Envelopes without the book ever seeing a private key.
type coseSigner struct {
	ctx    context.Context
	signer Signer
}

func (c coseSigner) Algorithm() cose.Algorithm { return cose.AlgorithmEdDSA }

func (c coseSigner) Sign(_ io.Reader, content []byte) ([]byte, error) {
	return c.signer.Sign(c.ctx, content)
}

func signingIdentity(ctx context.Context, signer Signer) (emit.SigningIdentity, error) {
	return emit.NewSigningIdentity(coseSigner{ctx: ctx, signer: signer}, signer.PublicKey())
}

// recordIdentity validates and copies Config.RecordIdentity. Nil means the
// book's Signer seals its records. Only ML-DSA is taken: an Ed25519 record key
// is the Signer.
func recordIdentity(identity *emit.SigningIdentity) (*emit.SigningIdentity, error) {
	if identity == nil {
		return nil, nil
	}
	if a := identity.Algorithm(); a != emit.AlgorithmMLDSA65 && a != emit.AlgorithmMLDSA87 {
		return nil, fmt.Errorf("%w: a record identity signs with ML-DSA-65 or ML-DSA-87", ErrInvalid)
	}
	copied := *identity
	return &copied, nil
}

// sealingIdentity is the identity that signs the book's Producer Envelopes.
func (b *Book) sealingIdentity(ctx context.Context) (emit.SigningIdentity, error) {
	if b.recordIdentity != nil {
		return *b.recordIdentity, nil
	}
	return signingIdentity(ctx, b.signer)
}

// signedByRecordKey reports, as an error, a Producer Envelope the book's record
// key did not sign.
func (b *Book) signedByRecordKey(capsuleID string, data []byte) error {
	if err := b.signedByRecordPublicKey(capsuleID, data); err != nil {
		return err
	}
	// One ML-DSA-87 key has two kids; a CNSA 2.0 identity takes only its own.
	if b.recordIdentity != nil {
		_, kid, err := envelopeHeader(data)
		if err != nil {
			return err
		}
		if !bytes.Equal(kid, b.recordIdentity.KeyID()) {
			return fmt.Errorf("its kid is not the book's record identity's")
		}
	}
	return nil
}

// signedByRecordPublicKey is signedByRecordKey without the kid rule, as a
// window chain is verified: by the public key.
func (b *Book) signedByRecordPublicKey(capsuleID string, data []byte) error {
	var keys [][]byte
	want := []byte(b.signer.PublicKey())
	if b.recordIdentity != nil {
		want = b.recordIdentity.PublicKey()
		keys = [][]byte{want}
	}
	verified, err := emit.VerifyEnvelopeWithKeys(capsuleID, data, keys...)
	if err != nil {
		return err
	}
	if !bytes.Equal(verified.PublicKey, want) {
		return fmt.Errorf("it is not signed by the book's record key")
	}
	return nil
}

// envelopeHeader is a Producer Envelope's algorithm and kid, unverified.
func envelopeHeader(data []byte) (cose.Algorithm, []byte, error) {
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(data); err != nil {
		return 0, nil, err
	}
	alg, err := message.Headers.Protected.Algorithm()
	if err != nil {
		return 0, nil, err
	}
	kid, _ := message.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	return alg, kid, nil
}

// recordKeyContinues refuses to extend a window chain under another record key
// when either key is ML-DSA: VerifyChain requires one record key for the whole
// chain, and moving a chain to a new key is not supported. A change from one
// Ed25519 Signer to another is left as it was.
func (b *Book) recordKeyContinues(ctx context.Context, first Record) error {
	stored, err := b.store.GetRecord(ctx, first.RecordID)
	if err != nil {
		return err
	}
	if b.recordIdentity != nil {
		err = b.signedByRecordPublicKey(stored.RecordID, stored.Envelope)
	} else {
		// An Ed25519 envelope carries its key; an ML-DSA one does not.
		_, err = emit.VerifyEnvelope(stored.RecordID, stored.Envelope)
	}
	if err != nil {
		return fmt.Errorf("%w: this window chain was sealed under another record key: %v", ErrInvalid, err)
	}
	return nil
}
