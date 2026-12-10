package artifact

import (
	"bytes"
	"crypto/mldsa"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
)

// Class is a record's class (docs/artifact-store.md, Record classes). The zero
// value means ClassCapsule, which encodings omit.
type Class string

const (
	// ClassCapsule is the default: a producer-signed Capsule or padding record.
	ClassCapsule Class = "capsule"
	// ClassUnsignedCapsule is a well-formed Capsule that names no signer.
	ClassUnsignedCapsule Class = "unsigned_capsule"
	// ClassEntry is opaque bytes that nothing authenticates, kept under the
	// Capsule ID the caller names.
	ClassEntry Class = "entry"

	// classEmpty keeps a stored or wire class written as "" apart from the zero
	// value: it names no class, so it is refused.
	classEmpty Class = "(empty)"
)

// IsZero reports whether c is the default class, which is left out of the
// storage checksum and the JSONL line.
func (c Class) IsZero() bool { return c == "" || c == ClassCapsule }

// StoredClass returns the Class for a class name read from storage.
func StoredClass(name string) Class {
	switch name {
	case string(ClassCapsule):
		return ""
	case "":
		return classEmpty
	}
	return Class(name)
}

// UnmarshalJSON decodes a wire class member; it must be a string.
func (c *Class) UnmarshalJSON(data []byte) error {
	var name *string
	if err := jsonv2.Unmarshal(data, &name); err != nil {
		return err
	}
	if name == nil {
		return errors.New("record class is not a string")
	}
	*c = StoredClass(*name)
	return nil
}

// Construction option limits.
const (
	// DefaultMaxRecordBytes is the largest record a store admits unless
	// MaxRecordBytes says otherwise.
	DefaultMaxRecordBytes = 8 << 20
	// MaxRecordBytesCeiling is the largest MaxRecordBytes a store accepts.
	MaxRecordBytesCeiling = 256 << 20
)

// Option configures a store, or Verify.
type Option func(*options)

type options struct {
	admit          []Class
	anySigner      bool
	maxRecordBytes int
	trustMLDSA     [][]byte
	resolveKeys    [][]byte
	storedKeys     bool
}

// Admit lets a store keep records of the named classes besides ClassCapsule:
// ClassUnsignedCapsule and ClassEntry. Any other value is ErrInvalid.
func Admit(classes ...Class) Option {
	copied := slices.Clone(classes)
	return func(o *options) { o.admit = copied }
}

// AnySigner accepts a verified Producer Envelope from any signer. A store then
// takes no trusted keys.
func AnySigner() Option { return func(o *options) { o.anySigner = true } }

// TrustMLDSA authorizes ML-DSA-65 and ML-DSA-87 producer keys (raw public key
// bytes) beside the Ed25519 trusted list, which may then be empty.
func TrustMLDSA(keys ...[]byte) Option {
	copied := cloneKeys(keys)
	return func(o *options) { o.trustMLDSA = append(o.trustMLDSA, copied...) }
}

// ResolveKeys supplies ML-DSA public keys that only resolve a signature, which
// names its key by thumbprint. They authorize nothing: without AnySigner the
// signer must still be trusted (the constructor's list or TrustMLDSA).
func ResolveKeys(keys ...[]byte) Option {
	copied := cloneKeys(keys)
	return func(o *options) { o.resolveKeys = append(o.resolveKeys, copied...) }
}

// ResolveStoredKeys makes the store a ledger reader: an ML-DSA capsule record
// that holds the unbound artifact producer_public_key is verified with that
// stored key alone, so a wrong stored key is ErrInvalid even when the caller
// supplies the right one. The key authorizes nothing: without AnySigner the
// signer must still be trusted.
func ResolveStoredKeys() Option { return func(o *options) { o.storedKeys = true } }

func cloneKeys(keys [][]byte) [][]byte {
	out := make([][]byte, len(keys))
	for i, key := range keys {
		out[i] = bytes.Clone(key)
	}
	return out
}

// MaxRecordBytes sets the largest record Put admits, counting Capsule, envelope
// and original bytes: 1 to MaxRecordBytesCeiling. It limits admission only.
func MaxRecordBytes(n int) Option { return func(o *options) { o.maxRecordBytes = n } }

func newOptions(trusted int, opts []Option) (options, error) {
	o := options{maxRecordBytes: DefaultMaxRecordBytes}
	for _, option := range opts {
		if option == nil {
			return options{}, fmt.Errorf("%w: nil option", ErrInvalid)
		}
		option(&o)
	}
	for _, c := range o.admit {
		if c != ClassUnsignedCapsule && c != ClassEntry {
			return options{}, fmt.Errorf("%w: admit lists an unknown record class", ErrInvalid)
		}
	}
	for _, key := range append(append([][]byte{}, o.trustMLDSA...), o.resolveKeys...) {
		if len(key) != mldsa.MLDSA65PublicKeySize && len(key) != mldsa.MLDSA87PublicKeySize {
			return options{}, fmt.Errorf("%w: ML-DSA public key size", ErrInvalid)
		}
	}
	if o.anySigner && trusted+len(o.trustMLDSA) > 0 {
		return options{}, fmt.Errorf("%w: AnySigner takes no trusted keys", ErrInvalid)
	}
	if o.maxRecordBytes < 1 || o.maxRecordBytes > MaxRecordBytesCeiling {
		return options{}, fmt.Errorf("%w: max record bytes must be 1 to %d", ErrInvalid, MaxRecordBytesCeiling)
	}
	return o, nil
}

// checkClass reports ErrInvalid for a class this library does not know and
// ErrUnsupported for one that is not admitted.
func (o options) checkClass(c Class) error {
	switch {
	case c.IsZero():
		return nil
	case c != ClassUnsignedCapsule && c != ClassEntry:
		return fmt.Errorf("%w: record class", ErrInvalid)
	case !slices.Contains(o.admit, c):
		return fmt.Errorf("%w: the store does not admit %s records", ErrUnsupported, c)
	}
	return nil
}
