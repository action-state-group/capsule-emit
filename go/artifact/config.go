package artifact

import (
	"crypto/ed25519"
	"fmt"
)

// Config is a store's validated construction options, and the admission and
// read checks that apply them. Every built-in backend uses it; a user-supplied
// backend can too.
type Config struct {
	namespace string
	trusted   []ed25519.PublicKey
	options   options
}

// NewConfig validates a constructor's arguments. trusted must be non-empty,
// and empty with AnySigner, so pinned keys are never silently ignored.
func NewConfig(namespace string, trusted []ed25519.PublicKey, opts ...Option) (Config, error) {
	if !namePattern.MatchString(namespace) {
		return Config{}, fmt.Errorf("%w: namespace", ErrInvalid)
	}
	o, err := newOptions(len(trusted), opts)
	if err != nil {
		return Config{}, err
	}
	if !o.anySigner && len(trusted)+len(o.trustMLDSA) == 0 {
		return Config{}, fmt.Errorf("%w: no trusted keys", ErrInvalid)
	}
	c := Config{namespace: namespace, options: o}
	for _, key := range trusted {
		if len(key) != ed25519.PublicKeySize {
			return Config{}, fmt.Errorf("%w: public key size", ErrInvalid)
		}
		c.trusted = append(c.trusted, append(ed25519.PublicKey(nil), key...))
	}
	return c, nil
}

// Namespace returns the storage scope.
func (c Config) Namespace() string { return c.namespace }

// Prepare runs Put's admission steps up to verification: the class check, the
// copy and limits of Prepare with the configured size limit, and Verify.
func (c Config) Prepare(record Record) (Record, error) {
	if err := c.options.checkClass(record.Class); err != nil {
		return Record{}, err
	}
	prepared, err := prepare(record, c.options.maxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	if err := c.Verify(prepared); err != nil {
		return Record{}, err
	}
	return prepared, nil
}

// Verify runs the fail-closed checks of a read.
func (c Config) Verify(record Record) error {
	_, err := verify(record, c.trusted, c.options)
	return err
}
