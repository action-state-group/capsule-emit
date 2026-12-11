// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An originals file an Ed25519 book wrote, reopened with an ML-DSA key trusted
// too, still reads the old record and takes ML-DSA ones.
func TestOpenOriginalsFileWithOptionsTrustsMLDSA(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	path := filepath.Join(f.dir, "originals.jsonl")
	payload := `{"order":17}`
	cfg := f.config(t)
	book := openConfig(t, cfg)
	old, err := book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), ownSealer(t, 1, payload, nil))
	require.NoError(t, err)
	require.NoError(t, book.Release())

	identity := mldsaIdentity(t, 1)
	trusted := []ed25519.PublicKey{cfg.Signer.PublicKey()}
	originals, err := OpenOriginalsFileWithOptions(ctx, path, "book", trusted, artifact.TrustMLDSA(identity.PublicKey()))
	require.NoError(t, err)
	cfg = f.config(t)
	cfg.Originals, cfg.RecordIdentity = originals, &identity
	book = openConfig(t, cfg)
	payload2 := `{"order":18}`
	sealed, err := book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload2), callerSealer(t, payload2, identity))
	require.NoError(t, err)

	reopened, err := OpenOriginalsFileWithOptions(ctx, path, "book", trusted, artifact.TrustMLDSA(identity.PublicKey()))
	require.NoError(t, err)
	for _, id := range []string{old.RecordID, sealed.RecordID} {
		held, err := reopened.Get(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, id, held.CapsuleID)
	}
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// A key given only to resolve the envelope does not authorize its signer.
func TestOpenOriginalsFileWithOptionsRefusesAKeyItDoesNotTrust(t *testing.T) {
	ctx := context.Background()
	identity := mldsaIdentity(t, 1)
	for name, tc := range map[string]struct {
		opts []artifact.Option
		want error
	}{
		"no option":      {nil, artifact.ErrInvalid},
		"resolve only":   {[]artifact.Option{artifact.ResolveKeys(identity.PublicKey())}, artifact.ErrUntrustedSigner},
		"another signer": {[]artifact.Option{artifact.TrustMLDSA(mldsaIdentity(t, 2).PublicKey())}, artifact.ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "book-a", 1)
			cfg := f.config(t)
			originals, err := OpenOriginalsFileWithOptions(ctx, filepath.Join(f.dir, "o.jsonl"), "book", []ed25519.PublicKey{cfg.Signer.PublicKey()}, tc.opts...)
			require.NoError(t, err)
			cfg.Originals, cfg.RecordIdentity = originals, &identity
			book := openConfig(t, cfg)
			payload := `{"order":17}`
			_, err = book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), callerSealer(t, payload, identity))
			assert.ErrorIs(t, err, tc.want)
			assert.Zero(t, book.Size())
		})
	}
}
