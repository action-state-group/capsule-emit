package jsonl_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	jsonlstore "github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A line longer than the reading store's limit is still reopened, read and
// carried through a purge's rewrite.
func TestLargeRecordReopenedByDefaultStore(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	key, err := hex.DecodeString(v.Keys["trusted"])
	require.NoError(t, err)
	trusted := []ed25519.PublicKey{key}
	path := filepath.Join(t.TempDir(), "a.jsonl")
	writer, err := jsonlstore.New(path, "ns", trusted, artifact.Admit(artifact.ClassEntry), artifact.MaxRecordBytes(24<<20))
	require.NoError(t, err)
	require.NoError(t, writer.Init(t.Context()))
	large := artifact.Record{CapsuleID: strings.Repeat("e", 64), Class: artifact.ClassEntry, Capsule: make([]byte, 20<<20)}
	require.NoError(t, writer.Put(t.Context(), large))
	require.NoError(t, writer.Put(t.Context(), v.Records["basic"]))

	reader, err := jsonlstore.New(path, "ns", trusted, artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, reader.Purge(t.Context(), v.Records["basic"].CapsuleID))
	got, err := reader.Get(t.Context(), large.CapsuleID)
	require.NoError(t, err)
	assert.Len(t, got.Capsule, 20<<20)
}
