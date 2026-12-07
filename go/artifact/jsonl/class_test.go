package jsonl_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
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

// Only a string, "" included, is a byte member, and artifacts is an array.
func TestMissingMembersAreCorrupt(t *testing.T) {
	id := strings.Repeat("a", 64)
	good := map[string]string{"capsule": `""`, "producer_envelope": `""`, "artifacts": `[]`}
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	require.NoError(t, os.WriteFile(empty, []byte(`{"capsule_id":"`+id+`","class":"entry","capsule":"","producer_envelope":"","artifacts":[]}`+"\n"), 0o600))
	reader, err := jsonlstore.New(empty, "ns", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	_, err = reader.Get(t.Context(), id)
	require.NoError(t, err, "empty members are not missing ones")
	for _, member := range []string{"capsule", "producer_envelope", "artifacts"} {
		for _, value := range []string{"", "null"} {
			line := `{"capsule_id":"` + id + `","class":"entry"`
			for name, v := range good {
				if name == member {
					if v = value; v == "" {
						continue
					}
				}
				line += `,"` + name + `":` + v
			}
			path := filepath.Join(t.TempDir(), "a.jsonl")
			require.NoError(t, os.WriteFile(path, []byte(line+"}\n"), 0o600))
			store, err := jsonlstore.New(path, "ns", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
			require.NoError(t, err)
			_, err = store.Get(t.Context(), id)
			require.ErrorIs(t, err, artifact.ErrCorrupt, "%s=%q", member, value)
		}
	}
}
