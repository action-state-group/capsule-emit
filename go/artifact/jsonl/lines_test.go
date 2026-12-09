package jsonl_test

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	jsonlstore "github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJSONLLinesLongerThanReadBuffer: lines several times the read buffer, and
// short lines after them, keep their offsets through the open scan and a purge
// rewrite; a long torn last line stays unindexed and is kept byte for byte.
func TestJSONLLinesLongerThanReadBuffer(t *testing.T) {
	record, pub := testutil.Record(t, "jsonl-long")
	path := filepath.Join(t.TempDir(), "artifacts.jsonl")
	// Filler lines carry only a capsule_id and padding: enough to be indexed.
	long := func(c string, size int) string {
		return fmt.Sprintf(`{"capsule_id":%q,"capsule":%q}`, strings.Repeat(c, 64), strings.Repeat("A", size)) + "\n"
	}
	// Complete JSON but for its newline: only the missing '\n' keeps it out.
	torn := strings.TrimSuffix(long("c", 200<<10), "\n")
	require.NoError(t, os.WriteFile(path, []byte(long("a", 300<<10)+long("b", 12)+long("d", 150<<10)), 0o600))

	keys := []ed25519.PublicKey{pub}
	store, err := jsonlstore.New(path, "test-long", keys)
	require.NoError(t, err)
	require.NoError(t, store.Put(t.Context(), record))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = f.WriteString(torn)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	reopened, err := jsonlstore.New(path, "test-long", keys)
	require.NoError(t, err)
	got, err := reopened.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, record.Capsule, got.Capsule)
	_, err = reopened.Get(t.Context(), strings.Repeat("c", 64))
	require.ErrorIs(t, err, artifact.ErrNotFound)
	// The filler lines are found at their offsets, then rejected as records.
	for _, c := range []string{"a", "b", "d"} {
		_, err = reopened.Get(t.Context(), strings.Repeat(c, 64))
		require.ErrorIs(t, err, artifact.ErrCorrupt, c)
		assert.ErrorContains(t, err, "malformed record", c)
	}

	require.NoError(t, reopened.Purge(t.Context(), record.CapsuleID))
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	lines, beforeLines := bytes.Split(after, []byte("\n")), bytes.Split(before, []byte("\n"))
	require.Len(t, lines, len(beforeLines))
	for _, i := range []int{0, 1, 2, 4} { // every line but the purged one
		assert.True(t, bytes.Equal(beforeLines[i], lines[i]), "line %d", i)
	}
	_, err = reopened.Get(t.Context(), record.CapsuleID)
	require.NoError(t, err)
	_, err = reopened.Get(t.Context(), strings.Repeat("c", 64))
	require.ErrorIs(t, err, artifact.ErrNotFound)
}

// BenchmarkNew measures what each process pays to open a store and build its
// index, by store size.
func BenchmarkNew(b *testing.B) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(b, err)
	for _, n := range []int{1000, 8000} {
		b.Run(fmt.Sprintf("records=%d", n), func(b *testing.B) {
			var data bytes.Buffer
			for i := range n {
				fmt.Fprintf(&data, `{"capsule_id":"%064x","capsule":%q,"producer_envelope":%q,"artifacts":[]}`+"\n", i, strings.Repeat("A", 4000), strings.Repeat("B", 200))
			}
			path := filepath.Join(b.TempDir(), "artifacts.jsonl")
			require.NoError(b, os.WriteFile(path, data.Bytes(), 0o600))
			b.SetBytes(int64(data.Len()))
			b.ReportAllocs()
			for b.Loop() {
				_, err := jsonlstore.New(path, "bench", []ed25519.PublicKey{pub})
				require.NoError(b, err)
			}
		})
	}
}
