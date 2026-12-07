package artifacttest_test

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	jsonlstore "github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	sqlitestore "github.com/action-state-group/capsule-emit/go/artifact/sqlite"
	"github.com/stretchr/testify/require"
)

// Every skipped name is a vector, and every vector that needs record classes is
// skipped.
func TestPendingRecordClassesAreVectors(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	for _, c := range v.Cases {
		require.Equal(t, len(c.Requires) > 0 && c.Requires[0] == "record_classes",
			artifacttest.PendingRecordClasses(c.Name), c.Name)
	}
	for _, o := range v.Open {
		needs := o.Admit != nil || o.AnySigner || o.MaxRecordBytes != nil
		require.Equal(t, needs, artifacttest.PendingRecordClasses(o.Name), o.Name)
	}
}

// A store that predates record classes reads another class's SQL row as
// corrupt, and still reads a capsule row beside it. The same rows under the
// classless checksum are not corrupt, so the class is what makes them so.
func TestOlderStoreReadsANewClassRowAsCorrupt(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "a.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	key, err := hex.DecodeString(v.Keys["trusted"])
	require.NoError(t, err)
	store, err := sqlitestore.New(db, "ns", []ed25519.PublicKey{key})
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	require.NoError(t, store.Put(t.Context(), v.Records["empty"]))
	checked := 0
	for _, golden := range v.Checksums {
		if !artifacttest.PendingRecordClasses(golden.Record) {
			continue
		}
		var class struct {
			Class string `json:"class"`
		}
		for _, line := range v.Lines {
			if line.Record == golden.Record {
				require.NoError(t, jsonv2.Unmarshal([]byte(line.Line), &class))
			}
		}
		require.NotEmpty(t, class.Class, golden.Record)
		record := v.Records[golden.Record]
		sum, err := record.StorageChecksum()
		require.NoError(t, err)
		require.NotEqual(t, golden.StorageChecksum, sum, golden.Record)
		for _, table := range []string{"capsule_store_artifacts", "capsule_store_capsules"} {
			_, err = db.ExecContext(t.Context(), "DELETE FROM "+table+" WHERE capsule_id=?", record.CapsuleID)
			require.NoError(t, err)
		}
		_, err = db.ExecContext(t.Context(), `INSERT INTO capsule_store_capsules
			(namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256,record_class) VALUES(?,?,?,?,?,?)`,
			"ns", record.CapsuleID, record.Capsule, append([]byte{}, record.ProducerEnvelope...), sum, class.Class)
		require.NoError(t, err)
		for _, a := range record.Artifacts {
			var content any
			var purged any
			if a.State == artifact.Present {
				content = append([]byte{}, a.Content...)
			}
			if a.State == artifact.Purged {
				purged = "2026-01-01T00:00:00Z"
			}
			_, err = db.ExecContext(t.Context(), `INSERT INTO capsule_store_artifacts
				(namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state,purged_at)
				VALUES(?,?,?,?,?,?,?,?)`,
				"ns", record.CapsuleID, a.Name, a.Binding, content, a.ContentSHA256, a.State, purged)
			require.NoError(t, err)
		}
		_, err = store.Get(t.Context(), record.CapsuleID)
		require.NotErrorIs(t, err, artifact.ErrCorrupt, golden.Record)
		_, err = db.ExecContext(t.Context(), "UPDATE capsule_store_capsules SET record_sha256=? WHERE capsule_id=?",
			golden.StorageChecksum, record.CapsuleID)
		require.NoError(t, err)
		_, err = store.Get(t.Context(), record.CapsuleID)
		require.ErrorIs(t, err, artifact.ErrCorrupt, golden.Record)
		checked++
	}
	require.Equal(t, 4, checked)
	_, err = store.Get(t.Context(), v.Records["empty"].CapsuleID)
	require.NoError(t, err)
}

// A JSONL store that predates record classes ignores the class member and
// refuses the record, because it has no producer envelope.
func TestOlderJSONLStoreRefusesANewClassLine(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	key, err := hex.DecodeString(v.Keys["trusted"])
	require.NoError(t, err)
	checked := 0
	for _, line := range v.Lines {
		if !artifacttest.PendingRecordClasses(line.Record) {
			continue
		}
		path := filepath.Join(t.TempDir(), "a.jsonl")
		require.NoError(t, os.WriteFile(path, []byte(line.Line+"\n"), 0o600))
		store, err := jsonlstore.New(path, "ns", []ed25519.PublicKey{key})
		require.NoError(t, err)
		_, err = store.Get(t.Context(), v.Records[line.Record].CapsuleID)
		require.ErrorIs(t, err, artifact.ErrInvalid, line.Record)
		checked++
	}
	require.Equal(t, 4, checked)
}
