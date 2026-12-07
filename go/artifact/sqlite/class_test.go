package sqlite_test

import (
	"crypto/ed25519"
	"database/sql"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	sqlitestore "github.com/action-state-group/capsule-emit/go/artifact/sqlite"
	"github.com/stretchr/testify/require"
)

var backend = testutil.SQLBackend{
	New: func(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (testutil.SQLStore, error) {
		return sqlitestore.New(db, namespace, trusted, opts...)
	},
}

func TestMigrate(t *testing.T) { backend.Migration(t, openTestDB(t), "schema.sql") }

func TestRecordClasses(t *testing.T) {
	for name, limit := range map[string]int{"default": artifact.DefaultMaxRecordBytes, "configured": 24 << 20} {
		t.Run(name, func(t *testing.T) { backend.Classes(t, openTestDB(t), "classes", limit) })
	}
}

// A rolled back migration leaves an open store reading: SQLite DDL is
// transactional, so the column is not remembered.
func TestRolledBackMigration(t *testing.T) {
	db := openTestDB(t)
	v, err := artifacttest.Load()
	require.NoError(t, err)
	store, err := sqlitestore.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	_, err = db.ExecContext(t.Context(), "ALTER TABLE capsule_store_capsules DROP COLUMN record_class")
	require.NoError(t, err)
	basic := v.Records["basic"]
	require.NoError(t, store.Put(t.Context(), basic))
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), "ALTER TABLE capsule_store_capsules ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'")
	require.NoError(t, err)
	_, err = store.GetTx(t.Context(), tx, basic.CapsuleID, false)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	_, err = store.Get(t.Context(), basic.CapsuleID)
	require.NoError(t, err)
}

func TestNonTextRecordClassIsCorrupt(t *testing.T) {
	db := openTestDB(t)
	v, err := artifacttest.Load()
	require.NoError(t, err)
	store, err := sqlitestore.New(db, "conformance", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	entry := v.Records["class.entry"]
	require.NoError(t, store.Put(t.Context(), entry))
	_, err = db.ExecContext(t.Context(), "UPDATE capsule_store_capsules SET record_class=CAST('entry' AS BLOB)")
	require.NoError(t, err)
	_, err = store.Get(t.Context(), entry.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrCorrupt)
}
