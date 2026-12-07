package testutil_test

import (
	"crypto/ed25519"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	sqlitestore "github.com/action-state-group/capsule-emit/go/artifact/sqlite"
	"github.com/stretchr/testify/require"
)

// The shared SQL backend checks, run here on SQLite with a small size limit.
func TestSQLBackend(t *testing.T) {
	backend := testutil.SQLBackend{
		New: func(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (testutil.SQLStore, error) {
			return sqlitestore.New(db, namespace, trusted, opts...)
		},
		Rebind: func(q string) string { return q },
	}
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "a.db"))
		require.NoError(t, err)
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		return db
	}
	backend.Migration(t, open(), "../../sqlite/schema.sql")
	db := open()
	_, err := db.ExecContext(t.Context(), "PRAGMA foreign_keys=ON")
	require.NoError(t, err)
	store, err := backend.New(db, "classes", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	backend.Classes(t, db, "classes", 1<<20)
}
