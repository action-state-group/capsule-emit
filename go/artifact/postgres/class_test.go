package postgres_test

import (
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	"github.com/action-state-group/capsule-emit/go/artifact/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var backend = testutil.SQLBackend{
	New: func(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (testutil.SQLStore, error) {
		return postgres.New(db, namespace, trusted, opts...)
	},
	Rebind: func(query string) string {
		for n := 1; strings.Contains(query, "?"); n++ {
			query = strings.Replace(query, "?", "$"+strconv.Itoa(n), 1)
		}
		return query
	},
}

// emptySchema creates a schema of its own for a test that changes it.
func emptySchema(t *testing.T) *sql.DB {
	t.Helper()
	admin := openTestDB(t)
	name := fmt.Sprintf("capsule_migrate_%d", os.Getpid())
	for _, statement := range []string{"DROP SCHEMA IF EXISTS " + name + " CASCADE", "CREATE SCHEMA " + name} {
		_, err := admin.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	dsn, err := url.Parse(os.Getenv("CAPSULE_STORAGE_TEST_POSTGRES_DSN"))
	require.NoError(t, err)
	query := dsn.Query()
	query.Set("search_path", name)
	dsn.RawQuery = query.Encode()
	db, err := sql.Open("pgx", dsn.String())
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, db.Close())
		_, err := admin.Exec("DROP SCHEMA " + name + " CASCADE")
		assert.NoError(t, err)
	})
	return db
}

func TestMigrate(t *testing.T) { backend.Migration(t, emptySchema(t), "schema.sql") }

func TestRecordClasses(t *testing.T) {
	for name, limit := range map[string]int{"default": artifact.DefaultMaxRecordBytes, "configured": 9 << 20} {
		t.Run(name, func(t *testing.T) { backend.Classes(t, emptySchema(t), "classes", limit) })
	}
}

// A rolled back migration leaves an open store reading: PostgreSQL DDL is
// transactional, so the column is not remembered.
func TestRolledBackMigration(t *testing.T) {
	db := emptySchema(t)
	v, err := artifacttest.Load()
	require.NoError(t, err)
	store, err := postgres.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, store.Init(t.Context()))
	_, err = db.ExecContext(t.Context(), "ALTER TABLE capsule_store_capsules DROP COLUMN record_class")
	require.NoError(t, err)
	basic := v.Records["basic"]
	require.NoError(t, store.Put(t.Context(), basic))
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), "ALTER TABLE capsule_store_capsules ADD COLUMN record_class VARCHAR(32) NOT NULL DEFAULT 'capsule'")
	require.NoError(t, err)
	_, err = store.GetTx(t.Context(), tx, basic.CapsuleID, false)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	_, err = store.Get(t.Context(), basic.CapsuleID)
	require.NoError(t, err)
}

// The column is probed on the table the statements use, here one that
// search_path finds in its second schema.
func TestRecordClassColumnInALaterSchema(t *testing.T) {
	db := emptySchema(t)
	var tables string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&tables))
	first := tables + "_first"
	v, err := artifacttest.Load()
	require.NoError(t, err)
	provision, err := postgres.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, provision.Init(t.Context()))
	for _, statement := range []string{"DROP SCHEMA IF EXISTS " + first + " CASCADE", "CREATE SCHEMA " + first} {
		_, err = db.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := db.Exec("DROP SCHEMA " + first + " CASCADE")
		assert.NoError(t, err)
	})
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(t.Context(), "SET search_path TO "+first+", "+tables)
	require.NoError(t, err)
	store, err := postgres.New(db, "conformance", nil, artifact.AnySigner(), artifact.Admit(artifact.ClassEntry))
	require.NoError(t, err)
	entry := v.Records["class.entry"]
	require.NoError(t, store.Put(t.Context(), entry))
	got, err := store.Get(t.Context(), entry.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, artifact.ClassEntry, got.Class)
}

// The index tables are probed, and kept, where search_path finds them: here in
// its second schema.
func TestIndexInALaterSchema(t *testing.T) {
	db := emptySchema(t)
	var tables string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&tables))
	first := tables + "_first"
	v, err := artifacttest.Load()
	require.NoError(t, err)
	declarer, err := postgres.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	require.NoError(t, declarer.InitIndex(t.Context(), []string{"operator"}))
	for _, statement := range []string{"DROP SCHEMA IF EXISTS " + first + " CASCADE", "CREATE SCHEMA " + first} {
		_, err = db.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := db.Exec("DROP SCHEMA " + first + " CASCADE")
		assert.NoError(t, err)
	})
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(t.Context(), "SET search_path TO "+first+", "+tables)
	require.NoError(t, err)
	store, err := postgres.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	record := v.Records["index.a"]
	require.NoError(t, store.Put(t.Context(), record))
	// As after an interrupted or earlier provisioning.
	_, err = db.ExecContext(t.Context(), "DROP TABLE "+tables+".capsule_store_index")
	require.NoError(t, err)
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
	require.NoError(t, store.Reindex(t.Context(), []string{"operator"}))
	page, err := store.Find(t.Context(), artifact.Query{})
	require.NoError(t, err)
	assert.Equal(t, []string{record.CapsuleID}, page.IDs)
	var shadows int
	require.NoError(t, db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM pg_tables WHERE schemaname=$1", first).Scan(&shadows))
	assert.Zero(t, shadows)
}
