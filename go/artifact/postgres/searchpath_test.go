package postgres_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	"github.com/action-state-group/capsule-emit/go/artifact/postgres"
)

var indexTables = []string{"capsule_store_index_paths", "capsule_store_index_records", "capsule_store_index"}

// twoSchemas returns two empty schemas and a pool for a search_path over them.
func twoSchemas(t *testing.T) (app, shared string, open func(searchPath string) *sql.DB) {
	t.Helper()
	admin := openTestDB(t)
	app = fmt.Sprintf("capsule_app_%d", os.Getpid())
	shared = fmt.Sprintf("capsule_shared_%d", os.Getpid())
	drop := "DROP SCHEMA IF EXISTS " + app + ", " + shared + " CASCADE"
	for _, statement := range []string{drop, "CREATE SCHEMA " + app, "CREATE SCHEMA " + shared} {
		_, err := admin.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := admin.Exec(drop)
		assert.NoError(t, err)
	})
	return app, shared, func(searchPath string) *sql.DB {
		dsn, err := url.Parse(os.Getenv("CAPSULE_STORAGE_TEST_POSTGRES_DSN"))
		require.NoError(t, err)
		query := dsn.Query()
		query.Set("search_path", searchPath)
		dsn.RawQuery = query.Encode()
		db, err := sql.Open("pgx", dsn.String())
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, db.Close()) })
		return db
	}
}

func anySigner(t *testing.T, db *sql.DB) *postgres.Store {
	t.Helper()
	store, err := postgres.New(db, "conformance", nil, artifact.AnySigner())
	require.NoError(t, err)
	return store
}

func tablesIn(t *testing.T, db *sql.DB, schema string) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(t.Context(),
		"SELECT COUNT(*) FROM pg_tables WHERE schemaname=$1", schema).Scan(&n))
	return n
}

func provisioning(store *postgres.Store) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"Init":      store.Init,
		"InitIndex": func(ctx context.Context) error { return store.InitIndex(ctx, []string{"operator"}) },
		"Reindex":   func(ctx context.Context) error { return store.Reindex(ctx, []string{"operator"}) },
	}
}

// With search_path = app, shared and the tables in shared, provisioning never
// creates a table in app that would hide one of them.
func TestProvisioningBehindALaterSchema(t *testing.T) {
	v, err := artifacttest.Load()
	require.NoError(t, err)
	record := v.Records["index.a"]
	byOperator := artifact.Query{Where: map[string]string{"operator": "op-a"}}
	setup := func(t *testing.T) (app, shared string, owner, later *sql.DB) {
		app, shared, open := twoSchemas(t)
		owner = open(shared)
		store := anySigner(t, owner)
		require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
		require.NoError(t, store.Put(t.Context(), record))
		require.NoError(t, store.Put(t.Context(), v.Records["basic"]))
		return app, shared, owner, open(app + "," + shared)
	}

	t.Run("whole set", func(t *testing.T) {
		app, _, _, later := setup(t)
		store := anySigner(t, later)
		for name, provision := range provisioning(store) {
			require.NoError(t, provision(t.Context()), name)
			assert.Zero(t, tablesIn(t, later, app), name)
		}
		got, err := store.Get(t.Context(), v.Records["basic"].CapsuleID)
		require.NoError(t, err)
		assert.ElementsMatch(t, v.Records["basic.stored"].Artifacts, got.Artifacts)
		page, err := store.Find(t.Context(), byOperator)
		require.NoError(t, err)
		assert.Equal(t, []string{record.CapsuleID}, page.IDs)
	})

	for name, missing := range map[string][]string{
		"no index tables":       indexTables,
		"no originals table":    {"capsule_store_artifacts"},
		"no index values table": {"capsule_store_index"},
	} {
		t.Run(name, func(t *testing.T) {
			app, _, owner, later := setup(t)
			for _, table := range missing {
				_, err := owner.ExecContext(t.Context(), "DROP TABLE "+table)
				require.NoError(t, err)
			}
			for call, provision := range provisioning(anySigner(t, later)) {
				err := provision(t.Context())
				require.ErrorIs(t, err, artifact.ErrInvalid, call)
				assert.ErrorContains(t, err, "provision", call)
				assert.Zero(t, tablesIn(t, later, app), call)
			}
			assert.Equal(t, 5-len(missing), tablesIn(t, owner, tablesSchema(t, owner)))
		})
	}

	// An empty record table in the first schema: rebuilding from it would empty
	// the index of the records in shared.
	t.Run("records table in front", func(t *testing.T) {
		app, shared, owner, later := setup(t)
		_, err := owner.ExecContext(t.Context(), "CREATE TABLE "+app+".capsule_store_capsules (LIKE "+shared+".capsule_store_capsules INCLUDING ALL)")
		require.NoError(t, err)
		require.ErrorIs(t, anySigner(t, later).Reindex(t.Context(), []string{"operator"}), artifact.ErrInvalid)
		page, err := anySigner(t, owner).Find(t.Context(), byOperator)
		require.NoError(t, err)
		assert.Equal(t, []string{record.CapsuleID}, page.IDs)
	})

	// A temporary table stands in front of the stored one: rebuilding from it
	// would empty the index of the records in shared.
	t.Run("temporary table", func(t *testing.T) {
		_, _, owner, later := setup(t)
		later.SetMaxOpenConns(1)
		_, err := later.ExecContext(t.Context(), "CREATE TEMPORARY TABLE capsule_store_capsules (LIKE capsule_store_capsules INCLUDING ALL)")
		require.NoError(t, err)
		require.ErrorIs(t, anySigner(t, later).Reindex(t.Context(), []string{"operator"}), artifact.ErrInvalid)
		page, err := anySigner(t, owner).Find(t.Context(), byOperator)
		require.NoError(t, err)
		assert.Equal(t, []string{record.CapsuleID}, page.IDs)
	})
}

func tablesSchema(t *testing.T, db *sql.DB) string {
	t.Helper()
	var schema string
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&schema))
	return schema
}

// Init looks for the tables only once it holds the provisioning lock, so it
// sees what the holder committed.
func TestInitWaitsForAConcurrentProvisioning(t *testing.T) {
	app, shared, open := twoSchemas(t)
	owner, later := open(shared), open(app+","+shared)
	holder, err := owner.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback() }()
	_, err = holder.ExecContext(t.Context(), "SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))")
	require.NoError(t, err)
	schema, err := os.ReadFile("schema.sql")
	require.NoError(t, err)
	_, err = holder.ExecContext(t.Context(), string(schema))
	require.NoError(t, err)
	done := make(chan error, 1)
	store := anySigner(t, later)
	go func() { done <- store.Init(t.Context()) }()
	require.Eventually(t, func() bool {
		var n int
		err := owner.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted"+
			" AND database=(SELECT oid FROM pg_database WHERE datname=current_database())").Scan(&n)
		return err == nil && n > 0
	}, 30*time.Second, 20*time.Millisecond)
	require.NoError(t, holder.Commit())
	require.NoError(t, <-done)
	assert.Zero(t, tablesIn(t, later, app))
}

// Compatibility: a database provisioned before the index tables existed still
// gets them in the schema that holds its records.
func TestInitAddsTheIndexTablesBesideTheRecords(t *testing.T) {
	_, shared, open := twoSchemas(t)
	db := open(shared)
	store := anySigner(t, db)
	require.NoError(t, store.Init(t.Context()))
	for _, table := range indexTables {
		_, err := db.ExecContext(t.Context(), "DROP TABLE "+table)
		require.NoError(t, err)
	}
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
	assert.Equal(t, 5, tablesIn(t, db, shared))
}

// The declaration runs in a transaction of its own, on whatever connection the
// pool gives it, so it checks the tables again.
func TestReindexChecksTheTablesWhereItRebuilds(t *testing.T) {
	app, shared, open := twoSchemas(t)
	v, err := artifacttest.Load()
	require.NoError(t, err)
	record := v.Records["index.a"]
	owner := open(shared)
	require.NoError(t, anySigner(t, owner).InitIndex(t.Context(), []string{"operator"}))
	require.NoError(t, anySigner(t, owner).Put(t.Context(), record))
	holder, err := owner.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = holder.Rollback() }()
	_, err = holder.ExecContext(t.Context(), "SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_index:conformance',0))")
	require.NoError(t, err)
	done := make(chan error, 1)
	store := anySigner(t, open(app+","+shared))
	go func() { done <- store.Reindex(t.Context(), []string{"operator"}) }()
	require.Eventually(t, func() bool {
		var n int
		err := owner.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted"+
			" AND database=(SELECT oid FROM pg_database WHERE datname=current_database())").Scan(&n)
		return err == nil && n > 0
	}, 30*time.Second, 20*time.Millisecond)
	_, err = owner.ExecContext(t.Context(), "CREATE TABLE "+app+".capsule_store_capsules (LIKE "+shared+".capsule_store_capsules INCLUDING ALL)")
	require.NoError(t, err)
	require.NoError(t, holder.Commit())
	require.ErrorIs(t, <-done, artifact.ErrInvalid)
	page, err := anySigner(t, owner).Find(t.Context(), artifact.Query{})
	require.NoError(t, err)
	assert.Equal(t, []string{record.CapsuleID}, page.IDs)
}
