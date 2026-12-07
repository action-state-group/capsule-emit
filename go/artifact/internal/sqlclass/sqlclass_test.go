package sqlclass

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

const (
	exists = `SELECT COUNT(*) FROM pragma_table_info('t') WHERE name='record_class'`
	add    = `ALTER TABLE t ADD COLUMN record_class TEXT NOT NULL DEFAULT 'capsule'`
)

func open(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "a.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = db.ExecContext(t.Context(), "CREATE TABLE t(id TEXT)")
	require.NoError(t, err)
	return db
}

func inTx(t *testing.T, db *sql.DB, f func(*sql.Tx)) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, tx.Rollback()) }()
	f(tx)
}

func TestColumn(t *testing.T) {
	db := open(t)
	c := &Column{Exists: exists, Add: add, Cache: true}
	inTx(t, db, func(tx *sql.Tx) {
		expr, err := c.Select(t.Context(), tx)
		require.NoError(t, err)
		assert.Equal(t, "'capsule'", expr)
		column, _, args, err := c.Insert(t.Context(), tx, "")
		require.NoError(t, err)
		assert.Empty(t, column)
		assert.Empty(t, args)
		_, _, _, err = c.Insert(t.Context(), tx, artifact.ClassEntry)
		require.ErrorContains(t, err, "run Migrate")
	})
	require.NoError(t, c.Migrate(t.Context(), db))
	require.NoError(t, c.Migrate(t.Context(), db))
	inTx(t, db, func(tx *sql.Tx) {
		expr, err := c.Select(t.Context(), tx)
		require.NoError(t, err)
		assert.Equal(t, "record_class", expr)
		column, placeholder, args, err := c.Insert(t.Context(), tx, artifact.ClassEntry)
		require.NoError(t, err)
		assert.Equal(t, ",record_class", column)
		assert.Equal(t, ",?", placeholder)
		assert.Equal(t, []any{"entry"}, args)
	})
	// A column once seen is not looked up again.
	_, err := db.ExecContext(t.Context(), "ALTER TABLE t DROP COLUMN record_class")
	require.NoError(t, err)
	inTx(t, db, func(tx *sql.Tx) {
		expr, err := c.Select(t.Context(), tx)
		require.NoError(t, err)
		assert.Equal(t, "record_class", expr)
	})
}

func TestColumnErrors(t *testing.T) {
	db := open(t)
	broken := &Column{Exists: "SELECT nothing FROM nowhere", Add: add}
	require.Error(t, broken.Migrate(t.Context(), db))
	inTx(t, db, func(tx *sql.Tx) {
		_, err := broken.Select(t.Context(), tx)
		require.Error(t, err)
		_, _, _, err = broken.Insert(t.Context(), tx, artifact.ClassEntry)
		require.Error(t, err)
	})

	// Another process adds the column between the check and the ALTER: only an
	// error Raced recognizes is ignored.
	_, err := db.ExecContext(t.Context(), add)
	require.NoError(t, err)
	stale := &Column{Exists: "SELECT 0", Add: add}
	require.ErrorContains(t, stale.Migrate(t.Context(), db), "migrate artifact store")
	stale.Raced = func(err error) bool { return strings.Contains(err.Error(), "duplicate column name") }
	require.NoError(t, stale.Migrate(t.Context(), db))
	stale.Raced = func(err error) bool { return errors.Is(err, sql.ErrNoRows) }
	require.Error(t, stale.Migrate(t.Context(), db))
}
