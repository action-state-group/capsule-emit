package mysql_test

import (
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"os"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/testutil"
	mysqlstore "github.com/action-state-group/capsule-emit/go/artifact/mysql"
	"github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var backend = testutil.SQLBackend{
	New: func(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (testutil.SQLStore, error) {
		return mysqlstore.New(db, namespace, trusted, opts...)
	},
}

// emptyDB creates a database of its own for a test that changes the schema.
func emptyDB(t *testing.T) *sql.DB {
	t.Helper()
	admin := openTestDB(t)
	name := fmt.Sprintf("capsule_migrate_%d", os.Getpid())
	for _, statement := range []string{"DROP DATABASE IF EXISTS " + name, "CREATE DATABASE " + name} {
		_, err := admin.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	config, err := mysql.ParseDSN(os.Getenv("CAPSULE_STORAGE_TEST_DSN"))
	require.NoError(t, err)
	config.DBName = name
	db, err := sql.Open("mysql", config.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, db.Close())
		_, err := admin.Exec("DROP DATABASE " + name)
		assert.NoError(t, err)
	})
	return db
}

func TestMigrate(t *testing.T) { backend.Migration(t, emptyDB(t), "schema.sql") }

// 16 MiB is above the default, and twice it is below MySQL's default
// max_allowed_packet of 64 MiB.
func TestRecordClasses(t *testing.T) {
	for name, limit := range map[string]int{"default": artifact.DefaultMaxRecordBytes, "configured": 16 << 20} {
		t.Run(name, func(t *testing.T) { backend.Classes(t, emptyDB(t), "classes", limit) })
	}
}
