package testutil

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/artifacttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SQLStore is what every SQL backend implements.
type SQLStore interface {
	artifact.TxStore
	artifact.IndexStore
	Migrate(ctx context.Context) error
}

// SQLBackend adapts one SQL backend to the record class tests.
type SQLBackend struct {
	New func(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (SQLStore, error)
	// Rebind rewrites "?" placeholders, when the driver needs it.
	Rebind func(string) string
}

func (b SQLBackend) open(t *testing.T, db *sql.DB, namespace string, opts ...artifact.Option) SQLStore {
	t.Helper()
	store, err := b.New(db, namespace, []ed25519.PublicKey{trustedKey(t)}, opts...)
	require.NoError(t, err)
	return store
}

func (b SQLBackend) bind(q string) string {
	if b.Rebind != nil {
		return b.Rebind(q)
	}
	return q
}

func vectors(t *testing.T) artifacttest.Vectors {
	t.Helper()
	v, err := artifacttest.Load()
	require.NoError(t, err)
	return v
}

func trustedKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	key, err := hex.DecodeString(vectors(t).Keys["trusted"])
	require.NoError(t, err)
	return key
}

// Migration runs on an empty database db: it provisions the schema as it was
// before the record_class column (schema is the current DDL file) and migrates.
func (b SQLBackend) Migration(t *testing.T, db *sql.DB, schema string) {
	ddl, err := os.ReadFile(schema)
	require.NoError(t, err)
	var old []string
	for _, line := range strings.Split(string(ddl), "\n") {
		if !strings.Contains(line, "record_class") {
			old = append(old, line)
		}
	}
	require.NotEqual(t, string(ddl), strings.Join(old, "\n"))
	for _, statement := range strings.Split(strings.Join(old, "\n"), ";") {
		if strings.TrimSpace(statement) != "" {
			_, err := db.ExecContext(t.Context(), statement)
			require.NoError(t, err)
		}
	}
	checksums := func() []string {
		rows, err := db.QueryContext(t.Context(), `SELECT capsule_id,record_sha256 FROM capsule_store_capsules ORDER BY capsule_id`)
		require.NoError(t, err)
		defer func() { require.NoError(t, rows.Close()) }()
		var out []string
		for rows.Next() {
			var id, sum string
			require.NoError(t, rows.Scan(&id, &sum))
			out = append(out, id+" "+sum)
		}
		require.NoError(t, rows.Err())
		return out
	}
	hasColumn := func() bool {
		_, err := db.ExecContext(t.Context(), `SELECT record_class FROM capsule_store_capsules WHERE 1=0`)
		return err == nil
	}

	v := vectors(t)
	store := b.open(t, db, "conformance", artifact.Admit(artifact.ClassEntry))
	require.NoError(t, store.Init(t.Context()))
	require.False(t, hasColumn(), "Init must not alter an existing table")
	// Unmigrated, capsule records work as before and another class does not.
	basic, entry := v.Records["basic"], v.Records["class.entry"]
	require.NoError(t, store.Put(t.Context(), basic))
	require.NoError(t, store.Put(t.Context(), basic))
	got, err := store.Get(t.Context(), basic.CapsuleID)
	require.NoError(t, err)
	assert.Empty(t, artifacttest.Diff(v.Records["basic.stored"], got))
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))
	require.ErrorContains(t, store.Put(t.Context(), entry), "Migrate")
	before := checksums()
	require.Len(t, before, 1)

	require.NoError(t, store.Migrate(t.Context()))
	require.NoError(t, store.Migrate(t.Context()), "Migrate is idempotent")
	require.True(t, hasColumn())
	assert.Equal(t, before, checksums())
	got, err = store.Get(t.Context(), basic.CapsuleID)
	require.NoError(t, err)
	assert.Empty(t, artifacttest.Diff(v.Records["basic.stored"], got))
	require.NoError(t, store.Put(t.Context(), entry))
	got, err = store.Get(t.Context(), entry.CapsuleID)
	require.NoError(t, err)
	assert.Equal(t, artifact.ClassEntry, got.Class)

	other := b.open(t, db, "conformance")
	_, err = other.Get(t.Context(), entry.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrUnsupported)
	require.NoError(t, other.Reindex(t.Context(), []string{"operator"}))
	page, err := other.Find(t.Context(), artifact.Query{})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{basic.CapsuleID, entry.CapsuleID}, page.IDs)
}

// Classes checks, on an initialized database and an unused namespace: a class
// record in a rolled back transaction, empty bytes, a changed record_class
// column and the size limit at limit bytes.
func (b SQLBackend) Classes(t *testing.T, db *sql.DB, namespace string, limit int) {
	v := vectors(t)
	both := artifact.Admit(artifact.ClassUnsignedCapsule, artifact.ClassEntry)
	store := b.open(t, db, namespace, both)
	require.NoError(t, store.InitIndex(t.Context(), []string{"operator"}))

	unsigned := v.Records["class.unsigned"]
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	require.NoError(t, err)
	require.NoError(t, store.PutTx(t.Context(), tx, unsigned))
	got, err := store.GetTx(t.Context(), tx, unsigned.CapsuleID, true)
	require.NoError(t, err)
	assert.Empty(t, artifacttest.Diff(v.Records["class.unsigned.stored"], got))
	require.NoError(t, tx.Rollback())
	_, err = store.Get(t.Context(), unsigned.CapsuleID)
	require.ErrorIs(t, err, artifact.ErrNotFound)
	page, err := store.Find(t.Context(), artifact.Query{})
	require.NoError(t, err)
	assert.Empty(t, page.IDs)

	// A zero-length entry is stored as empty bytes, not NULL.
	blank := artifact.Record{CapsuleID: strings.Repeat("d", 64), Class: artifact.ClassEntry}
	require.NoError(t, store.Put(t.Context(), blank))
	got, err = store.Get(t.Context(), blank.CapsuleID)
	require.NoError(t, err)
	assert.Empty(t, got.Capsule)

	capsule, entry := v.Records["empty"], v.Records["class.entry"]
	require.NoError(t, store.Put(t.Context(), capsule))
	require.NoError(t, store.Put(t.Context(), entry))
	for id, class := range map[string]string{capsule.CapsuleID: "entry", entry.CapsuleID: "capsule", blank.CapsuleID: ""} {
		_, err := db.ExecContext(t.Context(), b.bind(`UPDATE capsule_store_capsules SET record_class=? WHERE namespace=? AND capsule_id=?`), class, namespace, id)
		require.NoError(t, err)
		_, err = store.Get(t.Context(), id)
		require.ErrorIs(t, err, artifact.ErrCorrupt, class)
	}

	sized := b.open(t, db, namespace+"-size", both, artifact.MaxRecordBytes(limit))
	if limit == artifact.DefaultMaxRecordBytes {
		sized = b.open(t, db, namespace+"-size", both)
	}
	Boundary(t, sized, limit)
}

// Boundary puts a signed capsule record and an entry of exactly limit bytes,
// and one byte more of each.
func Boundary(t *testing.T, store artifact.Store, limit int) {
	base := vectors(t).Records["empty"]
	signed := func(size int) artifact.Record {
		r := base
		r.Artifacts = []artifact.Artifact{{Name: "blob", State: artifact.Present,
			Content: make([]byte, size-len(base.Capsule)-len(base.ProducerEnvelope))}}
		return r
	}
	entry := func(size int) artifact.Record {
		return artifact.Record{CapsuleID: strings.Repeat("e", 64), Class: artifact.ClassEntry, Capsule: make([]byte, size)}
	}
	for _, make := range []func(int) artifact.Record{signed, entry} {
		over := make(limit + 1)
		require.ErrorIs(t, store.Put(t.Context(), over), artifact.ErrInvalid)
		_, err := store.Get(t.Context(), over.CapsuleID)
		require.ErrorIs(t, err, artifact.ErrNotFound)
		exact := make(limit)
		require.NoError(t, store.Put(t.Context(), exact))
		got, err := store.Get(t.Context(), exact.CapsuleID)
		require.NoError(t, err)
		assert.Equal(t, len(exact.Capsule), len(got.Capsule))
		for i := range got.Artifacts {
			assert.Equal(t, len(exact.Artifacts[i].Content), len(got.Artifacts[i].Content))
		}
		require.NoError(t, store.Put(t.Context(), exact), "an identical retry at the limit")
	}
}
