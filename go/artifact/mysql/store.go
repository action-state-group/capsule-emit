// Package mysql implements the artifact Store on MySQL 8.4/InnoDB.
package mysql

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/index"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/sqlclass"

	driver "github.com/go-sql-driver/mysql"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

//go:embed schema.sql
var schema string

var dialect = index.Dialect{
	TablesExist: `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()` +
		` AND table_name IN ('capsule_store_index_paths','capsule_store_index_records','capsule_store_index')`,
	LockShared:   ` FOR SHARE`,
	LockUpdate:   ` FOR UPDATE`,
	InsertIgnore: `INSERT IGNORE INTO`,
}

// MySQL DDL commits implicitly, so a column once seen stays.
func classColumn() *sqlclass.Column {
	return &sqlclass.Column{
		Exists: `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE()` +
			` AND table_name='capsule_store_capsules' AND column_name='record_class'`,
		Add: `ALTER TABLE capsule_store_capsules ADD COLUMN record_class ` +
			`VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'capsule'`,
		Cache: true,
		Raced: func(err error) bool {
			var mysqlErr *driver.MySQLError
			return errors.As(err, &mysqlErr) && mysqlErr.Number == 1060
		},
	}
}

var (
	_ artifact.TxStore    = (*Store)(nil)
	_ artifact.IndexStore = (*Store)(nil)
)

// Store is an application-importable SDK, independent of CLI profiles and CLL
// log IDs. The caller owns the DB pool, credentials, TLS, and trusted keys.
type Store struct {
	db        *sql.DB
	config    artifact.Config
	namespace string
	class     *sqlclass.Column
	lookup    *index.SQL
}

// New does not connect, migrate schema, or start background workers.
// A namespace isolates an artifact collection; it must not implicitly be a log ID.
func New(db *sql.DB, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	if db == nil {
		return nil, artifact.ErrInvalid
	}
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	class := classColumn()
	return &Store{db: db, config: config, namespace: namespace, class: class,
		lookup: &index.SQL{Namespace: namespace, Dialect: dialect, Class: class}}, nil
}

// Migrate adds what a database provisioned by an earlier version lacks (the
// record_class column). It is idempotent. Run it during provisioning, not within
// an application transaction.
func (s *Store) Migrate(ctx context.Context) error {
	return s.class.Migrate(ctx, s.db)
}

// Namespace returns the explicit storage scope, independent of CLL coordinates.
func (s *Store) Namespace() string { return s.namespace }

// Init creates v1 tables. Run explicitly during provisioning, never within an
// application transaction: MySQL DDL implicitly commits. No existing table or
// application data is altered. Future schema upgrades require versioned migrations.
func (s *Store) Init(ctx context.Context) error {
	for _, statement := range strings.Split(schema, ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize artifact store: %w", err)
		}
	}
	return nil
}

// Put persists an immutable record atomically, accepting byte-identical retries.
func (s *Store) Put(ctx context.Context, record artifact.Record) (err error) {
	return retryDeadlock(ctx, func() error { return s.putOnce(ctx, record) })
}

func (s *Store) putOnce(ctx context.Context, record artifact.Record) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer finishRollback(tx, &err)
	if err = s.PutTx(ctx, tx, record); err != nil {
		return err
	}
	return tx.Commit()
}

// PutTx joins a caller-owned transaction on this store's database. The caller
// MUST roll back the whole transaction on error; this method never commits or
// hides partial work with a nested transaction. This lets Alchemy atomically
// finalize originals, advance a session head, and queue CLL delivery.
func (s *Store) PutTx(ctx context.Context, tx *sql.Tx, record artifact.Record) error {
	if tx == nil {
		return artifact.ErrInvalid
	}
	record, err := s.config.Prepare(record)
	if err != nil {
		return err
	}
	hash, err := record.StorageChecksum()
	if err != nil {
		return err
	}
	column, value, args, err := s.class.Insert(ctx, tx, record.Class)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO capsule_store_capsules
		(namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256`+column+`,created_at) VALUES(?,?,?,?,?`+value+`,UTC_TIMESTAMP(6))`,
		append([]any{s.namespace, record.CapsuleID, record.Capsule, record.ProducerEnvelope, hash}, args...)...)
	if err != nil {
		var mysqlErr *driver.MySQLError
		if !errors.As(err, &mysqlErr) || mysqlErr.Number != 1062 {
			return err
		}
		// The failed INSERT left a shared lock on the record. Reading it FOR UPDATE
		// would upgrade that lock, and identical puts upgrading together deadlock.
		old, readErr := s.read(ctx, tx, record.CapsuleID, dialect.LockShared)
		if readErr != nil {
			return readErr
		}
		oldHash, hashErr := old.StorageChecksum()
		if hashErr != nil {
			return hashErr
		}
		if oldHash != hash {
			return artifact.ErrConflict
		}
		for _, a := range old.Artifacts {
			if a.State == artifact.Purged {
				return artifact.ErrPurged
			}
		}
		return nil
	}
	for _, a := range record.Artifacts {
		_, err = tx.ExecContext(ctx, `INSERT INTO capsule_store_artifacts
			(namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state,created_at) VALUES(?,?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
			s.namespace, record.CapsuleID, a.Name, string(a.Binding), a.Content, a.ContentSHA256, string(a.State))
		if err != nil {
			return err
		}
	}
	return s.lookup.Admit(ctx, tx, record.CapsuleID, record.Capsule, record.Class)
}

// Get loads a coherent snapshot and verifies authenticity and original digests.
// Missing rows return artifact.ErrNotFound, never an invented retention status.
func (s *Store) Get(ctx context.Context, id string) (_ artifact.Record, err error) {
	if !idPattern.MatchString(id) {
		return artifact.Record{}, artifact.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return artifact.Record{}, err
	}
	defer finishRollback(tx, &err)
	record, err := s.read(ctx, tx, id, "")
	if err != nil {
		return artifact.Record{}, err
	}
	if err = tx.Commit(); err != nil {
		return artifact.Record{}, err
	}
	return record, nil
}

// GetTx reads within a caller transaction. lock serializes this read with
// PutTx/Purge via the Capsule parent row when finalization requires it.
func (s *Store) GetTx(ctx context.Context, tx *sql.Tx, id string, lock bool) (artifact.Record, error) {
	if tx == nil {
		return artifact.Record{}, artifact.ErrInvalid
	}
	clause := ""
	if lock {
		clause = dialect.LockUpdate
	}
	return s.read(ctx, tx, id, clause)
}

func (s *Store) read(ctx context.Context, tx *sql.Tx, id, lock string) (_ artifact.Record, err error) {
	if !idPattern.MatchString(id) {
		return artifact.Record{}, artifact.ErrInvalid
	}
	record := artifact.Record{CapsuleID: id}
	var expected, class string
	column, err := s.class.Select(ctx, tx)
	if err != nil {
		return artifact.Record{}, err
	}
	query := `SELECT capsule_bytes,producer_envelope,record_sha256,` + column + ` FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?` + lock
	err = tx.QueryRowContext(ctx, query, s.namespace, id).Scan(&record.Capsule, &record.ProducerEnvelope, &expected, &class)
	if errors.Is(err, sql.ErrNoRows) {
		return artifact.Record{}, artifact.ErrNotFound
	}
	if err != nil {
		return artifact.Record{}, err
	}
	query = `SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name` + lock
	record.Class = artifact.StoredClass(class)
	rows, err := tx.QueryContext(ctx, query, s.namespace, id)
	if err != nil {
		return artifact.Record{}, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var a artifact.Artifact
		if err := rows.Scan(&a.Name, &a.Binding, &a.Content, &a.ContentSHA256, &a.State); err != nil {
			return artifact.Record{}, err
		}
		record.Artifacts = append(record.Artifacts, a)
	}
	if err = rows.Err(); err != nil {
		return artifact.Record{}, err
	}
	actual, err := record.StorageChecksum()
	if err != nil {
		return artifact.Record{}, err
	}
	if expected != actual {
		return artifact.Record{}, artifact.ErrCorrupt
	}
	if err = s.config.Verify(record); err != nil {
		return artifact.Record{}, err
	}
	return record, nil
}

// Purge deletes business originals, retaining the exact Capsule/envelope,
// inventory and tombstones. It does not remove CLL entries or claim to erase
// database backups, replicas, exports, or application copies.
// Erasure requires only namespace-scoped existence, not integrity or signer
// verification: damaged records must not prevent retention enforcement. Get
// continues to fail closed; purging does not repair a corrupt record.
func (s *Store) Purge(ctx context.Context, id string) (err error) {
	if !idPattern.MatchString(id) {
		return artifact.ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer finishRollback(tx, &err)
	var existing string
	err = tx.QueryRowContext(ctx, `SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=? FOR UPDATE`, s.namespace, id).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		return artifact.ErrNotFound
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',purged_at=UTC_TIMESTAMP(6)
		WHERE namespace=? AND capsule_id=? AND retention_state='present'`, s.namespace, id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func finishRollback(tx *sql.Tx, err *error) {
	rollbackErr := tx.Rollback()
	if rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
		*err = errors.Join(*err, rollbackErr)
	}
}

// InitIndex provisions the tables as Init does, then declares paths for the
// namespace and indexes its stored records. The same set again does nothing; a
// different set is artifact.ErrConflict.
func (s *Store) InitIndex(ctx context.Context, paths []string) error {
	if _, err := index.NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return retryDeadlock(ctx, func() error { return s.inTx(ctx, func(tx *sql.Tx) error { return s.lookup.Declare(ctx, tx, paths) }) })
}

// Reindex replaces the namespace's declared paths and rebuilds its index.
func (s *Store) Reindex(ctx context.Context, paths []string) error {
	if _, err := index.NormalizePaths(paths); err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	return retryDeadlock(ctx, func() error { return s.inTx(ctx, func(tx *sql.Tx) error { return s.lookup.Reindex(ctx, tx, paths) }) })
}

// Find returns one page of IDs matching q in admission order.
func (s *Store) Find(ctx context.Context, q artifact.Query) (page artifact.Page, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		page, err = s.lookup.Find(ctx, tx, q)
		return err
	})
	return page, err
}

func (s *Store) inTx(ctx context.Context, run func(*sql.Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer finishRollback(tx, &err)
	if err = run(tx); err != nil {
		return err
	}
	return tx.Commit()
}
