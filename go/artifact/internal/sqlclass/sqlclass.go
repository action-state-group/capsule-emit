// Package sqlclass handles the record_class column the SQL backends share. A
// database provisioned before record classes lacks it until Migrate runs, and
// holds only capsule records until then.
package sqlclass

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/action-state-group/capsule-emit/go/artifact"
)

// Column is one backend's view of record_class.
type Column struct {
	// Exists counts the column; it returns 1 once it exists.
	Exists string
	// Add adds it.
	Add string
	// Cache remembers a column once seen: only where DDL cannot be rolled back.
	Cache bool
	// Raced reports that Add failed because another process added the column.
	Raced func(error) bool
	seen  atomic.Bool
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (c *Column) has(ctx context.Context, q querier) (bool, error) {
	if c.seen.Load() {
		return true, nil
	}
	var n int
	if err := q.QueryRowContext(ctx, c.Exists).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 && c.Cache {
		c.seen.Store(true)
	}
	return n > 0, nil
}

// Select returns the SELECT expression that yields a row's class inside tx.
func (c *Column) Select(ctx context.Context, tx *sql.Tx) (string, error) {
	ok, err := c.has(ctx, tx)
	if err != nil || ok {
		return "record_class", err
	}
	return "'capsule'", nil
}

// Insert returns what an insert of a record of class adds: nothing for a
// capsule record, which takes the column's default and is written the same way
// before and after Migrate. Any other class needs the column.
func (c *Column) Insert(ctx context.Context, tx *sql.Tx, class artifact.Class) (column, placeholder string, args []any, err error) {
	if class.IsZero() {
		return "", "", nil, nil
	}
	ok, err := c.has(ctx, tx)
	if err != nil {
		return "", "", nil, err
	}
	if !ok {
		return "", "", nil, errors.New("capsule_store_capsules has no record_class column: run Migrate")
	}
	return ",record_class", ",?", []any{string(class)}, nil
}

// Migrate adds the column if it is absent.
func (c *Column) Migrate(ctx context.Context, db *sql.DB) error {
	ok, err := c.has(ctx, db)
	if err != nil || ok {
		return err
	}
	if _, err := db.ExecContext(ctx, c.Add); err != nil && (c.Raced == nil || !c.Raced(err)) {
		return fmt.Errorf("migrate artifact store: %w", err)
	}
	return nil
}
