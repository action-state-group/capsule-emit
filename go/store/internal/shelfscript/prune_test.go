// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The interlock's prune check fails a shelf that lost a copy a receipt's chain
// is built from.
func TestPruningInEffectFailsALostStatementCopy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	require.NoError(t, Write(ctx, dir))
	require.NoError(t, Continue(ctx, dir))
	_, err := PruningInEffect(ctx, dir)
	require.NoError(t, err)

	db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	require.NoError(t, err)
	result, err := db.Exec(`UPDATE cadence_ticks SET leaves = replace(leaves, '"statement":"', '"lost":"') WHERE leaves NOT LIKE '%"stamp":%'`)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.Positive(t, changed)
	require.NoError(t, db.Close())

	_, err = PruningInEffect(ctx, dir)
	assert.ErrorContains(t, err, "lost the statement copy")
}

// A lost index row leaves nothing to build the chain from, so it fails too.
func TestPruningInEffectFailsALostIndexRow(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	require.NoError(t, Write(ctx, dir))
	require.NoError(t, Continue(ctx, dir))

	db, err := sql.Open("sqlite", filepath.Join(dir, FileName))
	require.NoError(t, err)
	result, err := db.Exec(`DELETE FROM cadence_witnessed`)
	require.NoError(t, err)
	changed, err := result.RowsAffected()
	require.NoError(t, err)
	require.Positive(t, changed)
	require.NoError(t, db.Close())

	_, err = PruningInEffect(ctx, dir)
	assert.ErrorContains(t, err, "cadence_witnessed row of")
}
