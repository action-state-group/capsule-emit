// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// PruningInEffect opens the scripted shelf in dir as Go does and reports what
// Shelf.PruningInEffect says of it (evidencebook#1356, #1359: the interlock's
// check that a shelf another language continued is still pruned), then
// releases it.
func PruningInEffect(ctx context.Context, dir string) (bool, error) {
	e, err := open(ctx, filepath.Join(dir, FileName), "evidencebook shelf vectors/prune", Start)
	if err != nil {
		return false, err
	}
	in, err := e.shelf.PruningInEffect(ctx)
	if err == nil {
		err = e.checkChains(ctx)
	}
	return in, errors.Join(err, e.release())
}

// checkChains builds the cadence chain of every checkpoint a receipt has
// verified, for the shelf's own logs (an imported legacy log's checkpoints
// belong to another cadence log and have no chain here), from the statement
// copy of the tick cadence_witnessed names: pruning must leave every proof the
// file had, so a missing copy or chain is an error. The index itself is checked
// against the witnessed ticks, which pruning never removes: each of their
// leaves must still be named.
func (e *env) checkChains(ctx context.Context) error {
	if err := e.checkIndex(ctx); err != nil {
		return err
	}
	rows, err := e.db.QueryContext(ctx, `SELECT log_id, checkpoint_sha256, tick FROM cadence_witnessed ORDER BY tick, log_id`)
	if err != nil {
		return err
	}
	type witnessed struct {
		id, sha string
		tick    uint64
	}
	var all []witnessed
	for rows.Next() {
		var w witnessed
		if err := rows.Scan(&w.id, &w.sha, &w.tick); err != nil {
			return errors.Join(err, rows.Close())
		}
		all = append(all, w)
	}
	// Closed before the loop: the script's database has one connection.
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, w := range all {
		if strings.HasPrefix(w.id, "legacy/") {
			continue
		}
		tick, err := e.cadence.Get(ctx, w.tick)
		if err != nil {
			return err
		}
		if tick.Leaves.Stamp != nil {
			continue // a stamp's leaves are never pruned and have no chain
		}
		leaf := tick.Leaves.Deals[w.id]
		if leaf.CheckpointSHA256 != w.sha || leaf.Statement == "" {
			return fmt.Errorf("tick %d lost the statement copy of %s that cadence_witnessed names", w.tick, w.id)
		}
		statement, err := base64.RawURLEncoding.DecodeString(leaf.Statement)
		if err != nil {
			return err
		}
		if _, err := e.cadence.Chain(ctx, statement); err != nil {
			return fmt.Errorf("chain of %d %s: %w", w.tick, w.id, err)
		}
	}
	return nil
}

// checkIndex requires a cadence_witnessed row for every leaf of every
// witnessed tree tick.
func (e *env) checkIndex(ctx context.Context) error {
	last, ok, err := e.cadence.Last(ctx)
	if err != nil || !ok {
		return err
	}
	for n := uint64(1); n <= last.N; n++ {
		tick, err := e.cadence.Get(ctx, n)
		if err != nil {
			return err
		}
		if !tick.Witnessed || tick.Leaves.Stamp != nil {
			continue
		}
		for id, leaf := range tick.Leaves.Deals {
			var named uint64
			if err := e.db.QueryRowContext(ctx, `SELECT tick FROM cadence_witnessed WHERE log_id = ? AND checkpoint_sha256 = ?`, id, leaf.CheckpointSHA256).Scan(&named); err != nil {
				return fmt.Errorf("witnessed tick %d: cadence_witnessed row of %s: %w", n, id, err)
			}
		}
	}
	return nil
}
