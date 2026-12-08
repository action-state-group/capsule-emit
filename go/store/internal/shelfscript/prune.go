// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/action-state-group/capsule-emit/go/store"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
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
		err = errors.Join(e.checkChains(ctx), e.checkSuperseded(ctx))
	}
	return in, errors.Join(err, e.release())
}

// checkSuperseded fails if a tree tick's leaf still holds a statement copy of
// a checkpoint cadence_witnessed names for a newer tick, as the Python and
// Rust prune-state do.
func (e *env) checkSuperseded(ctx context.Context) error {
	last, ok, err := e.cadence.Last(ctx)
	if err != nil || !ok {
		return err
	}
	for n := uint64(1); n <= last.N; n++ {
		tick, err := e.cadence.Get(ctx, n)
		if err != nil {
			return err
		}
		if tick.Leaves.Stamp != nil {
			continue
		}
		for id, leaf := range tick.Leaves.Deals {
			if leaf.Statement == "" {
				continue
			}
			var named uint64
			err := e.db.QueryRowContext(ctx, `SELECT tick FROM cadence_witnessed WHERE log_id = ? AND checkpoint_sha256 = ?`, id, leaf.CheckpointSHA256).Scan(&named)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if named > n {
				return fmt.Errorf("tick %d holds a copy of %s's checkpoint tick %d names", n, id, named)
			}
		}
	}
	return nil
}

// PruneImport imports a legacy cadence cut on a scratch shelf into the pruned
// shelf in dir, then fails unless it is still pruned. The imported ticks are
// another log's, so the file is not dumped afterwards.
func PruneImport(ctx context.Context, dir string) (err error) {
	e, err := open(ctx, filepath.Join(dir, FileName), "evidencebook shelf prune import", Start)
	if err != nil {
		return err
	}
	released := false
	defer func() {
		if !released {
			err = errors.Join(err, e.release())
		}
	}()
	var newest uint64
	if last, ok, err := e.cadence.Last(ctx); err != nil {
		return err
	} else if ok {
		newest = last.EntrySeq
	}
	ticks, err := legacyTicks(ctx, newest)
	if err != nil {
		return err
	}
	if err := e.cadence.ImportLegacy(ctx, store.LegacyCadence{Logs: []string{"legacy/x"}, Ticks: ticks}); err != nil {
		return err
	}
	released = true
	if err := e.release(); err != nil {
		return err
	}
	in, err := PruningInEffect(ctx, dir)
	if err == nil && !in {
		err = errors.New("pruning is not in effect after the import")
	}
	return err
}

// legacyTicks cuts, on a scratch shelf, two ticks past entry newest of one
// unchanged log, the last witnessed, each with its statement copy, as a
// pre-shelf writer kept them.
func legacyTicks(ctx context.Context, newest uint64) (ticks []store.CadenceTick, err error) {
	scratch, err := os.MkdirTemp("", "prune-import")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()
	other, err := open(ctx, filepath.Join(scratch, FileName), "evidencebook shelf prune legacy", Start)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, other.release()) }()
	host, err := other.shelf.HostLog(ctx, "legacy/x", true)
	if err != nil {
		return nil, err
	}
	value := sha256.Sum256([]byte("legacy"))
	if err := host.Write(ctx, func(stores store.HostLogStores) error {
		_, err := stores.Log.Append(ctx, cll.AppendInput{Value: value[:], AppendedAt: other.clock.Now().UTC()})
		return err
	}); err != nil {
		return nil, err
	}
	var cut []store.CadenceTick
	for past := 0; past < 2; {
		tick, err := other.tick(ctx)
		if err != nil {
			return nil, err
		}
		cut = append(cut, tick)
		if tick.EntrySeq > newest {
			past++
		}
	}
	if err := other.witness(ctx, cut[len(cut)-1]); err != nil {
		return nil, err
	}
	// The scratch shelf's own receipt pruned the older copies: put them back.
	var statement string
	for i := len(cut) - 1; i >= 0; i-- {
		held, err := other.cadence.Get(ctx, cut[i].N)
		if err != nil {
			return nil, err
		}
		if held.EntrySeq <= newest {
			break
		}
		leaf := held.Leaves.Deals["legacy/x"]
		if statement == "" {
			statement = leaf.Statement
		}
		leaf.Statement = statement
		held.Leaves.Deals["legacy/x"] = leaf
		ticks = append([]store.CadenceTick{held}, ticks...)
	}
	return ticks, nil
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
