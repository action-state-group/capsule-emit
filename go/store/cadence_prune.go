// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Pruning of the cadence store (evidencebook#1356).
//
// A tree tick (a tick before the format switch) stores, in each live log's
// leaf, a copy of that log's checkpoint statement (TickLeaf.Statement), also
// when the log did not grow and the same checkpoint sits in every tick. The
// leaf commits to the statement's SHA-256, not to the statement, so the tree
// root, the stored checkpoint and the receipts are unchanged without the
// copy. The copy is read in one place: Chain and the migration tie read the
// leaf of the tick cadence_witnessed names for that (log, checkpoint), the
// newest witnessed tick carrying it. So the rule, per table:
//
//   - cadence_ticks.leaves, statement of a tree tick's leaf: kept for the tick
//     cadence_witnessed names, for a tick newer than that one and for a
//     checkpoint no receipt has verified yet (a later receipt names such a
//     tick and needs its copy); removed from every older tick carrying the
//     same (log, checkpoint), since the name never moves backward. A stamp tick's
//     leaves are never touched: Handover and the stamp proof read the
//     statements a stamp's leaves kept (shelf_handover.go, shelf_stamp_proof.go).
//   - cadence_ticks.checkpoint and cadence_ticks.receipt: kept for every tick;
//     a tick's checkpoint is the evidence a receipt covers, and StampTime
//     and RecordTime read the earliest receipt over every checkpoint at or
//     after a stamp.
//   - shelf_receipts, book_checkpoints, cadence_witnessed, shelf_entries:
//     kept in full; none grows per tick per log.
//
// A tick's copy goes when a newer receipt takes the name (Witnessed, the
// same transaction), or, for a copy a late receipt left behind a newer one,
// when that late receipt is recorded. A file written before this rule is
// drained by a backlog pass, pruneBatch ticks after each tick, stamp and
// receipt, up to the newest tree tick the file held when it first met this
// build (shelf_prune.backlog_through). The pass runs on the write path every
// shelf takes, in its own transaction after the tick is complete, so a failed
// pass never undoes a tick or a receipt and the next write retries it.

// pruneVersion is the rule version recorded in shelf_prune.version.
const pruneVersion = 1

// pruneBatch is how many backlog ticks one pass visits.
const pruneBatch = 64

// pruneWalk (a variable only so a test can lower it) is how many ticks the walk of one receipt visits before it leaves
// the rest to the pass, so a receipt after a long witness outage holds the
// shelf's lock and one transaction for a bounded time.
var pruneWalk = 256

// initPrune writes the marker row the first time a file meets this build: the
// backlog is every finished tick already stored. On a later open, finished
// ticks newer than the newest one this build knew of after its last write
// (written_through) were written by a build that does not prune; they join
// the backlog, from where the pass stood, so the marker says "not pruned"
// until they are drained.
func initPrune(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO shelf_prune (id, version, backlog_through, cursor, written_through)
		SELECT 1, ?, COALESCE(MAX(tick), 0), 0, COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0`, pruneVersion); err != nil {
		return err
	}
	var newest uint64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0`).Scan(&newest); err != nil {
		return err
	}
	return adoptForeignTicks(ctx, tx, newest)
}

// adoptForeignTicks puts the finished ticks above written_through, up to
// through, in the backlog and sends the pass back to the first tick: a
// foreign tick can carry, and a receipt it holds can name, a checkpoint whose
// older copies the pass has already gone by while nothing named them, so
// every tick is checked against the names again. It counts the ticks as seen: from then on the backlog, not written_through, says
// whether they are drained.
func adoptForeignTicks(ctx context.Context, tx *sql.Tx, through uint64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE shelf_prune SET cursor = 0, backlog_through = MAX(backlog_through, ?), written_through = ? WHERE id = 1 AND ? > written_through`, through, through, through)
	return err
}

// PruningInEffect reports whether the shelf's file is pruned by the current
// rule: the marker names this build's rule version, the backlog pass has
// drained every tick the file held before the marker was written, and every
// finished tick in the file was written by a build that prunes. Ticks written
// since are pruned as their receipts arrive. A host makes checkpoints larger
// only when this is true (evidencebook#1355). It reads the marker and the
// newest finished tick, so its cost does not grow with the store.
//
// A receipt an older build, or the Python or Rust implementation, adds for a
// tick that already exists can leave statement copies the rule would remove,
// one per checkpoint the receipt names; that loses no evidence and is not
// detected.
func (s *Shelf) PruningInEffect(ctx context.Context) (bool, error) {
	if err := s.live(); err != nil {
		return false, err
	}
	var version, through, cursor, written, newest int64
	err := s.db.QueryRowContext(ctx,
		`SELECT version, backlog_through, cursor, written_through, (SELECT COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0) FROM shelf_prune WHERE id = 1`).
		Scan(&version, &through, &cursor, &written, &newest)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return version == pruneVersion && cursor >= through && newest <= written, nil
}

// removeStatement takes the statement member out of a leaves text without
// re-encoding the rest, so every other member keeps the bytes whichever
// implementation wrote it. A statement is unique to its log and checkpoint.
func removeStatement(text, statement string) (string, bool) {
	member := `,"statement":"` + statement + `"`
	if !strings.Contains(text, member) {
		return text, false
	}
	return strings.Replace(text, member, "", 1), true
}

// tickLeavesOf reads tree tick n's leaves text and leaves; stamp is true for a
// stamp tick, which pruning never touches.
func tickLeavesOf(ctx context.Context, tx *sql.Tx, n uint64) (text string, leaves TickLeaves, stamp bool, err error) {
	if err = tx.QueryRowContext(ctx, `SELECT leaves FROM cadence_ticks WHERE tick = ?`, n).Scan(&text); err != nil {
		return "", TickLeaves{}, false, err
	}
	if err = json.Unmarshal([]byte(text), &leaves); err != nil {
		return "", TickLeaves{}, false, fmt.Errorf("%w: tick %d leaves: %v", ErrCorrupt, n, err)
	}
	return text, leaves, leaves.Stamp != nil, nil
}

// stripSuperseded removes, in tx, the statement copies a receipt for tick n
// has made redundant: for each of the tick's leaves, the copies in the ticks
// that carry the same checkpoint and are older than the tick cadence_witnessed
// now names (named is the tick that held the name before the receipt, 0 for
// none; the name never moves backward). A leaf whose name is newer than n
// loses n's own copy. A tick between the old name and n that no receipt has
// named is older than the new name, so it is cleared too.
//
// The walk goes down from n-1 through the ticks that carry the leaf's
// checkpoint to the old name, and at most pruneWalk ticks. It returns
// the tick the pass must resume from when it did not finish: the tick it could
// not process (err set), or the floor of a walk that hit the cap (err nil), so
// a cap or a failure leave the rest to the pass, which checks every tick
// against the name. With an old name the walk crosses a gap (a log that left
// the live set and came back with the same checkpoint) down to that name; with
// none it stops at the gap, and a log that ended and came back with the same
// checkpoint can leave the copies below it: a bounded leak, no evidence lost.
func stripSuperseded(ctx context.Context, tx *sql.Tx, n uint64, named map[string]uint64, leaves map[string]TickLeaf) (resume uint64, err error) {
	// Leaves whose copy in tick n itself is superseded.
	var own []string
	type run struct {
		sha     string
		floor   uint64
		crosses bool // an older name marks the floor: a gap in the run does not end the walk
	}
	active := map[string]run{}
	lowest := n
	for id, leaf := range leaves {
		switch old := named[id]; {
		case old > n:
			own = append(own, id)
		case old < n:
			floor := old
			if floor == 0 {
				floor = 1
			}
			active[id] = run{leaf.CheckpointSHA256, floor, old > 0}
			if floor < lowest {
				lowest = floor
			}
		}
	}
	apply := func(m uint64, ids []string) error {
		text, row, stamp, err := tickLeavesOf(ctx, tx, m)
		if err != nil {
			return err
		}
		if stamp {
			return nil
		}
		changed := false
		for _, id := range ids {
			if leaf, ok := row.Deals[id]; ok && leaf.Statement != "" {
				var done bool
				if text, done = removeStatement(text, leaf.Statement); done {
					changed = true
				}
			}
		}
		if !changed {
			return nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE cadence_ticks SET leaves = ? WHERE tick = ?`, text, m)
		return err
	}
	if len(own) > 0 {
		if err := apply(n, own); err != nil {
			return lowest, err
		}
	}
	for steps, m := 0, n-1; m >= 1 && len(active) > 0; steps, m = steps+1, m-1 {
		if steps == pruneWalk {
			return lowest, nil
		}
		_, row, stamp, err := tickLeavesOf(ctx, tx, m)
		if err != nil {
			return lowest, err
		}
		var ids []string
		for id, r := range active {
			leaf, ok := row.Deals[id]
			carries := ok && leaf.CheckpointSHA256 == r.sha
			if stamp || m < r.floor || (!carries && !r.crosses) {
				delete(active, id)
				continue
			}
			if carries {
				ids = append(ids, id)
			}
			if m == r.floor {
				delete(active, id)
			}
		}
		if len(ids) > 0 {
			if err := apply(m, ids); err != nil {
				return lowest, err
			}
		}
	}
	return 0, nil
}

// rewindPrune puts the pass back below a tick and the backlog up to at least
// through, so the marker says "not pruned" and the pass goes through the ticks
// again.
func rewindPrune(ctx context.Context, tx *sql.Tx, tick, through uint64) error {
	_, err := tx.ExecContext(ctx,
		`UPDATE shelf_prune SET cursor = MIN(cursor, ?), backlog_through = MAX(backlog_through, ?) WHERE id = 1`, tick-1, through)
	return err
}

// pruneBacklogLocked records that this build wrote finished tick written
// (0 when it wrote none) and visits the next pruneBatch ticks of the backlog:
// a tree tick's statement copy goes when cadence_witnessed names a newer tick
// for that (log, checkpoint). The name never moves backward, so that copy can
// never be read. A copy of a tick newer than the name stays: a later receipt
// may name that tick. Called with the shelf's lock held, after the write that
// triggered it has committed. Its error leaves the cursor where it was, so
// the marker still says the shelf is not pruned and the next write tries
// again; it is not the write's error.
func (s *Shelf) pruneBacklogLocked(ctx context.Context, written uint64) {
	_ = s.inTx(ctx, func(tx *sql.Tx) error {
		if written > 0 {
			// Finished ticks between written_through and this one were not
			// written by this build.
			if err := adoptForeignTicks(ctx, tx, written-1); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE shelf_prune SET written_through = MAX(written_through, ?) WHERE id = 1`, written); err != nil {
				return err
			}
		} else {
			// A receipt wrote no tick: every finished tick above
			// written_through is another writer's (the shelf's lock is held,
			// so none of this build's is unfinished).
			var newest uint64
			if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0`).Scan(&newest); err != nil {
				return err
			}
			if err := adoptForeignTicks(ctx, tx, newest); err != nil {
				return err
			}
		}
		var through, cursor uint64
		if err := tx.QueryRowContext(ctx, `SELECT backlog_through, cursor FROM shelf_prune WHERE id = 1`).Scan(&through, &cursor); err != nil {
			return err
		}
		if cursor >= through {
			return nil
		}
		end := cursor + pruneBatch
		if end > through {
			end = through
		}
		for n := cursor + 1; n <= end; n++ {
			text, leaves, stamp, err := tickLeavesOf(ctx, tx, n)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if stamp {
				continue
			}
			changed := false
			for id, leaf := range leaves.Deals {
				if leaf.Statement == "" {
					continue
				}
				var named uint64
				switch err := tx.QueryRowContext(ctx, `SELECT tick FROM cadence_witnessed WHERE log_id = ? AND checkpoint_sha256 = ?`, id, leaf.CheckpointSHA256).Scan(&named); {
				case errors.Is(err, sql.ErrNoRows):
					continue
				case err != nil:
					return err
				}
				if named > n {
					var done bool
					if text, done = removeStatement(text, leaf.Statement); done {
						changed = true
					}
				}
			}
			if !changed {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE cadence_ticks SET leaves = ? WHERE tick = ?`, text, n); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE shelf_prune SET cursor = ? WHERE id = 1`, end)
		return err
	})
}
