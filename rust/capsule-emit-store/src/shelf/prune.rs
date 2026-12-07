//! Pruning of the cadence store (evidencebook#1356, #1359; Go
//! `cadence_prune.go`): the statement copy a tree tick's leaf keeps is
//! removed from every tick older than the one `cadence_witnessed` names for
//! that (log, checkpoint), since the name never moves backward; a newer
//! tick's copy and a checkpoint no receipt has verified keep theirs. A stamp
//! tick's leaves are never touched: the handover and the stamp proof read
//! the statements a stamp's leaves kept. A file written before the rule is
//! drained by a backlog pass, [`PRUNE_BATCH`] ticks after each tick, stamp
//! and receipt, in its own transaction after the write, so a failed pass
//! never undoes a write and the next write retries it.

use super::store;
use super::tree::{TickLeaf, TickLeaves};
use super::{Shelf, ShelfError};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

/// The rule version recorded in `shelf_prune.version`.
pub(crate) const PRUNE_VERSION: i64 = 1;

/// How many backlog ticks one pass visits.
pub(crate) const PRUNE_BATCH: i64 = 64;

/// How many ticks the walk of one receipt visits before it leaves the rest to
/// the pass (Go `pruneWalk`).
pub(crate) const PRUNE_WALK: i64 = 256;

/// Put the finished ticks above `written_through`, up to `through`, in the
/// backlog: the pass rescans them from where it stood (Go
/// `adoptForeignTicks`).
pub(crate) fn adopt_foreign_ticks(conn: &Connection, through: i64) -> Result<(), ShelfError> {
    conn.execute(
        "UPDATE shelf_prune SET cursor = 0, backlog_through = MAX(backlog_through, ?1), \
         written_through = ?1 WHERE id = 1 AND ?1 > written_through",
        [through],
    )?;
    Ok(())
}

pub(crate) fn newest_finished(conn: &Connection) -> Result<i64, ShelfError> {
    Ok(conn.query_row(
        "SELECT COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0",
        [],
        |r| r.get(0),
    )?)
}

/// Write the marker row the first time a file meets this build (the backlog
/// is every finished tick stored), and add to the backlog any finished tick
/// a build that does not prune wrote since (Go `initPrune`). In the caller's
/// transaction.
pub(crate) fn init_prune(conn: &Connection) -> Result<(), ShelfError> {
    conn.execute(
        "INSERT OR IGNORE INTO shelf_prune (id, version, backlog_through, cursor, written_through) \
         SELECT 1, ?, COALESCE(MAX(tick), 0), 0, COALESCE(MAX(tick), 0) FROM cadence_ticks \
         WHERE checkpoint_size > 0",
        [PRUNE_VERSION],
    )?;
    adopt_foreign_ticks(conn, newest_finished(conn)?)
}

/// Take the statement member out of a leaves text without re-encoding the
/// rest, so every other member keeps the bytes whichever implementation
/// wrote it. A statement is unique to its log and checkpoint.
fn remove_statement(text: &str, statement: &str) -> Option<String> {
    let member = format!(",\"statement\":\"{statement}\"");
    text.contains(&member)
        .then(|| text.replacen(&member, "", 1))
}

/// Tree tick `n`'s leaves text and leaves, and whether it is a stamp tick,
/// which pruning never touches; `None` when there is no such tick.
fn tick_leaves_of(
    conn: &Connection,
    n: i64,
) -> Result<Option<(String, TickLeaves, bool)>, ShelfError> {
    let text: Option<String> = conn
        .query_row(
            "SELECT leaves FROM cadence_ticks WHERE tick = ?",
            [n],
            |r| r.get(0),
        )
        .optional()?;
    let Some(text) = text else { return Ok(None) };
    let leaves: TickLeaves = serde_json::from_str(&text)
        .map_err(|e| ShelfError::Corrupt(format!("tick {n} leaves: {e}")))?;
    let stamp = leaves.stamp.is_some();
    Ok(Some((text, leaves, stamp)))
}

fn strip(conn: &Connection, m: i64, ids: &[String]) -> Result<(), ShelfError> {
    let Some((mut text, row, stamp)) = tick_leaves_of(conn, m)? else {
        return Err(ShelfError::Corrupt(format!("prune tick {m}: no such tick")));
    };
    if stamp {
        return Ok(());
    }
    let mut changed = false;
    for id in ids {
        if let Some(leaf) = row.deals.get(id).filter(|l| !l.statement.is_empty()) {
            if let Some(done) = remove_statement(&text, &leaf.statement) {
                text = done;
                changed = true;
            }
        }
    }
    if changed {
        conn.execute(
            "UPDATE cadence_ticks SET leaves = ? WHERE tick = ?",
            params![text, m],
        )?;
    }
    Ok(())
}

/// Remove, in the caller's transaction, the statement copies a receipt for
/// tick `n` made redundant (Go `stripSuperseded`): for each of the tick's
/// leaves, the copies in the older ticks that carry the same checkpoint,
/// down to the tick that held the name before (`named`, 0 for none). A leaf
/// whose name is newer than `n` loses `n`'s own copy. Returns the tick it
/// could not process, 0 when all went.
pub(crate) fn strip_superseded(
    conn: &Connection,
    n: i64,
    named: &BTreeMap<String, i64>,
    leaves: &BTreeMap<String, TickLeaf>,
    walk: i64,
) -> i64 {
    let mut own: Vec<String> = Vec::new();
    // Leaf id -> (checkpoint digest, the lowest tick of the walk, whether an
    // older name marks that floor so a gap does not end the walk).
    let mut active: BTreeMap<String, (String, i64, bool)> = BTreeMap::new();
    let mut lowest = n;
    for (id, leaf) in leaves {
        let old = named.get(id).copied().unwrap_or(0);
        if old > n {
            own.push(id.clone());
        } else if old < n {
            let floor = old.max(1);
            active.insert(id.clone(), (leaf.checkpoint_sha256.clone(), floor, old > 0));
            lowest = lowest.min(floor);
        }
    }
    if !own.is_empty() && strip(conn, n, &own).is_err() {
        return lowest;
    }
    let (mut steps, mut m) = (0, n - 1);
    while m >= 1 && !active.is_empty() {
        if steps == walk {
            return lowest;
        }
        let mut step = || -> Result<(), ShelfError> {
            let Some((_, row, stamp)) = tick_leaves_of(conn, m)? else {
                return Err(ShelfError::Corrupt(format!("prune tick {m}: no such tick")));
            };
            let mut ids = Vec::new();
            for (id, (sha, floor, crosses)) in active.clone() {
                let carries = row
                    .deals
                    .get(&id)
                    .is_some_and(|l| l.checkpoint_sha256 == sha);
                if stamp || m < floor || (!carries && !crosses) {
                    active.remove(&id);
                    continue;
                }
                if carries {
                    ids.push(id.clone());
                }
                if m == floor {
                    active.remove(&id);
                }
            }
            if ids.is_empty() {
                Ok(())
            } else {
                strip(conn, m, &ids)
            }
        };
        if step().is_err() {
            return lowest;
        }
        steps += 1;
        m -= 1;
    }
    0
}

/// Put the pass back below a tick a strip could not process and the backlog
/// up to at least `through`, so the marker says "not pruned" and the pass
/// tries the tick again (Go `rewindPrune`).
pub(crate) fn rewind_prune(conn: &Connection, tick: i64, through: i64) -> Result<(), ShelfError> {
    conn.execute(
        "UPDATE shelf_prune SET cursor = MIN(cursor, ?), backlog_through = MAX(backlog_through, ?) WHERE id = 1",
        [tick - 1, through],
    )?;
    Ok(())
}

/// Record that this build wrote finished tick `written` (0 when it wrote
/// none) and visit the next [`PRUNE_BATCH`] ticks of the backlog (Go
/// `pruneBacklogLocked`): a tree tick's copy goes when `cadence_witnessed`
/// names a newer tick for that (log, checkpoint). It runs after the write
/// that triggered it committed; an error leaves the cursor where it was and
/// is not the write's error.
pub(crate) fn prune_backlog(db: &mut Connection, written: i64) {
    let _ = prune_pass(db, written);
}

fn prune_pass(db: &mut Connection, written: i64) -> Result<(), ShelfError> {
    let tx = store::write_tx(db)?;
    if written > 0 {
        adopt_foreign_ticks(&tx, written - 1)?;
        tx.execute(
            "UPDATE shelf_prune SET written_through = MAX(written_through, ?) WHERE id = 1",
            [written],
        )?;
    } else {
        // A receipt wrote no tick: every finished tick above written_through
        // is another writer's.
        adopt_foreign_ticks(&tx, newest_finished(&tx)?)?;
    }
    let row: Option<(i64, i64)> = tx
        .query_row(
            "SELECT backlog_through, cursor FROM shelf_prune WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((through, cursor)) = row else {
        tx.commit()?;
        return Ok(());
    };
    if cursor >= through {
        tx.commit()?;
        return Ok(());
    }
    let end = (cursor + PRUNE_BATCH).min(through);
    for n in cursor + 1..=end {
        let Some((mut text, leaves, stamp)) = tick_leaves_of(&tx, n)? else {
            continue;
        };
        if stamp {
            continue;
        }
        let mut changed = false;
        for (id, leaf) in &leaves.deals {
            if leaf.statement.is_empty() {
                continue;
            }
            let named: Option<i64> = tx
                .query_row(
                    "SELECT tick FROM cadence_witnessed WHERE log_id = ? AND checkpoint_sha256 = ?",
                    params![id, leaf.checkpoint_sha256],
                    |r| r.get(0),
                )
                .optional()?;
            if matches!(named, Some(t) if t > n) {
                if let Some(done) = remove_statement(&text, &leaf.statement) {
                    text = done;
                    changed = true;
                }
            }
        }
        if changed {
            tx.execute(
                "UPDATE cadence_ticks SET leaves = ? WHERE tick = ?",
                params![text, n],
            )?;
        }
    }
    tx.execute("UPDATE shelf_prune SET cursor = ? WHERE id = 1", [end])?;
    tx.commit()?;
    Ok(())
}

impl Shelf {
    /// Whether the file is pruned by the current rule: the marker names this
    /// build's rule version, the backlog pass has drained every tick the
    /// file held before the marker was written, and every finished tick was
    /// written by a build that prunes (Go `PruningInEffect`). It reads the
    /// marker and the newest finished tick.
    pub fn pruning_in_effect(&self) -> Result<bool, ShelfError> {
        let state = self.lock();
        if state.released {
            return Err(ShelfError::Released);
        }
        let row: Option<(i64, i64, i64, i64, i64)> = self
            .shared()
            .db()
            .query_row(
                "SELECT version, backlog_through, cursor, written_through, \
                 (SELECT COALESCE(MAX(tick), 0) FROM cadence_ticks WHERE checkpoint_size > 0) \
                 FROM shelf_prune WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        Ok(matches!(row, Some((v, through, cursor, written, newest))
            if v == PRUNE_VERSION && cursor >= through && newest <= written))
    }
}
