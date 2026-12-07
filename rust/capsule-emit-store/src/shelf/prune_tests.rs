//! The cadence store's pruning (evidencebook#1359; Go `cadence_prune_test.go`):
//! the statement copy a tree tick's leaf keeps goes from every tick but the one
//! `cadence_witnessed` names, a file written before the rule is drained a batch
//! per write, and `pruning_in_effect` reads the marker alone.

use super::prune::PRUNE_BATCH;
use super::record_time_tests::{
    append, config, count, directory, minutes, open, tick_time, witness_at, TEST_WITNESS_URL,
};
use super::tree::TickLeaves;
use super::{Cadence, CadenceTick, Shelf};
use cll::log::EntryStore as _;
use std::collections::BTreeMap;

/// The ticks, by number, whose leaf for `deal/a` still holds the copy.
fn copies(c: &Cadence) -> Vec<u64> {
    let last = c.last().unwrap().unwrap().n;
    (1..=last)
        .filter(|n| {
            let tick = c.get(*n).unwrap();
            tick.leaves.stamp.is_none()
                && tick
                    .leaves
                    .deals
                    .get("deal/a")
                    .is_some_and(|l| !l.statement.is_empty())
        })
        .collect()
}

fn cut(c: &Cadence, at: &mut super::Time) -> CadenceTick {
    let tick = c.tick(*at).unwrap().tick.unwrap();
    *at = tick.due_next;
    tick
}

fn witness(c: &Cadence, tick: &CadenceTick) {
    witness_at(c, tick, TEST_WITNESS_URL, Some(tick_time()));
}

/// The file as a build before #1356 wrote it: every tree tick holds every
/// copy, and there is no marker.
fn unprune(shelf: &Shelf) {
    let db = shelf.shared().db();
    let rows: Vec<(i64, String)> = db
        .prepare("SELECT tick, leaves FROM cadence_ticks ORDER BY tick")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let mut decoded: Vec<(i64, TickLeaves)> = rows
        .into_iter()
        .map(|(n, text)| (n, serde_json::from_str(&text).unwrap()))
        .collect();
    let mut held: BTreeMap<(String, String), String> = BTreeMap::new();
    for (_, leaves) in &decoded {
        for (id, leaf) in &leaves.deals {
            if !leaf.statement.is_empty() {
                held.insert(
                    (id.clone(), leaf.checkpoint_sha256.clone()),
                    leaf.statement.clone(),
                );
            }
        }
    }
    for (n, leaves) in decoded.iter_mut() {
        if leaves.stamp.is_some() {
            continue;
        }
        for (id, leaf) in leaves.deals.iter_mut() {
            leaf.statement = held[&(id.clone(), leaf.checkpoint_sha256.clone())].clone();
        }
        db.execute(
            "UPDATE cadence_ticks SET leaves = ? WHERE tick = ?",
            rusqlite::params![leaves.to_json(), *n],
        )
        .unwrap();
    }
    db.execute("DELETE FROM shelf_prune", []).unwrap();
}

#[test]
fn a_witnessed_tick_prunes_the_copies_it_supersedes() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    assert!(
        shelf.pruning_in_effect().unwrap(),
        "a new shelf has nothing to drain"
    );
    append(&shelf, "deal/a", "1");
    let mut at = tick_time();
    let mut ticks = Vec::new();
    for i in 0..4 {
        let tick = cut(&c, &mut at);
        ticks.push(tick.clone());
        assert_eq!(copies(&c).len(), if i == 0 { 1 } else { 2 });
        witness(&c, &tick);
        assert_eq!(
            copies(&c),
            [tick.n],
            "the newest witnessed tick holds the one copy"
        );
    }
    for tick in &ticks {
        let again = c.get(tick.n).unwrap();
        assert_eq!(
            again.leaves.tree(again.leaves.filler_index).unwrap().0,
            tick.leaves.tree(tick.leaves.filler_index).unwrap().0,
            "a pruned tick's root is unchanged"
        );
    }
}

#[test]
fn a_late_receipt_prunes_its_own_copy() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    append(&shelf, "deal/a", "1");
    let mut at = tick_time();
    let ticks: Vec<_> = (0..3).map(|_| cut(&c, &mut at)).collect();
    witness(&c, &ticks[2]);
    assert_eq!(
        copies(&c),
        [3],
        "ticks 1 and 2 never had a receipt and are older than the name"
    );
    witness(&c, &ticks[0]); // a late receipt for an older tick: the name does not move back
    assert_eq!(copies(&c), [3]);
    witness(&c, &ticks[1]);
    assert_eq!(copies(&c), [3]);
}

#[test]
fn an_unwitnessed_checkpoint_keeps_its_copy() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    append(&shelf, "deal/a", "1");
    let mut at = tick_time();
    for _ in 0..3 {
        cut(&c, &mut at);
    }
    assert_eq!(copies(&c), [1, 2, 3]);
    assert!(shelf.pruning_in_effect().unwrap());
}

#[test]
fn an_existing_shelf_is_drained_a_batch_per_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let total = (PRUNE_BATCH * 2 + 10) as usize;
    let mut at = tick_time();
    {
        let shelf = open(&path);
        let c = shelf.cadence(config(directory())).unwrap();
        append(&shelf, "deal/a", "1");
        for _ in 0..total {
            let tick = cut(&c, &mut at);
            witness(&c, &tick);
        }
        unprune(&shelf);
        shelf.release().unwrap();
    }
    let shelf = open(&path);
    let c = shelf.cadence(config(directory())).unwrap();
    assert_eq!(copies(&c).len(), total);
    assert!(
        !shelf.pruning_in_effect().unwrap(),
        "a file with a backlog is not pruned yet"
    );
    let mut steps = 0;
    while !shelf.pruning_in_effect().unwrap() {
        cut(&c, &mut at);
        steps += 1;
        assert!(steps < 10);
    }
    assert_eq!(steps, total.div_ceil(PRUNE_BATCH as usize));
    assert!(
        copies(&c).len() <= 2 + steps,
        "the named copy and the unwitnessed ticks"
    );
}

#[test]
fn a_failed_pass_is_retried_and_never_fails_the_write() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shelf.db");
    let mut at = tick_time();
    {
        let shelf = open(&path);
        let c = shelf.cadence(config(directory())).unwrap();
        append(&shelf, "deal/a", "1");
        for _ in 0..3 {
            let tick = cut(&c, &mut at);
            witness(&c, &tick);
        }
        unprune(&shelf);
        shelf
            .shared()
            .db()
            .execute(
                "UPDATE cadence_ticks SET leaves = 'not json' WHERE tick = 1",
                [],
            )
            .unwrap();
        shelf.release().unwrap();
    }
    let shelf = open(&path);
    let c = shelf.cadence(config(directory())).unwrap();
    assert!(!shelf.pruning_in_effect().unwrap());
    let tick = cut(&c, &mut at); // the pass fails on tick 1; the tick is cut
    assert_eq!(tick.n, 4);
    assert!(
        !shelf.pruning_in_effect().unwrap(),
        "the cursor stayed where it was"
    );
    let fixed: String = shelf
        .shared()
        .db()
        .query_row("SELECT leaves FROM cadence_ticks WHERE tick = 2", [], |r| {
            r.get(0)
        })
        .unwrap();
    shelf
        .shared()
        .db()
        .execute(
            "UPDATE cadence_ticks SET leaves = ? WHERE tick = 1",
            [fixed],
        )
        .unwrap();
    cut(&c, &mut at);
    assert!(shelf.pruning_in_effect().unwrap());
}

#[test]
fn a_stamp_ticks_leaves_are_never_stripped() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    append(&shelf, "deal/a", "1");
    c.tick(tick_time()).unwrap();
    c.migrate(minutes(1)).unwrap();
    let stamp = c.stamp(minutes(2)).unwrap().tick.unwrap();
    witness(&c, &stamp);
    let text = |n: u64| -> String {
        shelf
            .shared()
            .db()
            .query_row(
                "SELECT leaves FROM cadence_ticks WHERE tick = ?",
                [n as i64],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = text(stamp.n);
    // A strip aimed at a stamp tick (a name newer than it) leaves it as it is.
    let leaves = c.get(stamp.n).unwrap().leaves.deals;
    let named = BTreeMap::from([("deal/a".to_string(), 0)]);
    let db = shelf.shared().db();
    assert_eq!(
        super::prune::strip_superseded(
            &db,
            stamp.n as i64 + 1,
            &named,
            &leaves,
            super::prune::PRUNE_WALK,
        ),
        0
    );
    drop(db);
    assert_eq!(text(stamp.n), before);
    assert!(shelf.pruning_in_effect().unwrap());
    assert_eq!(count(&shelf, "SELECT COUNT(*) FROM shelf_prune", []), 1);
}

#[test]
fn import_legacy_on_a_pruned_shelf_keeps_the_marker_true() {
    let dir = tempfile::tempdir().unwrap();
    let source = open(&dir.path().join("source.db"));
    let source_cadence = source.cadence(config(directory())).unwrap();
    source
        .host_log("legacy/x", true)
        .unwrap()
        .write(|s| -> Result<(), super::ShelfError> {
            s.log
                .append(&cll::log::AppendInput {
                    value: vec![9; 32],
                    appended_at: cll::log::Timestamp::from_unix_millis(0),
                })
                .map_err(|e| super::ShelfError::Log(e.to_string()))?;
            Ok(())
        })
        .unwrap();
    let mut at = tick_time();
    let t1 = cut(&source_cadence, &mut at);
    let t2 = cut(&source_cadence, &mut at);
    source.release().unwrap();

    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    assert!(shelf.pruning_in_effect().unwrap());
    let legacy = super::LegacyCadence {
        logs: vec!["legacy/x".into()],
        ticks: vec![t1, t2],
    };
    c.import_legacy(&legacy).unwrap();
    assert!(
        shelf.pruning_in_effect().unwrap(),
        "the imported ticks were written by this build"
    );
    c.import_legacy(&legacy).unwrap();
    assert!(shelf.pruning_in_effect().unwrap());
    assert_eq!(
        count(&shelf, "SELECT written_through FROM shelf_prune", []),
        2
    );
}

/// `count` ticks of a legacy log that does not grow (one checkpoint in each), the
/// last witnessed, read back from a scratch shelf as a pre-shelf writer's ticks
/// with every statement copy a pre-shelf writer kept.
fn legacy_ticks(dir: &std::path::Path, count: usize, first_entry: u64) -> Vec<CadenceTick> {
    let source = open(&dir.join("source.db"));
    let c = source.cadence(config(directory())).unwrap();
    source
        .host_log("legacy/x", true)
        .unwrap()
        .write(|s| -> Result<(), super::ShelfError> {
            s.log
                .append(&cll::log::AppendInput {
                    value: vec![9; 32],
                    appended_at: cll::log::Timestamp::from_unix_millis(0),
                })
                .map_err(|e| super::ShelfError::Log(e.to_string()))?;
            Ok(())
        })
        .unwrap();
    let mut at = tick_time();
    let cut: Vec<_> = (0..count).map(|_| self::cut(&c, &mut at)).collect();
    witness(&c, cut.last().unwrap());
    let mut ticks: Vec<CadenceTick> = (1..=count as u64).map(|n| c.get(n).unwrap()).collect();
    let statement = ticks.last().unwrap().leaves.deals["legacy/x"]
        .statement
        .clone();
    for (i, tick) in ticks.iter_mut().enumerate() {
        tick.leaves.deals.get_mut("legacy/x").unwrap().statement = statement.clone();
        tick.entry_seq = first_entry + i as u64;
    }
    source.release().unwrap();
    ticks
}

fn copies_of(c: &Cadence, id: &str) -> Vec<u64> {
    let last = c.last().unwrap().unwrap().n;
    (1..=last)
        .filter(|n| {
            let tick = c.get(*n).unwrap();
            tick.leaves.stamp.is_none()
                && tick
                    .leaves
                    .deals
                    .get(id)
                    .is_some_and(|l| !l.statement.is_empty())
        })
        .collect()
}

#[test]
fn a_rerun_import_that_adds_a_receipt_prunes_the_copies_it_supersedes() {
    let dir = tempfile::tempdir().unwrap();
    let ticks = legacy_ticks(dir.path(), 2, 100);
    let unwitnessed: Vec<CadenceTick> = ticks
        .iter()
        .cloned()
        .map(|mut t| {
            t.witnessed = false;
            t.receipt = None;
            t
        })
        .collect();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    let import = |ticks: Vec<CadenceTick>| {
        c.import_legacy(&super::LegacyCadence {
            logs: vec!["legacy/x".into()],
            ticks,
        })
        .unwrap()
    };
    import(unwitnessed);
    assert_eq!(
        copies_of(&c, "legacy/x"),
        [1, 2],
        "no receipt names either yet"
    );
    import(ticks);
    assert!(c.get(2).unwrap().witnessed);
    assert_eq!(copies_of(&c, "legacy/x"), [2]);
    assert!(shelf.pruning_in_effect().unwrap());
}

#[test]
fn an_import_into_a_long_pruned_shelf_leaves_the_marker_true() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let c = shelf.cadence(config(directory())).unwrap();
    append(&shelf, "deal/a", "1");
    let mut at = tick_time();
    for _ in 0..PRUNE_BATCH + 6 {
        cut(&c, &mut at);
    }
    assert!(shelf.pruning_in_effect().unwrap());
    let newest = c.last().unwrap().unwrap().entry_seq;
    let scratch = tempfile::tempdir().unwrap();
    let ticks = legacy_ticks(scratch.path(), 3, newest + 1);
    c.import_legacy(&super::LegacyCadence {
        logs: vec!["legacy/x".into()],
        ticks,
    })
    .unwrap();
    assert!(shelf.pruning_in_effect().unwrap());
    assert_eq!(copies_of(&c, "legacy/x"), [c.last().unwrap().unwrap().n]);
}

/// Five unwitnessed ticks of one live deal: each holds its copy.
fn unnamed_ticks(shelf: &Shelf, count: usize) -> (Cadence, Vec<CadenceTick>) {
    let c = shelf.cadence(config(directory())).unwrap();
    append(shelf, "deal/a", "1");
    let mut at = tick_time();
    let ticks = (0..count).map(|_| cut(&c, &mut at)).collect();
    (c, ticks)
}

fn named_zero() -> BTreeMap<String, i64> {
    BTreeMap::from([("deal/a".to_string(), 0)])
}

#[test]
fn the_walk_of_a_receipt_stops_at_the_cap_and_returns_the_floor() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let (c, ticks) = unnamed_ticks(&shelf, 6);
    assert_eq!(copies(&c), [1, 2, 3, 4, 5, 6]);
    let leaves = c.get(6).unwrap().leaves.deals;
    let resume = {
        let db = shelf.shared().db();
        super::prune::strip_superseded(&db, 6, &named_zero(), &leaves, 2)
    };
    assert_eq!(resume, 1, "the floor: the pass goes back to the first tick");
    assert_eq!(copies(&c), [1, 2, 3, 6], "two ticks walked (5 and 4)");
    super::prune::rewind_prune(&shelf.shared().db(), resume, 6).unwrap();
    assert!(!shelf.pruning_in_effect().unwrap());
    witness(&c, ticks.last().unwrap());
    assert_eq!(copies(&c), [6]);
    assert!(shelf.pruning_in_effect().unwrap());
}

#[test]
fn a_failed_walk_resumes_from_the_floor_not_the_failed_tick() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let (c, _) = unnamed_ticks(&shelf, 5);
    let leaves = c.get(5).unwrap().leaves.deals;
    let good: String = shelf
        .shared()
        .db()
        .query_row("SELECT leaves FROM cadence_ticks WHERE tick = 3", [], |r| {
            r.get(0)
        })
        .unwrap();
    shelf
        .shared()
        .db()
        .execute("UPDATE cadence_ticks SET leaves = '{' WHERE tick = 3", [])
        .unwrap();
    let resume = {
        let db = shelf.shared().db();
        super::prune::strip_superseded(&db, 5, &named_zero(), &leaves, 256)
    };
    assert_eq!(resume, 1, "every tick below the failed one is still owed");
    shelf
        .shared()
        .db()
        .execute(
            "UPDATE cadence_ticks SET leaves = ? WHERE tick = 3",
            [&good],
        )
        .unwrap();
    assert_eq!(copies(&c), [1, 2, 3, 5], "tick 4 went, tick 3 failed");
}

fn drop_deal(shelf: &Shelf, n: i64) {
    let db = shelf.shared().db();
    let text: String = db
        .query_row(
            "SELECT leaves FROM cadence_ticks WHERE tick = ?",
            [n],
            |r| r.get(0),
        )
        .unwrap();
    let mut leaves: TickLeaves = serde_json::from_str(&text).unwrap();
    leaves.deals.remove("deal/a");
    db.execute(
        "UPDATE cadence_ticks SET leaves = ? WHERE tick = ?",
        rusqlite::params![leaves.to_json(), n],
    )
    .unwrap();
}

#[test]
fn a_walk_with_an_older_name_crosses_a_gap_and_one_without_stops() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let (c, _) = unnamed_ticks(&shelf, 5);
    drop_deal(&shelf, 3);
    let leaves = c.get(5).unwrap().leaves.deals;
    let walk = |old: i64| {
        let named = BTreeMap::from([("deal/a".to_string(), old)]);
        super::prune::strip_superseded(&shelf.shared().db(), 5, &named, &leaves, 256)
    };
    assert_eq!(walk(0), 0, "no older name: the walk stops at the gap");
    assert_eq!(copies(&c), [1, 2, 5]);
    assert_eq!(walk(1), 0, "tick 1 held the name: the walk crosses the gap");
    assert_eq!(copies(&c), [5]);
}

#[test]
fn a_receipt_only_write_sends_the_pass_back_over_ticks_it_went_by() {
    let dir = tempfile::tempdir().unwrap();
    let shelf = open(&dir.path().join("shelf.db"));
    let (c, _) = unnamed_ticks(&shelf, 3);
    let leaf = c.get(3).unwrap().leaves.deals["deal/a"].clone();
    {
        let db = shelf.shared().db();
        // The pass has been through all three ticks, finding nothing named.
        db.execute(
            "UPDATE shelf_prune SET backlog_through = 3, cursor = 3 WHERE id = 1",
            [],
        )
        .unwrap();
    }
    assert_eq!(copies(&c), [1, 2, 3]);
    {
        let db = shelf.shared().db();
        // A build that does not prune indexed a receipt for tick 3 and wrote a
        // finished tick above the marker.
        db.execute(
            "INSERT INTO cadence_witnessed (log_id, checkpoint_sha256, mmr_size, tick) VALUES ('deal/a', ?, ?, 3)",
            rusqlite::params![leaf.checkpoint_sha256, leaf.size as i64],
        )
        .unwrap();
        db.execute(
            "UPDATE shelf_prune SET written_through = written_through - 1 WHERE id = 1",
            [],
        )
        .unwrap();
    }
    assert!(!shelf.pruning_in_effect().unwrap());
    super::prune::prune_backlog(&mut shelf.shared().db(), 0);
    assert_eq!(copies(&c), [3]);
    assert!(shelf.pruning_in_effect().unwrap());
}
