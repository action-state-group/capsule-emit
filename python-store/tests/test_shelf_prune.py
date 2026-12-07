# SPDX-License-Identifier: Apache-2.0
"""The cadence store's pruning (evidencebook#1359, Go's cadence_prune_test.go):
a tree tick's statement copy goes from every tick but the one cadence_witnessed
names, never from a stamp tick, a file written before the rule is drained a
batch per write, and ``pruning_in_effect`` reads the marker alone."""
from __future__ import annotations

import sqlite3

from datetime import timedelta

from capsule_emit_store.cadence import PRUNE_BATCH, TickLeaves, strip_superseded
from test_shelf import START, cadence, fx, obs, witness  # noqa: F401 - fx is a fixture


def copies(c, log_id: str = "deal/a") -> list[int]:
    out = []
    for n in range(1, c.last().n + 1):
        tick = c.get(n)
        leaf = tick.leaves.deals.get(log_id)
        if tick.leaves.stamp is None and leaf is not None and leaf.statement:
            out.append(n)
    return out


def unprune(path: str) -> None:
    """The file as a build before #1356 wrote it: every tree tick holds every copy, no marker."""
    db = sqlite3.connect(path)
    held: dict[tuple[str, str], str] = {}
    rows = db.execute("SELECT tick, leaves FROM cadence_ticks ORDER BY tick").fetchall()
    decoded = [(n, TickLeaves.decode(text)) for n, text in rows]
    for _, leaves in decoded:
        for log_id, leaf in leaves.deals.items():
            if leaf.statement:
                held[(log_id, leaf.checkpoint_sha256)] = leaf.statement
    from dataclasses import replace

    for n, leaves in decoded:
        if leaves.stamp is not None:
            continue
        for log_id, leaf in list(leaves.deals.items()):
            leaves.deals[log_id] = replace(leaf, statement=held[(log_id, leaf.checkpoint_sha256)])
        db.execute("UPDATE cadence_ticks SET leaves = ? WHERE tick = ?", (leaves.encode(), n))
    db.execute("DELETE FROM shelf_prune")
    db.commit()
    db.close()


def test_a_witnessed_tick_prunes_the_copies_it_supersedes(fx):
    with fx.open() as shelf:
        c = cadence(shelf)
        assert shelf.pruning_in_effect()  # a new shelf has nothing to drain
        shelf.open("deal/a").append(obs())
        now, ticks = START, []
        for i in range(4):
            tick = c.tick(now).tick
            ticks.append(tick)
            now = tick.due_next
            assert len(copies(c)) == (1 if i == 0 else 2)  # the named tick and this one
            witness(c, tick)
            assert copies(c) == [tick.n]
        chain = c.chain(_decode(ticks[3].leaves.deals["deal/a"].statement))
        assert chain["extent"] == "all"
        for tick in ticks:  # the tree root of a pruned tick is unchanged
            again = c.get(tick.n)
            assert again.leaves.tree(again.leaves.filler_index)[0] == tick.leaves.tree(tick.leaves.filler_index)[0]


def _decode(statement: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(statement + "=" * (-len(statement) % 4))


def test_a_late_receipt_prunes_its_own_copy(fx):
    with fx.open() as shelf:
        c = cadence(shelf)
        shelf.open("deal/a").append(obs())
        now, ticks = START, []
        for _ in range(3):
            tick = c.tick(now).tick
            ticks.append(tick)
            now = tick.due_next
        witness(c, ticks[2])
        assert copies(c) == [3]  # ticks 1 and 2 never had a receipt and are older than the name
        witness(c, ticks[0])  # a late receipt for an older tick: the name does not move back
        assert copies(c) == [3]
        witness(c, ticks[1])
        assert copies(c) == [3]


def test_an_unwitnessed_checkpoint_keeps_its_copy(fx):
    with fx.open() as shelf:
        c = cadence(shelf)
        shelf.open("deal/a").append(obs())
        now = START
        for _ in range(3):
            now = c.tick(now).tick.due_next
        assert copies(c) == [1, 2, 3]
        assert shelf.pruning_in_effect()


def test_an_existing_shelf_is_drained_a_batch_per_write(fx):
    total = PRUNE_BATCH * 2 + 10
    with fx.open() as shelf:
        c = cadence(shelf)
        shelf.open("deal/a").append(obs())
        now = START
        for _ in range(total):
            tick = c.tick(now).tick
            now = tick.due_next
            witness(c, tick)
    unprune(fx.path)
    with fx.open() as shelf:
        c = cadence(shelf)
        assert len(copies(c)) == total
        assert not shelf.pruning_in_effect()  # a file with a backlog is not pruned yet
        steps = 0
        while not shelf.pruning_in_effect():
            now = c.tick(now).tick.due_next
            steps += 1
            assert steps < 10
        assert steps == (total + PRUNE_BATCH - 1) // PRUNE_BATCH
        assert len(copies(c)) <= 2 + steps  # the named copy and the unwitnessed ticks


def test_a_failed_pass_is_retried_and_never_fails_the_write(fx):
    with fx.open() as shelf:
        c = cadence(shelf)
        shelf.open("deal/a").append(obs())
        now = START
        for _ in range(3):
            tick = c.tick(now).tick
            now = tick.due_next
            witness(c, tick)
    unprune(fx.path)
    db = sqlite3.connect(fx.path)
    db.execute("UPDATE cadence_ticks SET leaves = 'not json' WHERE tick = 1")
    db.commit()
    db.close()
    with fx.open() as shelf:
        c = cadence(shelf)
        assert not shelf.pruning_in_effect()
        tick = c.tick(now).tick  # the pass fails on tick 1; the tick is cut
        assert tick.n == 4
        assert not shelf.pruning_in_effect()  # the cursor stayed where it was
        db = sqlite3.connect(fx.path)
        db.execute("UPDATE cadence_ticks SET leaves = ? WHERE tick = 1", (c.get(2).leaves.encode(),))
        db.commit()
        db.close()
        c.tick(tick.due_next)
        assert shelf.pruning_in_effect()


def test_a_stamp_ticks_leaves_are_never_stripped(fx):
    with fx.open() as shelf:
        c = cadence(shelf)
        shelf.open("deal/a").append(obs())
        c.tick(START)
        c.migrate(START + timedelta(minutes=1))
        stamp = c.stamp(START + timedelta(minutes=2)).tick
        before = c.get(stamp.n).leaves.encode()
        witness(c, stamp)
        # A strip aimed at a stamp tick (a name newer than it, or a run reaching it) leaves it as it is.
        with shelf._tx() as db:
            assert strip_superseded(db, stamp.n + 1, {"deal/a": 0}, c.get(stamp.n).leaves.deals) == 0
        assert c.get(stamp.n).leaves.encode() == before
        assert shelf.pruning_in_effect()


def test_import_legacy_on_a_pruned_shelf_keeps_the_marker_true(fx):
    from test_shelf import _legacy_cadence
    from capsule_emit_store.cadence import LegacyCadence

    ticks = _legacy_cadence(fx)
    with fx.open() as shelf:
        c = cadence(shelf, ended=("legacy/x",))
        assert shelf.pruning_in_effect()
        c.import_legacy(LegacyCadence(["legacy/x"], ticks))
        assert shelf.pruning_in_effect()  # the imported tick joined the backlog and was drained
        c.import_legacy(LegacyCadence(["legacy/x"], ticks))
        assert shelf.pruning_in_effect()
        assert copies(c, "legacy/x") == [1]  # the named copy stays


def _legacy_ticks(fx, count: int):
    """``count`` ticks of a legacy log that does not grow (one checkpoint in each), the last
    witnessed, read back from a scratch shelf as a pre-shelf writer's ticks."""
    import hashlib
    from dataclasses import replace

    from cll.log import AppendInput

    from test_shelf import replace_tick

    with fx.open() as shelf:
        c = cadence(shelf, ended=("legacy/x",))
        host = shelf.host_log("legacy/x", True)
        host.write(lambda s: s.log.append(AppendInput(hashlib.sha256(b"x").digest(), START)))
        now = START
        for _ in range(count):
            tick = c.tick(now).tick
            now = tick.due_next
        witness(c, c.get(count))
        ticks = [replace_tick(c.get(n)) for n in range(1, count + 1)]
        # A pre-shelf writer kept every copy: put back what this shelf's own pruning took out.
        statement = ticks[-1].leaves.deals["legacy/x"].statement
        for tick in ticks:
            tick.leaves.deals["legacy/x"] = replace(tick.leaves.deals["legacy/x"], statement=statement)
    db = sqlite3.connect(fx.path)
    for table in ("cadence_ticks", "cadence_witnessed", "cadence_live", "cadence_logs", "shelf_logs", "shelf_receipts",
                  "shelf_prune"):
        db.execute(f"DELETE FROM {table}")
    db.commit()
    db.close()
    return ticks


def test_a_rerun_import_that_adds_a_receipt_prunes_the_copies_it_supersedes(fx):
    from dataclasses import replace

    from capsule_emit_store.cadence import LegacyCadence

    ticks = _legacy_ticks(fx, 2)
    unwitnessed = [replace(t, witnessed=False, receipt=None) for t in ticks]
    with fx.open() as shelf:
        c = cadence(shelf, ended=("legacy/x",))
        c.import_legacy(LegacyCadence(["legacy/x"], unwitnessed))
        assert copies(c, "legacy/x") == [1, 2]  # no receipt names either yet
        c.import_legacy(LegacyCadence(["legacy/x"], ticks))  # the second tick now carries its receipt
        assert c.get(2).witnessed
        assert copies(c, "legacy/x") == [2]
        assert shelf.pruning_in_effect()


def test_an_import_into_a_long_pruned_shelf_leaves_the_marker_true(fx):
    from capsule_emit_store.cadence import LegacyCadence

    ticks = _legacy_ticks(fx, 3)
    with fx.open() as shelf:
        c = cadence(shelf, ended=("legacy/x",))
        shelf.open("deal/a").append(obs())
        now = START
        for _ in range(PRUNE_BATCH + 6):
            tick = c.tick(now).tick
            now = tick.due_next
        assert shelf.pruning_in_effect()
        newest = c.last().entry_seq
        later = [t for t in ticks]
        # Legacy ticks after the cadence's newest entry: shift their entries past it.
        from dataclasses import replace

        later = [replace(t, entry_seq=newest + 1 + i) for i, t in enumerate(ticks)]
        c.import_legacy(LegacyCadence(["legacy/x"], later))
        assert shelf.pruning_in_effect()
        assert copies(c, "legacy/x") == [c.last().n]


def _unnamed_ticks(shelf, count: int):
    """``count`` ticks of one live deal, none witnessed: each holds its copy."""
    c = cadence(shelf)
    shelf.open("deal/a").append(obs())
    now = START
    for _ in range(count):
        tick = c.tick(now).tick
        now = tick.due_next
    return c, tick


def test_the_walk_of_a_receipt_stops_at_the_cap_and_returns_the_floor(fx, monkeypatch):
    from capsule_emit_store import cadence as cadence_module

    monkeypatch.setattr(cadence_module, "PRUNE_WALK", 2)
    with fx.open() as shelf:
        c, last = _unnamed_ticks(shelf, 6)
        assert copies(c) == [1, 2, 3, 4, 5, 6]
        with shelf._tx() as db:
            resume = strip_superseded(db, 6, {"deal/a": 0}, c.get(6).leaves.deals)
        assert resume == 1  # the floor: the pass goes back to the first tick
        assert copies(c) == [1, 2, 3, 6]  # two ticks walked (5 and 4)
        with shelf._tx() as db:
            cadence_module.rewind_prune(db, resume, 6)
        assert not shelf.pruning_in_effect()
        witness(c, last)  # names tick 6; the pass visits every tick again
        assert copies(c) == [6]
        assert shelf.pruning_in_effect()


def test_a_failed_walk_resumes_from_the_floor_not_the_failed_tick(fx, monkeypatch):
    from capsule_emit_store import cadence as cadence_module

    with fx.open() as shelf:
        c, _ = _unnamed_ticks(shelf, 5)
        real = cadence_module._strip

        def failing(db, m, ids):
            if m == 3:
                raise RuntimeError("injected")
            real(db, m, ids)

        monkeypatch.setattr(cadence_module, "_strip", failing)
        with shelf._tx() as db:
            resume = strip_superseded(db, 5, {"deal/a": 0}, c.get(5).leaves.deals)
        assert resume == 1  # every tick below the failed one is still owed
        assert copies(c) == [1, 2, 3, 5]  # tick 4 went, tick 3 failed


def _drop_deal(shelf, n: int) -> None:
    """Tick ``n`` without the live log, as one where the log had left the live set."""
    with shelf._tx() as db:
        leaves = TickLeaves.decode(db.execute("SELECT leaves FROM cadence_ticks WHERE tick = ?", (n,)).fetchone()[0])
        del leaves.deals["deal/a"]
        db.execute("UPDATE cadence_ticks SET leaves = ? WHERE tick = ?", (leaves.encode(), n))


def test_a_walk_with_an_older_name_crosses_a_gap_and_one_without_stops(fx):
    with fx.open() as shelf:
        c, _ = _unnamed_ticks(shelf, 5)
        _drop_deal(shelf, 3)
        leaves5 = c.get(5).leaves.deals
        with shelf._tx() as db:  # no older name: the walk stops at the gap
            assert strip_superseded(db, 5, {"deal/a": 0}, leaves5) == 0
        assert copies(c) == [1, 2, 5]
        with shelf._tx() as db:  # tick 1 held the name before: the walk crosses the gap down to it
            assert strip_superseded(db, 5, {"deal/a": 1}, leaves5) == 0
        assert copies(c) == [5]


def test_a_receipt_only_write_sends_the_pass_back_over_ticks_it_went_by(fx):
    from capsule_emit_store.cadence import _WITNESS_INDEX, prune_backlog_locked

    with fx.open() as shelf:
        c, _ = _unnamed_ticks(shelf, 3)
        with shelf._tx() as db:  # the pass has been through all three, finding nothing named
            db.execute("UPDATE shelf_prune SET backlog_through = 3, cursor = 3 WHERE id = 1")
        assert copies(c) == [1, 2, 3]
        with shelf._tx() as db:
            leaf = c.get(3).leaves.deals["deal/a"]
            # A build that does not prune indexed a receipt for tick 3 and wrote a finished tick above the marker.
            db.execute(_WITNESS_INDEX, ("deal/a", leaf.checkpoint_sha256, leaf.size, 3))
            db.execute("UPDATE shelf_prune SET written_through = written_through - 1 WHERE id = 1")
        assert not shelf.pruning_in_effect()
        prune_backlog_locked(shelf)  # a receipt wrote no tick: the unseen tick resets the pass to the first tick
        assert copies(c) == [3]
        assert shelf.pruning_in_effect()
