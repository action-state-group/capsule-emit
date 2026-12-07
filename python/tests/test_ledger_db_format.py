# SPDX-License-Identifier: Apache-2.0
"""The ``ledger.db`` line source: snapshots, concurrent writers, read-only
media, corruption, and the refusal of every write (capsule-emit#635)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest
from test_result_store_bundle import _record

from capsule_emit import ledger, ledger_db, log, push, seal, signing, witness
from capsule_emit.cli import main
from capsule_emit.disclose import disclose
from capsule_emit.holds import Action, HoldEngine
from capsule_emit.ledger_layout import resolve_ledger
from capsule_emit.ledger_migrate import export_ledger, export_to_file
from capsule_emit.legacy_ledger import LegacyLedger, shared
from capsule_emit.result import append_result
from capsule_emit.status import compute_status

_spec = importlib.util.spec_from_file_location(
    "ledger_db_build", Path(__file__).parent / "fixtures" / "ledger_db" / "build.py"
)
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)


@pytest.fixture(autouse=True)
def _stub_witness(monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.delenv("CAPSULE_LEDGER", raising=False)
    monkeypatch.delenv("CAPSULE_ENV", raising=False)

    def reset():
        for state in (witness._counts, witness._armed_at, witness._states, witness._dispatch_locks):
            state.clear()

    reset()
    yield
    reset()


def _seal(source, n):
    return seal({"n": n}, action=f"act-{n}", operator="acme", developer="agent@v1", anchor=False, ledger=source)


@pytest.fixture
def source(tmp_path) -> Path:
    path = tmp_path / "today" / "capsule-ledger"
    _seal(path, 1)
    log(b"raw", ledger=path, operator="acme", developer="agent@v1")
    push(path)
    return path


@pytest.fixture
def db(tmp_path, source) -> Path:
    return build.build(source, tmp_path / "db" / "capsule-ledger")


def _sql(root: Path, statement: str, *args) -> list:
    conn = sqlite3.connect(root / "ledger.db", isolation_level=None)
    try:
        return conn.execute(statement, args).fetchall()
    finally:
        conn.close()


def _append(root: Path, entry: dict) -> None:
    conn = sqlite3.connect(root / "ledger.db", isolation_level=None)
    try:
        build.append(conn, entry)
    finally:
        conn.close()


def _stamp_copy(root: Path) -> dict:
    stamp = dict(next(e for e in ledger.read_ledger_entries(root) if e.get("kind") == "checkpoint_stamp"))
    stamp["capsule_id"] = "ab" * 32
    return stamp


# -- one snapshot per answer -----------------------------------------------------


def test_status_reads_entries_and_witness_state_from_one_snapshot(monkeypatch, db):
    """A write lands between status's two reads: neither sees it."""
    stamp = _stamp_copy(db)
    real = witness.checkpoint_witness_states
    wrote = []

    def write_then_read(path):
        if not wrote:
            _append(db, stamp)
            wrote.append(True)
        return real(path)

    monkeypatch.setattr(witness, "checkpoint_witness_states", write_then_read)
    during = compute_status(db, offline=True)
    assert wrote and during["checkpoint_count"] == 1
    assert compute_status(db, offline=True)["checkpoint_count"] == 2


def test_snapshot_pins_one_read_and_releases_it(db, source):
    stamp = _stamp_copy(db)
    with ledger_db.snapshot(db):
        _append(db, stamp)
        assert len(ledger.read_ledger_entries(db)) == 3
    assert len(ledger.read_ledger_entries(db)) == 4
    with ledger_db.snapshot(source):  # another layout: nothing to pin
        assert ledger.read_ledger_entries(source)


# -- live writers and read-only media --------------------------------------------


def test_reads_while_a_writer_holds_the_database(db):
    entry = _stamp_copy(db)
    writer = sqlite3.connect(db / "ledger.db", isolation_level=None)
    try:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute(
            "INSERT INTO emit_leaves(seq,consequential,line) VALUES(4,1,?)", (build.line_bytes(entry),)
        )
        writer.execute(
            "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('ledger',4,?,'2026-01-01T00:00:00.000Z')",
            (bytes.fromhex(entry["capsule_id"]),),
        )
        assert len(ledger.read_ledger_entries(db)) == 3  # uncommitted: not seen, no wait
        writer.execute("COMMIT")
        assert len(ledger.read_ledger_entries(db)) == 4  # committed, still in the WAL
        assert (db / "ledger.db-wal").stat().st_size > 0
    finally:
        writer.close()


def test_reading_takes_no_writer_lock(db):
    with ledger._append_lock, ledger._writer_lock(db):
        assert ledger.read_ledger_entries(db)
    assert ledger.read_ledger_entries(db)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file permissions to apply")
@pytest.mark.parametrize("media_is_read_only", [True, False])
def test_a_copy_its_reader_cannot_write(monkeypatch, db, media_is_read_only):
    """SQLite cannot open it as usual. It is read without locks only on a
    read-only filesystem, which permission bits do not show."""
    for suffix in ("-wal", "-shm"):
        (db / f"ledger.db{suffix}").unlink(missing_ok=True)
    if media_is_read_only:
        monkeypatch.setattr(ledger_db, "_on_read_only_media", lambda path: True)
    modes = {p: p.stat().st_mode for p in (db / "ledger.db", db)}
    try:
        (db / "ledger.db").chmod(stat.S_IRUSR)
        db.chmod(stat.S_IRUSR | stat.S_IXUSR)
        if media_is_read_only:
            assert len(ledger.read_ledger_entries(db)) == 3
        else:
            with pytest.raises(ledger_db.LedgerDbError, match="cannot open for reading"):
                ledger.read_ledger_entries(db)
        assert sorted(p.name for p in db.iterdir()) == ["ledger.db"]
    finally:
        db.chmod(modes[db])
        (db / "ledger.db").chmod(modes[db / "ledger.db"])


@pytest.mark.parametrize("wal", [False, True])
def test_immutable_is_used_only_with_no_wal(monkeypatch, db, wal):
    for suffix in ("-wal", "-shm"):
        (db / f"ledger.db{suffix}").unlink(missing_ok=True)
    if wal:
        (db / "ledger.db-wal").write_bytes(b"")
    real = ledger_db._connect
    tried = []

    def connect(path, *, immutable):
        tried.append(immutable)
        if not immutable:
            raise sqlite3.OperationalError("unable to open database file")
        return real(path, immutable=True)

    monkeypatch.setattr(ledger_db, "_connect", connect)
    monkeypatch.setattr(ledger_db, "_on_read_only_media", lambda path: True)
    if wal:
        with pytest.raises(ledger_db.LedgerDbError, match="cannot open"):
            ledger.read_ledger_entries(db)
        assert tried == [False]
    else:
        assert ledger.read_ledger_entries(db)
        assert tried == [False, True]


# -- corruption and formats ------------------------------------------------------


def _signed_id(db: Path) -> str:
    return _sql(db, "SELECT capsule_id FROM capsule_store_capsules")[0][0]


DAMAGE = {
    "no body: no record": lambda db: _sql(db, "DELETE FROM capsule_store_capsules"),
    "no body: no emit_leaves row": lambda db: _sql(db, "DELETE FROM emit_leaves WHERE seq=2"),
    "is no leaf": lambda db: _sql(db, "INSERT INTO emit_leaves(seq,consequential,line) VALUES(9,1,x'7b7d')"),
    "not dense": lambda db: _sql(db, "DELETE FROM cll_entries WHERE seq=2"),
    "is not the line of": lambda db: _sql(db, "UPDATE emit_leaves SET line=x'7b7d' WHERE seq=2"),
    "is not JSON": lambda db: _sql(db, "UPDATE emit_leaves SET line=x'7b' WHERE seq=2"),
    "not one line": lambda db: _sql(db, "UPDATE emit_leaves SET line='text' WHERE seq=2"),
    "checksum does not match": lambda db: _sql(db, "UPDATE capsule_store_capsules SET capsule_bytes=x'7b7d'"),
}


@pytest.mark.parametrize("message", sorted(DAMAGE))
def test_damage_is_reported_as_corruption(capsys, db, message):
    from cll.log import CorruptError

    DAMAGE[message](db)
    expected = "no body" if message.startswith("no body") else message
    with pytest.raises(ledger_db.LedgerDbCorruptError, match=expected) as caught:
        ledger.read_ledger_entries(db)
    assert isinstance(caught.value, CorruptError)
    for argv in (["ledger", "view", str(db)], ["verify", "--store", str(db)], ["status", str(db), "--offline"]):
        capsys.readouterr()
        assert main(argv) == 1
        assert expected in capsys.readouterr().err
    assert main(["bundle", str(db), "--all", "-o", str(db.parent / "b.json")]) == 1
    assert expected in capsys.readouterr().err


@pytest.mark.parametrize(
    "statement, message",
    [
        ("UPDATE emit_meta SET value='2'", "format_version '2'"),
        ("DELETE FROM emit_meta", "format_version none"),
        ("DROP TABLE emit_meta", "no emit_meta table"),
        ("DROP TABLE emit_leaves", "cannot read"),
    ],
)
def test_an_unreadable_format_is_refused_without_falling_back(db, source, statement, message):
    # The old store beside it is never read instead.
    for name in ("ledger.db",):
        os.replace(db / name, source / name)
    _sql(source, statement)
    with pytest.raises(ledger_db.LedgerDbError, match=message):
        ledger.read_ledger_entries(source)


def test_a_file_that_is_not_a_database(tmp_path):
    root = tmp_path / "capsule-ledger"
    root.mkdir()
    (root / "ledger.db").write_bytes(b"not a database" * 100)
    with pytest.raises(ledger_db.LedgerDbError):
        ledger.read_ledger_entries(root)


def test_immutable_is_not_used_in_a_writable_directory(monkeypatch, db):
    for suffix in ("-wal", "-shm"):
        (db / f"ledger.db{suffix}").unlink(missing_ok=True)

    def connect(path, *, immutable):
        assert not immutable
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(ledger_db, "_connect", connect)
    with pytest.raises(ledger_db.LedgerDbError, match="cannot open"):
        ledger.read_ledger_entries(db)


def test_a_record_of_another_capsule_is_corrupt(db):
    """The store's checksum recomputed over swapped bytes is not enough."""
    from capsule_emit.artifact.record import Record, storage_checksum

    capsule_id = _signed_id(db)
    ((capsule, envelope),) = _sql(db, "SELECT capsule_bytes,producer_envelope FROM capsule_store_capsules")
    swapped = capsule.replace(capsule_id.encode(), b"0" * 64)
    checksum = storage_checksum(Record(capsule_id, swapped, envelope, []))
    _sql(db, "UPDATE capsule_store_capsules SET capsule_bytes=?, record_sha256=?", swapped, checksum)
    with pytest.raises(ledger_db.LedgerDbCorruptError, match="another capsule_id"):
        ledger.read_ledger_entries(db)


def test_ledger_export_is_refused(capsys, tmp_path, source, db):
    os.replace(db / "ledger.db", source / "ledger.db")
    capsys.readouterr()
    assert main(["ledger", "export", "--jsonl", str(source), "-o", str(tmp_path / "out.jsonl")]) == 1
    assert "not a ledger store" in capsys.readouterr().err
    assert not (tmp_path / "out.jsonl").exists()


def test_an_empty_ledger(tmp_path):
    root = tmp_path / "capsule-ledger"
    build.create(root).close()
    assert ledger.read_ledger_entries(root) == []


def test_resolution(monkeypatch, db):
    assert resolve_ledger(db).layout == "db"
    monkeypatch.chdir(db.parent)
    assert (resolve_ledger(None).layout, resolve_ledger(None).chosen) == ("db", "default")


# -- writes are refused with no effect ---------------------------------------------


def _tree(root: Path) -> dict:
    """Every file under ``root`` and its digest, SQLite's reader files aside."""
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.name.endswith(("-wal", "-shm"))
    }


def _hold():
    return Action(
        verb="transfer_funds", operator="acme", developer="agent@v1", action_class="money.transfer",
        amount_minor=1, currency="EUR",
    )


def _signed_record(db):
    return ledger.read_ledger_entries(db)[0]["capsule_id"]


def _append_a_result(db):
    """With the records it cites taken as held, so it reaches its write."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(LegacyLedger, "_holds", lambda self, value: True)
        return append_result(_record("result"), db)


WRITES = {
    "seal": lambda db: _seal(db, 9),
    "seal with a witness required": lambda db: seal(
        {"n": 9}, action="a", operator="acme", developer="agent@v1", ledger=db, require_witness=True
    ),
    "log": lambda db: log(b"x", ledger=db, operator="acme", developer="agent@v1"),
    "append_to_ledger": lambda db: ledger.append_to_ledger({"capsule_id": "cd" * 32}, db),
    "disclose": lambda db: disclose(db, _signed_record(db), audience="auditor", payloads="selected"),
    "hold reserve": lambda db: HoldEngine(ledger_path=db).evaluate_and_reserve(_hold()),
    "push": lambda db: push(db),
    "witness retry": lambda db: witness.retry_pending_witness_stamps(str(db), ts_url="https://witness.example"),
    "append_result": lambda db: _append_a_result(db),
    "LegacyLedger.append_line": lambda db: LegacyLedger(db).append_line({"capsule_id": "ab" * 32}),
    "LegacyLedger.init": lambda db: LegacyLedger(db).init(),
    "shared": lambda db: shared(db).append_line({"capsule_id": "ab" * 32}),
}


@pytest.mark.parametrize("with_old_store", [False, True])
@pytest.mark.parametrize("name", sorted(WRITES))
def test_every_write_is_refused_before_any_effect(monkeypatch, tmp_path, source, db, name, with_old_store):
    if with_old_store:
        os.replace(db / "ledger.db", source / "ledger.db")
        db = source
    signing._cache.clear()

    def forbidden(*args, **kwargs):
        raise AssertionError("a refused write resolved a signer or contacted a witness")

    monkeypatch.setattr(signing, "resolve_signer", forbidden)
    monkeypatch.setattr(witness, "_register_with", forbidden)
    ledger.read_ledger_entries(db)  # create SQLite's reader files before the snapshot
    before = _tree(db.parent)
    with pytest.raises(ledger_db.LedgerDbError, match="reads but does not write"):
        WRITES[name](db)
    assert _tree(db.parent) == before


def test_a_process_holding_the_old_ledger_stops_writing_it(source, db):
    held = shared(source)
    entry = json.loads(build.line_bytes(ledger.read_ledger_entries(source)[0]))
    os.replace(db / "ledger.db", source / "ledger.db")
    entry["capsule_id"] = "ef" * 32
    with pytest.raises(ledger_db.LedgerDbError):
        held.append_any(entry)


def test_a_write_to_the_database_file_itself_is_refused(monkeypatch, db):
    def forbidden(*args, **kwargs):
        raise AssertionError("a refused write resolved a signer")

    monkeypatch.setattr(signing, "resolve_signer", forbidden)
    before = (db / "ledger.db").read_bytes()
    for write in (WRITES["seal"], WRITES["append_to_ledger"], WRITES["LegacyLedger.append_line"]):
        with pytest.raises(ledger_db.LedgerDbError, match="does not write"):
            write(db / "ledger.db")
    assert (db / "ledger.db").read_bytes() == before


def test_a_refused_checkpoint_keeps_no_dispatch_slot(monkeypatch, db):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    with pytest.raises(ledger_db.LedgerDbError, match="does not write"):
        witness.maybe_checkpoint(str(db), cadence_entries=1)
    assert not any(lock.locked() for lock in witness._dispatch_locks.values())


def test_the_export_functions_refuse_it(tmp_path, source, db):
    os.replace(db / "ledger.db", source / "ledger.db")
    with pytest.raises(OSError, match="not a ledger store"):
        export_ledger(source, io.BytesIO())
    with pytest.raises(OSError, match="not a ledger store"):
        export_to_file(source, tmp_path / "out.jsonl")
    assert list(tmp_path.glob("*out.jsonl*")) == []


def test_changed_content_the_store_checksum_accepts_is_graded_not_corrupt(capsys, db):
    from capsule_emit.artifact.record import Record, storage_checksum

    capsule_id = _signed_id(db)
    ((capsule, envelope),) = _sql(db, "SELECT capsule_bytes,producer_envelope FROM capsule_store_capsules")
    changed = capsule.replace(b'"acme"', b'"evil"')
    assert changed != capsule
    checksum = storage_checksum(Record(capsule_id, changed, envelope, []))
    _sql(db, "UPDATE capsule_store_capsules SET capsule_bytes=?, record_sha256=?", changed, checksum)
    assert ledger.read_ledger_entries(db)
    capsys.readouterr()
    assert main(["verify", "--store", str(db)]) == 1
    assert "INVALID" in capsys.readouterr().out


@pytest.mark.parametrize("extra", [b',"capsule_id":"REPEAT"', b',"n":NaN', b',"n":-Infinity', b',"o":{"a":1,"a":1}'])
def test_a_line_with_a_repeated_member_or_a_non_json_number_is_corrupt(db, extra):
    ((seq, line),) = _sql(db, "SELECT seq,line FROM emit_leaves WHERE line IS NOT NULL ORDER BY seq LIMIT 1")
    extra = extra.replace(b"REPEAT", json.loads(line)["capsule_id"].encode())
    _sql(db, "UPDATE emit_leaves SET line=? WHERE seq=?", line[:-1] + extra + b"}", seq)
    with pytest.raises(ledger_db.LedgerDbCorruptError, match="is not JSON"):
        ledger.read_ledger_entries(db)


def test_a_checkpoint_refused_after_the_slot_is_claimed_releases_it(monkeypatch, tmp_path):
    """A ``ledger.db`` published between the two checks."""

    def refused(*args, **kwargs):
        raise ledger_db.LedgerDbError("does not write")

    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.setattr(witness, "_get_state", refused)
    with pytest.raises(ledger_db.LedgerDbError):
        witness.maybe_checkpoint(str(tmp_path / "ledger"), cadence_entries=1)
    assert not any(lock.locked() for lock in witness._dispatch_locks.values())


def test_a_file_that_cannot_be_checked_is_not_written(tmp_path):
    path = tmp_path / "ledger.db"
    path.write_bytes(b"SQLite format 3\x00")
    path.chmod(stat.S_IWUSR)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("needs file permissions to apply")
        with pytest.raises(ledger_db.LedgerDbError, match="cannot read it to check"):
            ledger.append_to_ledger({"capsule_id": "ab" * 32}, path)
        assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("ledger.db")) == ["ledger.db"]
    finally:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_legacy_ledger_reads_it(source, db):
    """The read side of ``LegacyLedger``, also on an instance opened before the
    ``ledger.db`` appeared."""
    opened = LegacyLedger(source)
    assert len(opened.scan_entries(0, 10)) == len(LegacyLedger(db).scan_entries(0, 10))
    store = LegacyLedger(db)
    ids = [e["capsule_id"] for e in ledger.read_ledger_entries(db)]
    assert [e.value.hex() for e in store.scan_entries(0, 10)] == ids
    assert store.get_entry(bytes.fromhex(ids[-1])).seq == len(ids)
    assert store.get(ids[0]).capsule_id == ids[0]
    assert store.load_cll() == LegacyLedger(source).load_cll()
    os.replace(db / "ledger.db", source / "ledger.db")
    conn = sqlite3.connect(source / "ledger.db", isolation_level=None)
    try:
        conn.execute("DELETE FROM emit_leaves WHERE seq=(SELECT MAX(seq) FROM emit_leaves)")
        conn.execute("DELETE FROM cll_entries WHERE seq=(SELECT MAX(seq) FROM cll_entries)")
    finally:
        conn.close()
    assert [e.value.hex() for e in opened.scan_entries(0, 10)] == ids[:-1]


def test_a_record_with_originals_rebuilds_its_line(db):
    from capsule_emit.artifact.record import PRESENT, Artifact
    from capsule_emit.artifact.sqlite import SqliteArtifactStore

    capsule_id = _signed_id(db)
    lines = [leaf.raw for leaf in ledger_db.read_leaves(db)]
    key = bytes.fromhex(next(e["key_id"] for e in ledger.read_ledger_entries(db) if e["capsule_id"] == capsule_id))
    conn = sqlite3.connect(db / "ledger.db", isolation_level=None)
    try:
        store = SqliteArtifactStore(conn, "ledger", [key])
        record = store.get(capsule_id)
        conn.execute("DELETE FROM capsule_store_capsules WHERE capsule_id=?", (capsule_id,))
        record.artifacts = [Artifact(name="note", state=PRESENT, content=b"original bytes")]
        store.put(record)
        assert store.get(capsule_id).artifacts[0].content == b"original bytes"
    finally:
        conn.close()
    assert [leaf.raw for leaf in ledger_db.read_leaves(db)] == lines


def test_legacy_ledger_returns_to_the_store_when_the_database_goes(source, db):
    ids = [e["capsule_id"] for e in ledger.read_ledger_entries(source)]
    opened = LegacyLedger(source)
    assert [e.value.hex() for e in opened.scan_entries(0, 10)] == ids
    conn = sqlite3.connect(db / "ledger.db", isolation_level=None)
    try:
        conn.execute("DELETE FROM emit_leaves WHERE seq>1")
        conn.execute("DELETE FROM cll_entries WHERE seq>1")
    finally:
        conn.close()
    os.replace(db / "ledger.db", source / "ledger.db")
    assert [e.value.hex() for e in opened.scan_entries(0, 10)] == ids[:1]
    (source / "ledger.db").unlink()
    assert [e.value.hex() for e in opened.scan_entries(0, 10)] == ids


@pytest.mark.parametrize(
    ("superblock", "read_only"),
    [("ro,errors=continue", True), ("rw,errors=remount-ro", False), (None, False)],
)
def test_a_read_only_bind_mount_is_not_read_only_media(monkeypatch, tmp_path, superblock, read_only):
    device = os.makedev(8, 1)
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text("" if superblock is None else f"36 35 8:1 / /mnt ro,noatime - ext4 /dev/sda1 {superblock}\n")
    monkeypatch.setattr(ledger_db, "_MOUNTINFO", str(mountinfo))
    assert ledger_db._superblock_read_only(device) is read_only


@pytest.mark.parametrize(
    "change",
    [
        "content_bytes=x'00'",
        "retention_state='purged'",
        "retention_state='never_retained', content_bytes=NULL",
    ],
)
def test_an_artifact_that_does_not_match_its_state_is_corrupt(db, change):
    from capsule_emit.artifact.record import PRESENT, Artifact
    from capsule_emit.artifact.sqlite import SqliteArtifactStore

    capsule_id = _signed_id(db)
    key = bytes.fromhex(next(e["key_id"] for e in ledger.read_ledger_entries(db) if e["capsule_id"] == capsule_id))
    conn = sqlite3.connect(db / "ledger.db", isolation_level=None)
    try:
        store = SqliteArtifactStore(conn, "ledger", [key])
        record = store.get(capsule_id)
        conn.execute("DELETE FROM capsule_store_capsules WHERE capsule_id=?", (capsule_id,))
        record.artifacts = [Artifact(name="note", state=PRESENT, content=b"original bytes")]
        store.put(record)
        conn.execute("PRAGMA ignore_check_constraints=ON")
        conn.execute(f"UPDATE capsule_store_artifacts SET {change}")
    finally:
        conn.close()
    with pytest.raises(ledger_db.LedgerDbCorruptError, match="the artifact 'note' does not match"):
        ledger.read_ledger_entries(db)


@pytest.mark.parametrize("member", [b"signature", b"key_id"])
def test_a_record_capsule_with_its_own_envelope_member_is_corrupt(db, member):
    from capsule_emit.artifact.record import Record, storage_checksum

    capsule_id = _signed_id(db)
    ((capsule, envelope),) = _sql(db, "SELECT capsule_bytes,producer_envelope FROM capsule_store_capsules")
    changed = capsule[:-1] + b',"' + member + b'":"00"}'
    checksum = storage_checksum(Record(capsule_id, changed, envelope, []))
    _sql(db, "UPDATE capsule_store_capsules SET capsule_bytes=?, record_sha256=?", changed, checksum)
    with pytest.raises(ledger_db.LedgerDbCorruptError, match="its own signature or key_id"):
        ledger.read_ledger_entries(db)


@pytest.mark.skipif(not hasattr(os, "statvfs"), reason="no statvfs")
def test_read_only_media_is_judged_by_the_file_itself(monkeypatch, db):
    asked = []

    class ReadOnly:
        f_flag = os.ST_RDONLY

    monkeypatch.setattr(ledger_db.os, "statvfs", lambda path: asked.append(path) or ReadOnly())
    monkeypatch.setattr(ledger_db, "_superblock_read_only", lambda device: True)
    assert ledger_db._on_read_only_media(db / "ledger.db")
    assert asked == [db / "ledger.db"]
