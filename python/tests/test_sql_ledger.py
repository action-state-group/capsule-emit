# SPDX-License-Identifier: Apache-2.0
"""The ledger conformance cases of ``test-vectors/ledger/cases.json`` and the
rest of ``docs/ledger.md``, on SQLite and, when
``CAPSULE_STORAGE_TEST_MYSQL`` or ``CAPSULE_STORAGE_TEST_POSTGRES`` names a
server, MySQL or PostgreSQL."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
import traceback
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from cll.log import ContentionError
from cll.log import sqlite as log_sqlite

if not hasattr(log_sqlite.SqliteStore, "transaction"):
    pytest.fail("the ledger needs checkpointed-local-log 0.10 or later")

from capsule_emit import signing, sql_ledger
from capsule_emit.artifact.memory import MemoryArtifactStore
from capsule_emit.artifact.record import ConflictError, NotFoundError, PurgedError, Record
from capsule_emit.artifact.sqlite import SqliteArtifactStore
from capsule_emit.sql_ledger import SqlLedger

REPO = Path(__file__).resolve().parents[2]
VECTORS = json.loads((REPO / "test-vectors" / "ledger" / "cases.json").read_text())
MYSQL = os.environ.get("CAPSULE_STORAGE_TEST_MYSQL", "")
MYSQL_URL = f"mysql://root@{MYSQL}/capsule_storage_test"
POSTGRES = os.environ.get("CAPSULE_STORAGE_TEST_POSTGRES", "")
POSTGRES_URL = f"postgres://postgres@{POSTGRES}/capsule_storage_test"
SERVERS = {"mysql": (MYSQL, MYSQL_URL), "postgres": (POSTGRES, POSTGRES_URL)}
BACKENDS = ["sqlite", "mysql", "postgres"]
needs_postgres = pytest.mark.skipif(not POSTGRES, reason="set CAPSULE_STORAGE_TEST_POSTGRES for PostgreSQL tests")


def entry(label: str, body: bytes | None = None) -> Record:
    """A record of the class that carries any bytes, under SHA-256(label)."""
    digest = hashlib.sha256(label.encode()).hexdigest()
    return Record(digest, label.encode() if body is None else body, b"", record_class="entry")


class Place:
    """Where one test's ledger lives; every open is a new set of connections."""

    def __init__(self, backend: str, tmp_path: Path) -> None:
        self.backend = backend
        self.locator = str(tmp_path / "ledger") if backend == "sqlite" else SERVERS[backend][1]
        self.name = None if backend == "sqlite" else f"t{uuid.uuid4().hex}"
        self.opened: list = []
        self.signer = signing.LocalKeypairSigner(tmp_path / "key.pem")
        self.key_path = str(tmp_path / "key.pem")

    def open(self, **options) -> SqlLedger:
        ledger = SqlLedger.open(self.locator, self.name, **options)
        self.opened.append(ledger)
        return ledger

    def spawn(self, script: str, *arguments: str) -> subprocess.Popen:
        """A separate process with ``ledger`` open and ``test_sql_ledger`` helpers."""
        source = (
            "import os, signal, sys, time\n"
            f"sys.path.insert(0, {str(Path(__file__).parent)!r})\n"
            "from test_sql_ledger import SqlLedger, entry, signing\n"
            "ledger = SqlLedger.open(sys.argv[1], sys.argv[2] or None)\n"
            "arguments = sys.argv[3:]\n"
        ) + textwrap.dedent(script)
        return subprocess.Popen(
            [sys.executable, "-c", source, self.locator, self.name or "", *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )


def finish(process: subprocess.Popen, code: int = 0) -> str:
    out, err = process.communicate(timeout=120)
    assert process.returncode == code, err.decode()
    return out.decode()


@pytest.fixture(params=BACKENDS)
def place(request, tmp_path):
    if request.param in SERVERS and not SERVERS[request.param][0]:
        pytest.skip(f"set CAPSULE_STORAGE_TEST_{request.param.upper()} for these integration tests")
    value = Place(request.param, tmp_path)
    yield value
    for ledger in value.opened:
        ledger.close()


def stamps(ledger: SqlLedger) -> list:
    found = []
    for position in ledger.entries(0, 1000):
        try:
            line = json.loads(position.record.capsule)
        except ValueError:
            continue
        if isinstance(line, dict) and line.get("kind") == "checkpoint_stamp":
            found.append((position.seq, line))
    return found


def assert_absent(ledger: SqlLedger, record: Record) -> None:
    assert ledger.count() == 0
    with pytest.raises(NotFoundError):
        ledger._records.get(record.capsule_id)


def run_together(*calls):
    """Runs the calls on their own threads from a common start."""
    barrier = threading.Barrier(len(calls))
    results: list = [None] * len(calls)

    def run(index, call):
        barrier.wait()
        try:
            results[index] = call()
        except Exception as exc:  # noqa: BLE001 -- the test inspects it
            results[index] = exc

    threads = [threading.Thread(target=run, args=item) for item in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    return results


def test_every_listed_case_has_a_test():
    ids = [case["id"] for case in VECTORS["cases"]]
    assert len(ids) == len(set(ids))
    assert [i for i in ids if f"test_{i}" not in globals()] == []


# ---- the conformance cases --------------------------------------------------------


def test_injected_failure_leaves_neither(place, monkeypatch):
    ledger = place.open()
    record = entry("a")
    put_tx = ledger._records.put_tx

    def fail_after_put(tx, value):
        put_tx(tx, value)
        raise RuntimeError("injected")

    monkeypatch.setattr(ledger._records, "put_tx", fail_after_put)
    with pytest.raises(RuntimeError):
        ledger.append(record)
    monkeypatch.undo()
    assert_absent(ledger, record)


def test_killed_client_leaves_neither(place):
    ledger = place.open()
    process = place.spawn(
        """
        put_tx = ledger._records.put_tx
        def killed(tx, record):
            put_tx(tx, record)
            os.kill(os.getpid(), signal.SIGKILL)
        ledger._records.put_tx = killed
        ledger.append(entry("a"))
        """
    )
    finish(process, -signal.SIGKILL)
    assert_absent(ledger, entry("a"))
    assert ledger.append(entry("a")).inserted


def test_lost_commit_repeat_is_one_entry(place, monkeypatch):
    ledger = place.open()
    transaction = ledger._transaction
    calls = []

    def commit_then_lose(work):
        calls.append(1)
        transaction(work)
        raise ConnectionResetError("the answer to COMMIT was lost")

    monkeypatch.setattr(ledger, "_transaction", commit_then_lose)
    with pytest.raises(ConnectionResetError):
        ledger.append(entry("a"))
    assert calls == [1]
    monkeypatch.undo()
    assert ledger.append(entry("a")) == sql_ledger.Appended(1, False)
    assert ledger.count() == 1


def test_concurrent_processes_stay_dense(place):
    ledger = place.open()
    go = Path(place.key_path).parent / "go"
    script = """
        from pathlib import Path
        go = Path(arguments[1])
        go.with_name(f"ready-{arguments[0]}").touch()
        deadline = time.monotonic() + 60
        while not go.exists():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        for i in range(12):
            ledger.append(entry(f"{arguments[0]}-{i}"))
        for i in range(3):
            ledger.append(entry(f"shared-{i}"))
        """
    processes: list = []
    try:
        for worker in range(4):
            processes.append(place.spawn(script, str(worker), str(go)))
        deadline = time.monotonic() + 60
        while len(list(go.parent.glob("ready-*"))) < 4:
            assert time.monotonic() < deadline, "writers did not start"
            time.sleep(0.01)
        go.touch()
        for process in processes:
            finish(process)
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.communicate()
    positions = ledger.entries(0, 1000)
    assert ledger.count() == 4 * 12 + 3
    assert [p.seq for p in positions] == list(range(1, 52))
    wanted = {entry(f"{w}-{i}").capsule_id for w in range(4) for i in range(12)}
    wanted |= {entry(f"shared-{i}").capsule_id for i in range(3)}
    assert {p.record.capsule_id for p in positions} == wanted


def test_same_id_different_records(place):
    first, second = place.open(), place.open()
    records = [entry("a", b"one"), entry("a", b"two")]
    results = run_together(lambda: first.append(records[0]), lambda: second.append(records[1]))
    winners = [i for i, r in enumerate(results) if isinstance(r, sql_ledger.Appended)]
    assert len(winners) == 1, results
    assert isinstance(results[1 - winners[0]], ConflictError)
    assert first.count() == 1
    assert first.get(records[0].capsule_id).capsule == records[winners[0]].capsule


def test_same_id_identical_records(place):
    first, second = place.open(), place.open()
    results = run_together(lambda: first.append(entry("a")), lambda: second.append(entry("a")))
    assert sorted((r.seq, r.inserted) for r in results) == [(1, False), (1, True)]
    assert first.count() == 1


def test_reader_bound_is_complete(place):
    writer, reader = place.open(), place.open()
    for i in range(30):
        writer.append(entry(f"before-{i}"))
    stop = threading.Event()
    failures: list = []

    def write():
        i = 0
        try:
            while not stop.is_set() and i < 400:
                writer.append(entry(f"w-{i}"))
                i += 1
        except Exception as exc:  # noqa: BLE001
            failures.append(exc)

    thread = threading.Thread(target=write)
    thread.start()
    try:
        for round_ in range(5):
            bound = reader.count()
            seen: list = []
            while len(seen) < bound:
                page = reader.entries(len(seen), min(7, bound - len(seen)))
                assert page
                seen += page
                # The log grows past the bound between this page and the next.
                writer.append(entry(f"between-{round_}-{len(seen)}"))
            assert [p.seq for p in seen] == list(range(1, bound + 1))
            assert all(p.record.capsule_id == hashlib.sha256(p.record.capsule).hexdigest() for p in seen)
    finally:
        stop.set()
        thread.join(timeout=60)
    assert failures == []


def test_two_checkpointers_one_checkpoint(place, monkeypatch):
    first, second = place.open(), place.open()
    for i in range(3):
        first.append(entry(str(i)))
    barrier = threading.Barrier(2)
    for ledger in (first, second):
        build = ledger._build
        waited: list = []

        def both_build_first(*args, build=build, waited=waited):
            built = build(*args)
            if not waited:
                waited.append(1)
                barrier.wait(timeout=30)
            return built

        monkeypatch.setattr(ledger, "_build", both_build_first)
    results = run_together(
        lambda: first.publish_checkpoint(place.signer, cadence_entries=3),
        lambda: second.publish_checkpoint(place.signer, cadence_entries=3),
    )
    assert sorted(r is None for r in results) == [False, True], results
    assert len(stamps(first)) == 1
    assert first.count() == 4


def test_failed_stamp_leaves_state(place, monkeypatch):
    ledger = place.open()
    ledger.append(entry("a"))

    put_tx = ledger._records.put_tx
    stamped: list = []

    def fail_after_put(tx, record):
        put_tx(tx, record)
        stamped.append(record.capsule_id)
        raise RuntimeError("injected")

    monkeypatch.setattr(ledger._records, "put_tx", fail_after_put)
    with pytest.raises(RuntimeError):
        ledger.publish_checkpoint(place.signer, force=True)
    assert ledger.checkpoint_state().checkpoint is None
    assert ledger.checkpoint_state().size == 0
    assert ledger.count() == 1
    with pytest.raises(NotFoundError):
        ledger._records.get(stamped[0])


def test_loser_publishes_next(place, monkeypatch):
    winner, loser = place.open(), place.open()
    for i in range(2):
        winner.append(entry(str(i)))
    state = winner.checkpoint_state()
    values, _ = winner._scan(state, 0)
    checkpoint, statement, next_state = winner._build(place.signer, state, values)
    loser.append(entry("2"))
    commit = loser._commit
    calls: list = []

    def lose_first(*args):
        if not calls:
            winner._commit(state, next_state, checkpoint, statement)
        calls.append(1)
        return commit(*args)

    monkeypatch.setattr(loser, "_commit", lose_first)
    # One uncovered entry remains, below the cadence: it still gets published.
    published = loser.publish_checkpoint(place.signer, cadence_entries=3)
    assert published is not None and published.prev_size == checkpoint.mmr_size
    assert len(calls) == 2
    assert len(stamps(loser)) == 2
    assert loser.checkpoint_state().checkpoint.indexed_seq >= 3


def test_short_lived_writers_cross_cadence(place):
    ledger = place.open()
    for i in range(5):
        finish(
            place.spawn(
                """
                ledger.append(entry(arguments[0]))
                ledger.publish_checkpoint(signing.LocalKeypairSigner(arguments[1]), cadence_entries=5)
                """,
                str(i),
                place.key_path,
            )
        )
        assert len(stamps(ledger)) == (1 if i == 4 else 0)


def test_idle_ledger_publishes_none(place):
    ledger = place.open()
    assert ledger.publish_checkpoint(place.signer, force=True) is None
    ledger.append(entry("a"))
    assert ledger.publish_checkpoint(place.signer, cadence_entries=1) is not None
    time.sleep(0.05)
    assert ledger.publish_checkpoint(place.signer, cadence_entries=1, cadence_seconds=0.01) is None
    assert ledger.publish_checkpoint(place.signer, force=True) is None
    assert ledger.count() == 2


@pytest.mark.skipif(not MYSQL, reason="set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
def test_deadlock_is_retried(tmp_path, monkeypatch):
    import pymysql
    from cll.log.mysql import connect_args

    place = Place("mysql", tmp_path)
    ledger = place.open()
    record = entry("a")
    other = pymysql.connect(**connect_args(MYSQL_URL), autocommit=True)
    insert = (
        "INSERT INTO capsule_store_capsules (namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256)"
        " VALUES(%s,%s,%s,%s,%s)"
    )
    attempts: list = []
    holding = threading.Event()
    transaction = ledger._transaction

    def counted(work):
        attempts.append(1)
        return transaction(work)

    put_tx = ledger._records.put_tx

    def announce(tx, value):
        holding.set()
        put_tx(tx, value)

    monkeypatch.setattr(ledger, "_transaction", counted)
    monkeypatch.setattr(ledger._records, "put_tx", announce)
    try:
        with other.cursor() as cursor:
            cursor.execute("START TRANSACTION")
            # The heavier transaction survives InnoDB's choice of victim.
            for i in range(50):
                cursor.execute(insert, (f"filler-{place.name[:20]}", entry(str(i)).capsule_id, b"x", b"", "0" * 64))
            cursor.execute(insert, (place.name, record.capsule_id, b"x", b"", "0" * 64))
            result: list = []
            thread = threading.Thread(target=lambda: result.append(ledger.append(record)))
            thread.start()
            assert holding.wait(30)
            time.sleep(0.5)  # the ledger now holds the log lock and waits for the row
            cursor.execute("SELECT state FROM cll_meta WHERE log_id=%s FOR UPDATE", (place.name,))
            cursor.execute("ROLLBACK")
        thread.join(timeout=60)
        assert result == [sql_ledger.Appended(1, True)]
        assert len(attempts) == 2

        def always_deadlocked(tx, value):
            raise pymysql.err.OperationalError(1213, "Deadlock found")

        attempts.clear()
        monkeypatch.setattr(ledger._records, "put_tx", always_deadlocked)
        with pytest.raises(sql_ledger.ContendedError):
            ledger.append(entry("b"))
        assert len(attempts) == sql_ledger.MAX_RETRIES + 1
        assert ledger.count() == 1
    finally:
        other.close()
        ledger.close()


def test_unshareable_pair_is_refused(place, tmp_path):
    ledger = place.open()
    log, records, connection = ledger._log, ledger._records, ledger._records_connection
    options = {"checkpoint_log_id": "x", "identity": ledger._identity_of}

    def compose(log=log, records=records, connection=connection, name=ledger.name):
        SqlLedger._compose(name, log, records, records_connection=connection, **options)

    with pytest.raises(sql_ledger.RefusedError, match="log has no transaction"):
        compose(log=object())
    with pytest.raises(sql_ledger.RefusedError, match="store has no transaction"):
        compose(records=MemoryArtifactStore(ledger.name, [b"k" * 32]))
    with pytest.raises(sql_ledger.RefusedError, match="namespace"):
        compose(name="other")
    elsewhere = sqlite3.connect(tmp_path / "elsewhere.db", isolation_level=None)
    other_store = SqliteArtifactStore(elsewhere, ledger.name, any_signer=True)
    other_store.init()
    with pytest.raises(sql_ledger.RefusedError, match="different databases|share a transaction"):
        SqlLedger._compose(
            ledger.name,
            log,
            other_store,
            records_connection=elsewhere,
            checkpoint_log_id="x",
            identity=sql_ledger._sqlite_identity,
        )
    elsewhere.close()
    with pytest.raises(TypeError):
        SqlLedger()


# ---- the rest of the contract -------------------------------------------------------


def test_append_vector(place):
    vector = VECTORS["append_vector"]
    ledger = place.open()
    for label in vector["labels"]:
        ledger.append(entry(label))
    checkpoint = ledger.publish_checkpoint(place.signer, force=True)
    assert (checkpoint.mmr_size, checkpoint.root) == (vector["mmr_size"], vector["root"])
    ((seq, line),) = stamps(ledger)
    assert seq == len(vector["labels"]) + 1
    assert sql_ledger._is_bookkeeping(ledger.entries(seq - 1, 1)[0].record)
    assert line["checkpoint"]["root"] == vector["root"]


def test_second_checkpoint_chains_after_reopen(place):
    first = place.open()
    first.append(entry("a"))
    one = first.publish_checkpoint(place.signer, force=True)
    again = place.open(create=False)
    again.append(entry("b"))
    two = again.publish_checkpoint(place.signer, force=True)
    assert (two.prev_size, two.prev_root) == (one.mmr_size, one.root)


def test_age_alone_makes_a_checkpoint_due(place):
    ledger = place.open()
    ledger.append(entry("a"))
    assert ledger.publish_checkpoint(place.signer, cadence_entries=100, cadence_seconds=60) is None
    time.sleep(0.1)
    assert ledger.publish_checkpoint(place.signer, cadence_entries=100, cadence_seconds=0.05) is not None


def test_opaque_and_forged_bookkeeping_still_count(place):
    ledger = place.open()
    ledger.append(entry("binary", b"\xff\x00"))
    ledger.append(entry("scalar", b"3"))
    ledger.append(entry("forged", json.dumps({"kind": "checkpoint_stamp", "checkpoint": {}}).encode()))
    ledger.append(entry("backfill", json.dumps({"kind": "checkpoint_witness_backfill"}).encode()))
    assert ledger.publish_checkpoint(place.signer, cadence_entries=4) is not None


def test_another_key_does_not_publish(place, tmp_path):
    ledger = place.open()
    ledger.append(entry("a"))
    ledger.publish_checkpoint(place.signer, force=True)
    ledger.append(entry("b"))
    with pytest.raises(sql_ledger.CheckpointKeyError):
        ledger.publish_checkpoint(signing.LocalKeypairSigner(tmp_path / "other.pem"), force=True)
    assert len(stamps(ledger)) == 1


def test_a_record_no_entry_names_is_not_in_the_ledger(place):
    ledger = place.open()
    record = entry("a")
    ledger._records.put(record)
    with pytest.raises(NotFoundError):
        ledger.get(record.capsule_id)
    assert ledger.count() == 0


def test_an_entry_without_its_record_is_corrupt(place):
    ledger = place.open()
    value = bytes.fromhex(entry("a").capsule_id)
    with ledger._log.transaction() as transaction:
        transaction.append(sql_ledger.AppendInput(value, sql_ledger._now()))
    with pytest.raises(sql_ledger.CorruptLedgerError):
        ledger.entries(0, 10)
    with pytest.raises(sql_ledger.CorruptLedgerError):
        ledger.get(value.hex())


def test_an_aborted_transaction_gives_up_at_the_bound(place, monkeypatch):
    ledger = place.open()
    calls: list = []

    def busy(tx, record):
        calls.append(1)
        raise ContentionError("busy")

    monkeypatch.setattr(ledger._records, "put_tx", busy)
    with pytest.raises(sql_ledger.ContendedError):
        ledger.append(entry("a"))
    assert len(calls) == sql_ledger.MAX_RETRIES + 1
    assert ledger.count() == 0


def test_a_log_that_moved_database_is_refused(place, monkeypatch):
    if place.backend == "postgres":
        pytest.skip("the log and the store use one connection")
    ledger = place.open()
    monkeypatch.setattr(ledger, "_identity_of", lambda connection: ("elsewhere",))
    with pytest.raises(sql_ledger.RefusedError):
        ledger.append(entry("a"))
    monkeypatch.undo()
    assert ledger.count() == 0


def test_a_backlog_over_one_scan_page(tmp_path):
    place = Place("sqlite", tmp_path)
    with place.open() as ledger:
        for i in range(1005):
            ledger.append(entry(str(i)))
        ledger.publish_checkpoint(place.signer, force=True)
        assert ledger.checkpoint_state().checkpoint.indexed_seq == 1005


def test_a_moved_directory_starts_a_new_chain(tmp_path):
    signer = signing.LocalKeypairSigner(tmp_path / "key.pem")
    with SqlLedger.open(tmp_path / "before") as ledger:
        ledger.append(entry("a"))
        one = ledger.publish_checkpoint(signer, force=True)
    (tmp_path / "before").rename(tmp_path / "after")
    with SqlLedger.open(tmp_path / "after") as ledger:
        assert ledger.name == "seal"
        ledger.append(entry("b"))
        two = ledger.publish_checkpoint(signer, force=True)
    assert two.log_id != one.log_id
    assert (two.prev_size, two.prev_root) == (0, "")


@pytest.mark.parametrize(
    ("locator", "name"),
    [
        ("redis://localhost/db", "a"),
        ("postgres://localhost/db", None),
        ("postgresql://localhost/db", "Upper"),
        ("mysql://localhost/db", None),
        ("mysql://localhost/db", "Upper"),
        ("mysql://localhost/db", "a" * 65),
        ("directory", "named"),
    ],
)
def test_refused_locations_and_names(tmp_path, locator, name):
    with pytest.raises(sql_ledger.RefusedError):
        SqlLedger.open(locator if "://" in locator else tmp_path / locator, name)


@pytest.mark.parametrize("old", ["ledger.jsonl", "manifest.json"])
def test_an_older_ledger_directory_is_not_written_to(tmp_path, old):
    (tmp_path / old).write_text("{}")
    with pytest.raises(sql_ledger.RefusedError):
        SqlLedger.open(tmp_path)
    assert not (tmp_path / "ledger.db").exists()


def test_opening_without_create_writes_nothing(tmp_path):
    with pytest.raises(sql_ledger.OpenError):
        SqlLedger.open(tmp_path / "absent", create=False)
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize(
    "url",
    [
        "mysql://user:hunter2secret@127.0.0.1:1/db",
        "mysql://user:hunter2secret@127.0.0.1:notaport/db",
        "mysql://user:hunter2secret@host：1/db",  # a fullwidth colon: urlsplit quotes it
    ],
)
def test_an_open_error_never_carries_the_url(url):
    pytest.importorskip("pymysql")
    try:
        SqlLedger.open(url, "a")
    except sql_ledger.OpenError:
        assert "hunter2secret" not in traceback.format_exc()
    else:
        pytest.fail("opened")


@pytest.mark.parametrize(
    "url",
    [
        "postgres://user:hunter2secret@127.0.0.1:1/db",
        "postgresql://user:hunter2secret@127.0.0.1:notaport/db",
        "postgres://user:hunter2secret@127.0.0.1/db?nosuchoption=1",
    ],
)
def test_a_postgres_open_error_never_carries_the_url(url):
    pytest.importorskip("psycopg")
    with pytest.raises(sql_ledger.OpenError) as failed:
        SqlLedger.open(url, "a")
    assert "hunter2secret" not in "".join(traceback.format_exception(type(failed.value), failed.value, failed.tb))


@pytest.mark.skipif(not MYSQL, reason="set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
def test_a_table_that_would_not_roll_back_is_refused(tmp_path):
    import pymysql
    from cll.log.mysql import connect_args

    database = f"engine_{uuid.uuid4().hex[:12]}"
    admin = pymysql.connect(**connect_args(MYSQL_URL), autocommit=True)
    try:
        with admin.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE {database}")
            cursor.execute(f"CREATE TABLE {database}.capsule_store_index (x INT) ENGINE=MyISAM")
        with pytest.raises(sql_ledger.RefusedError, match="not InnoDB"):
            SqlLedger.open(f"mysql://root@{MYSQL}/{database}", "a")
    finally:
        with admin.cursor() as cursor:
            cursor.execute(f"DROP DATABASE IF EXISTS {database}")
        admin.close()


def test_a_checkpoint_that_overstates_its_coverage_is_corrupt(place, monkeypatch):
    ledger = place.open()
    ledger.append(entry("a"))
    ledger.publish_checkpoint(place.signer, force=True)
    state = ledger.checkpoint_state()
    forged = dataclasses.replace(state, checkpoint=dataclasses.replace(state.checkpoint, indexed_seq=2))
    monkeypatch.setattr(ledger._log, "load_cll", lambda: forged)
    with pytest.raises(sql_ledger.CorruptLedgerError):
        ledger.publish_checkpoint(place.signer, force=True)


def test_a_key_rotated_while_signing_publishes_nothing(place, monkeypatch):
    ledger = place.open()
    ledger.append(entry("a"))
    sign_statement = place.signer.sign_cose_statement

    def rotate_first(*args, **kwargs):
        place.signer.rotate()
        return sign_statement(*args, **kwargs)

    monkeypatch.setattr(place.signer, "sign_cose_statement", rotate_first)
    with pytest.raises(sql_ledger.CheckpointKeyError):
        ledger.publish_checkpoint(place.signer, force=True)
    assert ledger.count() == 1
    assert ledger.checkpoint_state().checkpoint is None


def test_a_key_rotated_before_signing_does_not_follow_another_key(place, monkeypatch):
    ledger = place.open()
    ledger.append(entry("a"))
    ledger.publish_checkpoint(place.signer, force=True)
    ledger.append(entry("b"))
    adapter = sql_ledger.witness._PersistedCheckpointSigner

    def rotate_first(signer):
        signer.rotate()
        return adapter(signer)

    monkeypatch.setattr(sql_ledger.witness, "_PersistedCheckpointSigner", rotate_first)
    with pytest.raises(sql_ledger.CheckpointKeyError):
        ledger.publish_checkpoint(place.signer, force=True)
    assert len(stamps(ledger)) == 1


def test_a_signer_with_only_the_published_members(place):
    inner = place.signer

    class Strict:
        key_id = inner.key_id

        def sign(self, payload):
            return inner.sign(payload)

        def sign_cose_statement(self, payload, *, content_type, issuer, subject):
            return inner.sign_cose_statement(payload, content_type=content_type, issuer=issuer, subject=subject)

    ledger = place.open()
    ledger.append(entry("a"))
    assert ledger.publish_checkpoint(Strict(), force=True) is not None


def backfill(witness_record: dict) -> Record:
    body = {"checkpoint_entry_digest": "a" * 64, "witness": witness_record}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    line = {"kind": "checkpoint_witness_backfill", "v": 1, "capsule_id": digest, **body}
    return Record(digest, json.dumps(line).encode(), b"", record_class="entry")


def test_only_a_well_formed_backfill_is_bookkeeping():
    witnessed = {"ts_url": "u", "entry_hash": "h", "receipt_b64": "r", "leaf_index": 1, "tree_size": 2}
    assert sql_ledger._is_bookkeeping(backfill(witnessed))
    assert not sql_ledger._is_bookkeeping(backfill({**witnessed, "leaf_index": 1.5}))
    assert not sql_ledger._is_bookkeeping(backfill({**witnessed, "extra": None}))
    assert not sql_ledger._is_bookkeeping(backfill({}))
    assert not sql_ledger._is_bookkeeping(backfill({**witnessed, "leaf_index": "1"}))
    assert not sql_ledger._is_bookkeeping(backfill({**witnessed, "tree_size": True}))
    assert not sql_ledger._is_bookkeeping(backfill({**witnessed, "ts_url": True}))


def test_the_oldest_uncovered_entry_sets_the_age(place):
    ledger = place.open()
    for label, age in (("recent", 0), ("old", 3600)):
        record = entry(label)
        with ledger._log.transaction() as transaction:
            at = sql_ledger._now() - timedelta(seconds=age)
            transaction.append(sql_ledger.AppendInput(bytes.fromhex(record.capsule_id), at))
            ledger._records.put_tx(transaction.connection, record)
    assert ledger.publish_checkpoint(place.signer, cadence_entries=100, cadence_seconds=60) is not None


def test_opening_takes_no_write_lock(place):
    writer = place.open()
    with writer._log.transaction():
        started = time.monotonic()
        reader = place.open(create=False)
        assert reader.count() == 0
        assert time.monotonic() - started < 3


def test_a_closed_ledger_does_not_reconnect(place):
    ledger = place.open()
    ledger.close()
    ledger.close()
    with pytest.raises(sql_ledger.SqlLedgerError):
        ledger.entries(0, 1)


def test_reads_check_the_database_a_server_log_is_on(place, monkeypatch):
    if place.backend != "mysql":
        pytest.skip("only MySQL reads the two components on two connections")
    ledger = place.open()
    ledger.append(entry("a"))
    log_connection = ledger._log_connection()
    identity = ledger._identity_of
    monkeypatch.setattr(
        ledger, "_identity_of", lambda c: ("elsewhere",) if c is log_connection else identity(c)
    )
    reads = (
        lambda: ledger.entries(0, 1),
        lambda: ledger.get(entry("a").capsule_id),
        ledger.count,
        ledger.checkpoint_state,
    )
    for read in reads:
        with pytest.raises(sql_ledger.RefusedError):
            read()


def test_appending_a_purged_record_again(place):
    from test_artifact_store import record as vector_record

    ledger = place.open()
    record = vector_record("basic")
    ledger.append(record)
    ledger._records.purge(record.capsule_id)
    with pytest.raises(PurgedError):
        ledger.append(record)
    assert ledger.count() == 1


def test_an_older_ledger_beside_a_ledger_is_refused(tmp_path):
    SqlLedger.open(tmp_path).close()
    (tmp_path / "ledger.jsonl").write_text("{}")
    with pytest.raises(sql_ledger.RefusedError):
        SqlLedger.open(tmp_path)


@pytest.mark.parametrize(
    "url",
    [" mysql://u:hunter2secret@h/db", "mysql:u:hunter2secret@h/db", "postgres:u:hunter2secret@h/db"],
)
def test_a_mistyped_url_is_not_a_directory(tmp_path, monkeypatch, url):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(sql_ledger.RefusedError) as refused:
        SqlLedger.open(url)
    assert "hunter2secret" not in str(refused.value)
    assert list(tmp_path.iterdir()) == []


def test_each_page_of_the_checkpoint_scan_is_checked(place, monkeypatch):
    if place.backend != "mysql":
        pytest.skip("only MySQL reads the two components on two connections")
    ledger = place.open()
    for label in ("a", "b"):
        ledger.append(entry(label))
    monkeypatch.setattr(sql_ledger, "MAX_SCAN_LIMIT", 1)
    log_connection = ledger._log_connection()
    identity = ledger._identity_of
    log_reads: list = []

    def moves_before_the_second_page(connection):
        if connection is log_connection:
            log_reads.append(1)
            if len(log_reads) == 3:  # the count, then the first page
                return ("elsewhere",)
        return identity(connection)

    get = ledger._records.get
    fetched: list = []
    monkeypatch.setattr(ledger, "_identity_of", moves_before_the_second_page)
    monkeypatch.setattr(ledger._records, "get", lambda i: fetched.append(i) or get(i))
    with pytest.raises(sql_ledger.RefusedError):
        ledger._scan(sql_ledger.CllState(), 0)
    assert fetched == [entry("a").capsule_id]


def test_a_failed_log_read_keeps_its_error(place, monkeypatch):
    ledger = place.open()

    def lost():
        raise ConnectionResetError("lost during the read")

    monkeypatch.setattr(ledger._log, "entry_count", lost)
    monkeypatch.setattr(ledger, "_identity_of", lambda connection: pytest.fail("queried a lost connection"))
    with pytest.raises(ConnectionResetError):
        ledger.count()


def test_reopening_a_ledger_does_not_replay_the_log(place, monkeypatch):
    from cll.log import sqlite as log_sqlite

    with place.open() as ledger:
        ledger.append(entry("a"))
    monkeypatch.setattr(log_sqlite.sql, "validate_entries", lambda *a: pytest.fail("the log was replayed"))
    with place.open() as ledger:
        assert ledger.count() == 1


# ---- PostgreSQL ----------------------------------------------------------------


def server_aborts(tx) -> None:
    """A serialization failure the server raises inside the open transaction."""
    tx.execute("DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '40001'; END $$")


@needs_postgres
def test_serialization_failure_is_retried(tmp_path, monkeypatch):
    ledger = Place("postgres", tmp_path).open()
    signer = signing.LocalKeypairSigner(tmp_path / "key.pem")
    put_tx = ledger._records.put_tx
    attempts: list = []

    def failing(times):
        attempts.clear()

        def put(tx, record):
            put_tx(tx, record)
            attempts.append(record.capsule_id)
            if len(attempts) <= times:
                server_aborts(tx)

        monkeypatch.setattr(ledger._records, "put_tx", put)

    with ledger:
        failing(1)
        assert ledger.append(entry("a")) == sql_ledger.Appended(1, True)
        assert len(attempts) == 2

        failing(100)
        with pytest.raises(sql_ledger.ContendedError):
            ledger.append(entry("b"))
        assert len(attempts) == sql_ledger.MAX_RETRIES + 1
        assert ledger.count() == 1
        with pytest.raises(NotFoundError):
            ledger._records.get(entry("b").capsule_id)

        failing(100)
        with pytest.raises(sql_ledger.ContendedError):
            ledger.publish_checkpoint(signer, force=True)
        assert len(attempts) == sql_ledger.MAX_RETRIES + 1
        assert ledger.checkpoint_state().checkpoint is None
        assert ledger.count() == 1
        for stamp in attempts:
            with pytest.raises(NotFoundError):
                ledger._records.get(stamp)

        failing(1)
        assert ledger.publish_checkpoint(signer, force=True) is not None
        assert len(attempts) == 2
        assert len(stamps(ledger)) == 1


@pytest.fixture
def database():
    """An empty database of the test server, dropped afterwards."""
    if not POSTGRES:
        pytest.skip("set CAPSULE_STORAGE_TEST_POSTGRES for PostgreSQL tests")
    import psycopg

    name = f"ledger_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(POSTGRES_URL, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {name}")
        try:
            yield f"postgres://postgres@{POSTGRES}/{name}"
        finally:
            admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
            admin.execute(f"DROP ROLE IF EXISTS {name}")


def sql(url: str, *statements: str) -> None:
    import psycopg

    with psycopg.connect(url, autocommit=True) as connection:
        for statement in statements:
            connection.execute(statement)


def test_first_opens_at_once_on_an_empty_database(database):
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(Path(__file__).parent)!r})\n"
        "from test_sql_ledger import SqlLedger, entry\n"
        "with SqlLedger.open(sys.argv[1], sys.argv[2]) as ledger:\n"
        "    ledger.append(entry('a'))\n"
    )
    processes = [
        subprocess.Popen([sys.executable, "-c", script, database, f"l{i}"], stderr=subprocess.PIPE, stdout=subprocess.PIPE)
        for i in range(6)
    ]
    for process in processes:
        finish(process)
    for i in range(6):
        with SqlLedger.open(database, f"l{i}", create=False) as ledger:
            assert ledger.count() == 1


def test_a_reopen_neither_replays_the_log_nor_creates(database, monkeypatch):
    from cll.log import postgres as log_postgres

    with SqlLedger.open(database, "a") as ledger:
        ledger.append(entry("a"))
    monkeypatch.setattr(log_postgres, "init", lambda *args: pytest.fail("init replays the log"))
    with SqlLedger.open(database, "a") as ledger:
        assert ledger.count() == 1


def test_a_role_that_only_reads_and_writes(database):
    role = database.rsplit("/", 1)[1]
    with SqlLedger.open(database, "a"):
        pass
    sql(
        database,
        f"CREATE ROLE {role} LOGIN",
        f"GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {role}",
    )
    try:
        with SqlLedger.open(database.replace("//postgres@", f"//{role}@"), "a") as ledger:
            ledger.append(entry("a"))
            assert ledger.get(entry("a").capsule_id).capsule == b"a"
    finally:
        sql(database, f"DROP OWNED BY {role}")


def test_opening_without_create_needs_both_components(database):
    from cll.log import postgres as log_postgres

    with pytest.raises(sql_ledger.OpenError):
        SqlLedger.open(database, "a", create=False)
    log_postgres.init(database, "a")
    with pytest.raises(sql_ledger.OpenError, match="no artifact store"):
        SqlLedger.open(database, "a", create=False)
    import psycopg

    with psycopg.connect(database) as connection:
        assert connection.execute("SELECT to_regclass('capsule_store_capsules')").fetchone()[0] is None


def test_a_table_made_unlogged_after_opening_is_not_written(database):
    with SqlLedger.open(database, "a") as ledger:
        sql(database, "ALTER TABLE capsule_store_artifacts SET UNLOGGED")
        with pytest.raises(sql_ledger.RefusedError):
            ledger.append(entry("a"))


def test_an_unlogged_table_is_refused(database):
    with SqlLedger.open(database, "a"):
        pass
    sql(database, "ALTER TABLE capsule_store_artifacts SET UNLOGGED")
    with pytest.raises(sql_ledger.RefusedError, match="logged"):
        SqlLedger.open(database, "a")


def test_a_write_holds_the_tables_it_checked(database, monkeypatch):
    import psycopg

    with SqlLedger.open(database, "a") as ledger:
        put_tx = ledger._records.put_tx

        def alter_meanwhile(tx, record):
            put_tx(tx, record)
            with psycopg.connect(database, autocommit=True, options="-c lock_timeout=200ms") as other:
                with pytest.raises(psycopg.errors.LockNotAvailable):
                    other.execute("ALTER TABLE capsule_store_artifacts SET UNLOGGED")

        monkeypatch.setattr(ledger._records, "put_tx", alter_meanwhile)
        assert ledger.append(entry("a")).inserted


def test_a_dropped_connection_is_replaced(database):
    with SqlLedger.open(database, "a") as ledger:
        ledger.append(entry("a"))
        sql(
            database,
            "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity"
            " WHERE datname=current_database() AND pid<>pg_backend_pid()",
        )
        assert ledger.append(entry("b")).inserted
        assert [p.record.capsule for p in ledger.entries(0, 10)] == [b"a", b"b"]
        assert ledger._records._conn is ledger._log._connection
