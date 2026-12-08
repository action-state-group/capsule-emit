# SPDX-License-Identifier: Apache-2.0
"""Artifact store: the shared conformance suite on every backend, the
cross-language codec and checksum goldens, and Python-specific behavior.

MySQL tests opt in through ``CAPSULE_STORAGE_TEST_MYSQL`` (host:port of a
disposable MySQL 8.4 with database ``capsule_storage_test`` and passwordless
``root``), and accept only ``127.0.0.1``. PostgreSQL tests opt in the same
way through ``CAPSULE_STORAGE_TEST_POSTGRES`` (database
``capsule_storage_test``, user ``postgres`` without a password).
"""

from __future__ import annotations

import base64
import os
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cbor2
import pytest
from agent_action_capsule.producer_envelope import verify_producer_envelope

from capsule_emit.artifact import (
    CAPSULE,
    ENTRY,
    MAX_RECORD_BYTES_CEILING,
    PRESENT,
    PURGED,
    UNSIGNED_CAPSULE,
    Artifact,
    CorruptError,
    InvalidError,
    NotFoundError,
    PurgedError,
    Record,
    Store,
    TxStore,
    UnsupportedError,
    UntrustedSignerError,
    conformance,
    storage_checksum,
)
from capsule_emit.artifact import index as index_module
from capsule_emit.artifact.jsonl import JsonlArtifactStore, decode_record, encode_record
from capsule_emit.artifact.memory import MemoryArtifactStore
from capsule_emit.artifact.mysql import SCHEMA as MYSQL_SCHEMA
from capsule_emit.artifact.mysql import MysqlArtifactStore
from capsule_emit.artifact.postgres import SCHEMA as POSTGRES_SCHEMA
from capsule_emit.artifact.postgres import PostgresArtifactStore
from capsule_emit.artifact.record import _verify_content, copy_record, prepare, verify
from capsule_emit.artifact.sqlite import SCHEMA as SQLITE_SCHEMA
from capsule_emit.artifact.sqlite import SqliteArtifactStore
from capsule_emit.legacy_ledger import LegacyLedger

REPO = Path(__file__).resolve().parents[2]
VECTORS = conformance.load_vectors()
TRUSTED = bytes.fromhex(VECTORS["keys"]["trusted"])
MYSQL = os.environ.get("CAPSULE_STORAGE_TEST_MYSQL", "")
POSTGRES = os.environ.get("CAPSULE_STORAGE_TEST_POSTGRES", "")
CONFORMANCE_NAMESPACES = ("conformance", "alpha", "beta")
INDEX_TABLES = ("capsule_store_index", "capsule_store_index_records", "capsule_store_index_paths")


def record(name):
    return conformance._record(VECTORS, name)


def sqlite_connection(tmp_path_factory):
    connection = sqlite3.connect(tmp_path_factory.mktemp("sqlite") / "artifacts.db")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA busy_timeout=5000")
    return connection


def mysql_connection():
    import pymysql

    host, _, port = MYSQL.partition(":")
    assert host == "127.0.0.1", "MySQL tests accept only a local disposable server"
    return pymysql.connect(host=host, port=int(port or 3306), user="root", database="capsule_storage_test")


def mysql_backing():
    connection = mysql_connection()
    MysqlArtifactStore(connection, "conformance", [TRUSTED]).init()
    with connection.cursor() as cursor:
        for table in INDEX_TABLES + ("capsule_store_artifacts", "capsule_store_capsules"):
            cursor.execute(f"DELETE FROM {table} WHERE namespace IN (%s,%s,%s)", CONFORMANCE_NAMESPACES)
    connection.commit()
    return connection


def postgres_connection(**options):
    import psycopg

    host, _, port = POSTGRES.partition(":")
    assert host == "127.0.0.1", "PostgreSQL tests accept only a local disposable server"
    return psycopg.connect(
        host=host, port=int(port or 5432), user="postgres", dbname="capsule_storage_test", **options
    )


def postgres_backing():
    connection = postgres_connection()
    PostgresArtifactStore(connection, "conformance", [TRUSTED]).init()
    with connection.cursor() as cursor:
        for table in INDEX_TABLES + ("capsule_store_artifacts", "capsule_store_capsules"):
            cursor.execute(f"DELETE FROM {table} WHERE namespace = ANY(%s)", (list(CONFORMANCE_NAMESPACES),))
    connection.commit()
    return connection


def need(backend):
    """Skips a backend whose disposable server is not configured."""
    if backend == "mysql" and not MYSQL:
        pytest.skip("set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
    if backend == "postgres" and not POSTGRES:
        pytest.skip("set CAPSULE_STORAGE_TEST_POSTGRES for PostgreSQL integration tests")


def harnesses(tmp_path_factory):
    yield "memory", conformance.Harness(
        new_backing=lambda: None,
        open=lambda _b, ns, keys, **o: MemoryArtifactStore(ns, keys, **o),
        record_classes=True,
    )
    yield "jsonl", conformance.Harness(
        new_backing=lambda: tmp_path_factory.mktemp("jsonl") / "artifacts.jsonl",
        open=lambda path, ns, keys, **o: JsonlArtifactStore(path, ns, keys, **o),
        durable=True,
        record_classes=True,
    )
    yield "sqlite", conformance.Harness(
        new_backing=lambda: sqlite_connection(tmp_path_factory),
        open=lambda conn, ns, keys, **o: SqliteArtifactStore(conn, ns, keys, **o),
        record_classes=True,
        durable=True,
        shared_backing=True,
        durable_index=True,
        close=lambda conn: conn.close(),
    )
    yield "mysql", conformance.Harness(
        new_backing=mysql_backing,
        open=lambda conn, ns, keys, **o: MysqlArtifactStore(conn, ns, keys, **o),
        record_classes=True,
        durable=True,
        shared_backing=True,
        durable_index=True,
        close=lambda conn: conn.close(),
    )
    yield "postgres", conformance.Harness(
        new_backing=postgres_backing,
        open=lambda conn, ns, keys, **o: PostgresArtifactStore(conn, ns, keys, **o),
        record_classes=True,
        durable=True,
        shared_backing=True,
        durable_index=True,
        close=lambda conn: conn.close(),
    )


def _conformance_params():
    names = [t.name for t in conformance.tests(conformance.Harness(lambda: None, lambda *a: None), VECTORS)]
    return [(backend, name) for backend in ("memory", "jsonl", "sqlite", "mysql", "postgres") for name in names]


@pytest.mark.parametrize(("backend", "name"), _conformance_params())
def test_conformance(backend, name, tmp_path_factory):
    need(backend)
    harness = dict(harnesses(tmp_path_factory))[backend]
    test = next(t for t in conformance.tests(harness, VECTORS) if t.name == name)
    if test.skip:
        pytest.skip(test.skip)
    test.run()


def test_run_reports_every_outcome():
    outcomes = conformance.run(
        conformance.Harness(new_backing=lambda: None, open=lambda _b, ns, keys: MemoryArtifactStore(ns, keys))
    )
    assert {o.status for o in outcomes} == {"pass", "skip"}
    broken = conformance.run(conformance.Harness(new_backing=lambda: None, open=lambda *_: BrokenStore()))
    assert any(o.status == "fail" for o in broken)


class BrokenStore(MemoryArtifactStore):
    """Accepts any configuration and never stores anything."""

    def __init__(self):
        super().__init__("conformance", [TRUSTED])

    def put(self, record):
        return None


# ---- Codec, checksum and DDL goldens shared with Go and TypeScript ---------


def test_vectors_copy_is_byte_identical():
    bundled = Path(conformance.__file__).with_name("conformance_vectors.json").read_bytes()
    assert bundled == (REPO / "test-vectors" / "artifact-store" / "vectors.json").read_bytes()


@pytest.mark.parametrize("vector", VECTORS["checksums"], ids=lambda v: v["record"])
def test_storage_checksum_goldens(vector):
    assert storage_checksum(record(vector["record"])) == vector["storage_checksum"]


def test_storage_checksum_pins_the_go_and_ts_goldens():
    assert storage_checksum(record("synthetic.stored")) == (
        "ac78a7aa2b9206e55c1932931afa35f3f5bee9ec836724e925c8e5256cf1ddb9"
    )
    assert storage_checksum(record("synthetic.empty")) == (
        "33be5d36fbe3fcd89e5ec0a3ac5feb0ea764fa08053c34d0978c99fc2dfb71f4"
    )


@pytest.mark.parametrize("vector", VECTORS["lines"], ids=lambda v: v["record"])
def test_jsonl_line_goldens(vector):
    assert encode_record(record(vector["record"])) == vector["line"]
    assert conformance.diff(record(vector["record"]), decode_record(vector["line"])) == ""


@pytest.mark.parametrize(
    ("module", "backend"),
    [(SqliteArtifactStore, "sqlite"), (MysqlArtifactStore, "mysql"), (PostgresArtifactStore, "postgres")],
)
def test_ddl_matches_go_and_typescript(module, backend):
    import importlib

    schema = importlib.import_module(module.__module__).SCHEMA
    go_schema = (REPO / "go" / "artifact" / backend / "schema.sql").read_text(encoding="utf-8")
    assert schema.split() == go_schema.split()


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        "null",
        "[]",
        '{"capsule_id":"a","capsule":"e30=","producer_envelope":"AA==","artifacts":{}}',
        '{"capsule_id":"a","capsule":"e30=","producer_envelope":"AA==","artifacts":[null]}',
        '{"capsule_id":"a","capsule":"e30=","producer_envelope":"AA==","artifacts":[{"name":"x"}]}',
        '{"capsule_id":"a","capsule":"!!","producer_envelope":"AA==","artifacts":[]}',
        '{"capsule_id":"a","capsule":"e30=","producer_envelope":1,"artifacts":[]}',
    ],
)
def test_decode_rejects_malformed_lines(line):
    with pytest.raises(CorruptError):
        decode_record(line)


# ---- Packaging -------------------------------------------------------------


def test_importing_the_package_loads_no_database_driver():
    code = (
        "import sys, capsule_emit, capsule_emit.artifact, capsule_emit.artifact.mysql, "
        "capsule_emit.artifact.postgres, "
        "capsule_emit.artifact.jsonl, capsule_emit.artifact.memory, capsule_emit.artifact.conformance\n"
        "assert 'pymysql' not in sys.modules and 'MySQLdb' not in sys.modules and 'psycopg' not in sys.modules, sorted(sys.modules)"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_protocols():
    memory = MemoryArtifactStore("ns", [TRUSTED])
    assert isinstance(memory, Store) and not isinstance(memory, TxStore)
    assert isinstance(SqliteArtifactStore(sqlite3.connect(":memory:"), "ns", [TRUSTED]), TxStore)


# ---- Backend-specific behavior ---------------------------------------------


def stored_jsonl(tmp_path):
    path = tmp_path / "artifacts.jsonl"
    store = JsonlArtifactStore(path, "ns", [TRUSTED])
    store.init()
    store.put(record("basic"))
    return store, path


def test_jsonl_put_requires_init(tmp_path):
    store = JsonlArtifactStore(tmp_path / "missing.jsonl", "ns", [TRUSTED])
    with pytest.raises(FileNotFoundError):
        store.put(record("basic"))


def test_jsonl_reads_lines_written_by_other_languages(tmp_path):
    """A file of golden lines, as the Go and TypeScript stores write them,
    opens and verifies here, and purging rewrites only the target line."""
    path = tmp_path / "artifacts.jsonl"
    lines = [v["line"] for v in VECTORS["lines"] if v["record"] in ("basic.stored", "blank.stored")]
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    store = JsonlArtifactStore(path, "ns", [TRUSTED])
    basic_id = record("basic").capsule_id
    assert conformance.diff(record("basic.stored"), store.get(basic_id)) == ""
    store.purge(basic_id)
    text = path.read_text(encoding="utf-8").splitlines()
    assert text[0] == next(v["line"] for v in VECTORS["lines"] if v["record"] == "basic.purged")
    assert text[1] == lines[1]


def test_jsonl_fails_closed_on_damaged_lines(tmp_path):
    store, path = stored_jsonl(tmp_path)
    basic_id = record("basic").capsule_id
    path.write_bytes(path.read_bytes()[:20])
    with pytest.raises(CorruptError):
        store.get(basic_id)
    path.write_bytes(b"x" * 4000 + b"\n")
    with pytest.raises(CorruptError):
        store.get(basic_id)


def test_jsonl_index_pointing_at_another_record_is_corrupt(tmp_path):
    store, path = stored_jsonl(tmp_path)
    other = JsonlArtifactStore(tmp_path / "other.jsonl", "ns", [TRUSTED])
    other.init()
    other.put(record("empty"))
    (tmp_path / "other.jsonl").replace(path)
    with pytest.raises(CorruptError):
        store.get(record("basic").capsule_id)


def test_jsonl_purge_keeps_unparseable_and_torn_lines_and_permissions(tmp_path):
    store, path = stored_jsonl(tmp_path)
    os.chmod(path, 0o640)
    with open(path, "ab") as f:
        f.write(b"garbage\n\n{\"capsule_id\":")
    reopened = JsonlArtifactStore(path, "ns", [TRUSTED])
    reopened.purge(record("basic").capsule_id)
    data = path.read_bytes()
    assert data.endswith(b"garbage\n\n{\"capsule_id\":")
    assert os.stat(path).st_mode & 0o777 == 0o640
    assert reopened.get(record("basic").capsule_id).artifacts[0].state == PURGED


def test_jsonl_put_after_torn_tail_starts_a_new_line(tmp_path):
    store, path = stored_jsonl(tmp_path)
    with open(path, "ab") as f:
        f.write(b'{"capsule_id":')
    store.put(record("empty"))
    reopened = JsonlArtifactStore(path, "ns", [TRUSTED])
    assert conformance.diff(record("empty.stored"), reopened.get(record("empty").capsule_id)) == ""
    assert b'{"capsule_id":\n' in path.read_bytes()


def test_jsonl_put_retries_short_writes(tmp_path, monkeypatch):
    store, path = stored_jsonl(tmp_path)
    real_write = os.write
    monkeypatch.setattr("capsule_emit.artifact.jsonl.os.write", lambda fd, data: real_write(fd, bytes(data[:7])))
    store.put(record("empty"))
    monkeypatch.setattr("capsule_emit.artifact.jsonl.os.write", lambda fd, data: 0)
    with pytest.raises(OSError, match="short write"):
        store.put(record("blank"))
    with pytest.raises(NotFoundError):
        store.get(record("blank").capsule_id)
    assert conformance.diff(record("empty.stored"), store.get(record("empty").capsule_id)) == ""


def test_jsonl_purge_of_vanished_line_is_corrupt(tmp_path):
    store, path = stored_jsonl(tmp_path)
    path.write_bytes(b"\n" * (len(path.read_bytes())))
    with pytest.raises(CorruptError):
        store.purge(record("basic").capsule_id)
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".jsonl-rewrite-")]


def test_sqlite_rejects_tampered_rows(tmp_path):
    connection = sqlite3.connect(tmp_path / "a.db")
    connection.execute("PRAGMA foreign_keys=ON")
    store = SqliteArtifactStore(connection, "ns", [TRUSTED])
    store.init()
    store.put(record("basic"))
    basic_id = record("basic").capsule_id
    connection.execute("DELETE FROM capsule_store_artifacts WHERE name='private_note'")
    connection.commit()
    with pytest.raises(CorruptError):
        store.get(basic_id)
    connection.execute(
        "INSERT INTO capsule_store_artifacts (namespace,capsule_id,name,digest_field,content_bytes,"
        "content_sha256,retention_state) VALUES('ns',?,'private_note','','text',?,'present')",
        (basic_id, "0" * 64),
    )
    connection.commit()
    with pytest.raises(CorruptError, match="BLOB"):
        store.get(basic_id)


def test_sqlite_init_does_not_commit_the_callers_transaction(tmp_path):
    connection = sqlite3.connect(tmp_path / "a.db", isolation_level=None)
    connection.execute("CREATE TABLE app (n INTEGER)")
    connection.execute("BEGIN")
    connection.execute("INSERT INTO app VALUES (1)")
    SqliteArtifactStore(connection, "ns", [TRUSTED]).init()
    connection.execute("ROLLBACK")
    assert connection.execute("SELECT COUNT(*) FROM app").fetchone() == (0,)
    tables = connection.execute("SELECT name FROM sqlite_master WHERE name LIKE 'capsule_store_%'").fetchall()
    assert tables == []


def test_sqlite_transactional_extension(tmp_path):
    connection = sqlite3.connect(tmp_path / "a.db", isolation_level=None)
    connection.execute("PRAGMA foreign_keys=ON")
    store = SqliteArtifactStore(connection, "ns", [TRUSTED])
    store.init()
    connection.execute("BEGIN")
    store.put_tx(connection, record("basic"))
    assert store.get_tx(connection, record("basic").capsule_id, lock=True).capsule_id
    connection.execute("ROLLBACK")
    with pytest.raises(NotFoundError):
        store.get(record("basic").capsule_id)
    with pytest.raises(InvalidError):
        store.put_tx(None, record("basic"))
    with pytest.raises(InvalidError):
        store.get_tx(None, record("basic").capsule_id)
    with pytest.raises(InvalidError):
        SqliteArtifactStore(None, "ns", [TRUSTED])


class FailingCommit(sqlite3.Connection):
    def commit(self):
        if getattr(self, "fail_commit", False):
            raise sqlite3.OperationalError("database is locked")
        super().commit()


def test_sqlite_failed_commit_rolls_back(tmp_path):
    connection = sqlite3.connect(tmp_path / "a.db", factory=FailingCommit)
    store = SqliteArtifactStore(connection, "ns", [TRUSTED])
    store.init()
    connection.fail_commit = True
    with pytest.raises(sqlite3.OperationalError):
        store.put(record("basic"))
    assert not connection.in_transaction
    connection.fail_commit = False
    with pytest.raises(NotFoundError):
        store.get(record("basic").capsule_id)
    store.put(record("basic"))


def test_sqlite_put_rolls_back_on_failure(tmp_path):
    connection = sqlite3.connect(tmp_path / "a.db")
    store = SqliteArtifactStore(connection, "ns", [TRUSTED])
    store.init()
    connection.execute("DROP TABLE capsule_store_artifacts")
    with pytest.raises(sqlite3.OperationalError):
        store.put(record("basic"))
    assert not connection.in_transaction
    assert connection.execute("SELECT COUNT(*) FROM capsule_store_capsules").fetchone() == (0,)


@pytest.mark.skipif(not MYSQL, reason="set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
def test_mysql_transactional_extension_and_lock():
    connection = mysql_connection()
    store = MysqlArtifactStore(connection, "py-tx", [TRUSTED])
    store.init()
    with connection.cursor() as cursor:
        for table in INDEX_TABLES + ("capsule_store_artifacts", "capsule_store_capsules"):
            cursor.execute(f"DELETE FROM {table} WHERE namespace='py-tx'")
    connection.commit()
    connection.begin()
    store.put_tx(connection, record("basic"))
    assert store.get_tx(connection, record("basic").capsule_id, lock=True).capsule_id
    connection.rollback()
    with pytest.raises(NotFoundError):
        store.get(record("basic").capsule_id)
    store.put(record("basic"))
    with connection.cursor() as cursor:
        cursor.execute("UPDATE capsule_store_capsules SET record_sha256=%s WHERE namespace='py-tx'", ("0" * 64,))
    connection.commit()
    with pytest.raises(CorruptError):
        store.get(record("basic").capsule_id)
    connection.close()


def test_mysql_deadlock_retry_is_bounded(monkeypatch):
    class Deadlock(Exception):
        pass

    calls = []

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

        def rollback(self):
            pass

        def commit(self):
            pass

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, *args):
            pass

    store = MysqlArtifactStore(FakeConnection(), "ns", [TRUSTED])

    def put_tx(tx, record):
        calls.append(1)
        raise Deadlock(1213, "deadlock")

    monkeypatch.setattr(store, "put_tx", put_tx)
    monkeypatch.setattr("capsule_emit.artifact.mysql.time.sleep", lambda _s: None)
    with pytest.raises(Deadlock):
        store.put(record("basic"))
    assert len(calls) == 5


def test_prepare_does_not_alias_and_verify_reports_bindings():
    original = record("basic")
    prepared = prepare(original)
    prepared.artifacts[0].name = "changed"
    assert original.artifacts[0].name == "payload"
    checks = verify(prepared_copy := copy_record(prepare(original)), [TRUSTED])
    assert checks["payload"].verified and not checks["private_note"].bound
    assert prepared_copy.artifacts[2].content_sha256


def test_verify_rejects_capsules_that_do_not_decode():
    basic = prepare(record("basic"))
    for capsule in (b"\xff", b'{"a":1,"a":2}', b"[]", b"{} {}", b'{"x":NaN}', b"[" * 1001 + b"]" * 1001):
        broken = copy_record(basic)
        broken.capsule = capsule
        with pytest.raises(InvalidError):
            verify(broken, [TRUSTED])


def test_verify_rejects_unsafe_digest_inputs():
    basic = record("basic")
    for content in (b'{"n":1.5}', b'{"a":1,"a":1}', b"\xff"):
        broken = copy_record(basic)
        broken.artifacts[0] = Artifact(name="payload", state="present", binding=basic.artifacts[0].binding, content=content)
        with pytest.raises(Exception) as info:
            verify(prepare(broken), [TRUSTED])
        assert getattr(info.value, "code", "") == "digest_mismatch"


# ---- Record classes ----------------------------------------------------------


MIB = 1024 * 1024
CLASS_BACKENDS = ("memory", "jsonl", "sqlite", "mysql", "postgres")


def _class_store(backend, tmp_path, namespace="conformance", **options):
    """A fresh store of ``backend``, initialized."""
    need(backend)
    if backend == "mysql":
        store = MysqlArtifactStore(mysql_backing(), namespace, [TRUSTED], **options)
    elif backend == "postgres":
        store = PostgresArtifactStore(postgres_backing(), namespace, [TRUSTED], **options)
    elif backend == "sqlite":
        connection = sqlite3.connect(tmp_path / "classes.db")
        connection.execute("PRAGMA foreign_keys=ON")
        store = SqliteArtifactStore(connection, namespace, [TRUSTED], **options)
    elif backend == "jsonl":
        store = JsonlArtifactStore(tmp_path / "classes.jsonl", namespace, [TRUSTED], **options)
    else:
        store = MemoryArtifactStore(namespace, [TRUSTED], **options)
    store.init()
    return store


def _envelope_validity(vector):
    signature, key_id = vector.get("signature"), vector.get("key_id")
    if signature is None and key_id is None:
        return "absent"
    try:
        envelope = bytes.fromhex(signature or "")
        decoded = cbor2.loads(envelope)
    except (ValueError, cbor2.CBORDecodeError):
        return "undecodable"
    if not (isinstance(decoded, cbor2.CBORTag) and decoded.tag == 18 and len(decoded.value) == 4):
        return "undecodable"
    result = verify_producer_envelope(vector["capsule_id"], envelope)
    return "verified" if result.ok and result.public_key.hex() == key_id else "failed"


def _content_validity(vector):
    body = base64.b64decode(vector["body"])
    for name, record_class in (("capsule", UNSIGNED_CAPSULE), ("padding", CAPSULE)):
        candidate = Record(vector["capsule_id"], body, b"", [], record_class)
        try:
            capsule = _verify_content(candidate)
        except InvalidError:
            continue
        if (capsule.get("record_type") == "padding") == (name == "padding"):
            return name
    return "invalid"


@pytest.mark.parametrize("vector", VECTORS["class_choice"], ids=lambda v: v["name"])
def test_class_choice_vectors(vector, tmp_path):
    """Envelope and content validity, checked separately; then the chosen class
    is one an admitting store accepts."""
    if vector["writer"] == "capsule":
        assert _envelope_validity(vector) == vector["envelope"]
        assert _content_validity(vector) == vector["content"]
    body = base64.b64decode(vector["body"])
    chosen = vector["expect"]
    if chosen == "refused":
        assert vector["envelope"] == "failed"
        return
    envelope = bytes.fromhex(vector["signature"]) if chosen == CAPSULE else b""
    store = MemoryArtifactStore("conformance", [TRUSTED], admit=[UNSIGNED_CAPSULE, ENTRY])
    store.put(Record(vector["capsule_id"], body, envelope, [], chosen))
    assert store.get(vector["capsule_id"]).record_class == chosen


def test_verify_refuses_other_classes_unless_admitted():
    entry, unsigned = record("class.entry"), record("class.unsigned")
    for candidate in (entry, unsigned):
        with pytest.raises(UnsupportedError):
            verify(candidate, [TRUSTED])
    assert verify(entry, [TRUSTED], admit=[ENTRY]) == {}
    assert verify(unsigned, [TRUSTED], admit=[UNSIGNED_CAPSULE])["payload"].verified
    untrusted = record("untrusted")
    with pytest.raises(UntrustedSignerError):
        verify(untrusted, [TRUSTED])
    verify(untrusted, [], any_signer=True)


def test_verify_validates_its_options_like_a_constructor():
    untrusted = record("untrusted")
    with pytest.raises(InvalidError):
        verify(untrusted, [TRUSTED], any_signer=True)  # pinned keys are never ignored
    for admit in ("no-entry", None, ["unknown"]):
        with pytest.raises(InvalidError):
            verify(record("class.entry"), [TRUSTED], admit=admit)


@pytest.mark.parametrize(
    "options",
    [
        {"admit": None},
        {"admit": 1},
        {"admit": "entry"},
        {"admit": [1]},
        {"any_signer": 1},
        {"max_record_bytes": True},
        {"max_record_bytes": 8.5},
        {"max_record_bytes": -1},
    ],
)
def test_malformed_construction_options_are_invalid(options):
    with pytest.raises(InvalidError):
        MemoryArtifactStore("conformance", [TRUSTED], **options)


def test_no_keys_without_any_signer_is_invalid():
    for keys in (None, []):
        with pytest.raises(InvalidError):
            MemoryArtifactStore("conformance", keys)


@pytest.mark.parametrize("backend", CLASS_BACKENDS)
def test_class_is_never_inferred_from_content(backend, tmp_path):
    store = _class_store(backend, tmp_path, admit=[ENTRY, UNSIGNED_CAPSULE])
    damaged = record("empty.capsule_tampered")
    assert damaged.record_class == CAPSULE
    with pytest.raises(InvalidError):
        store.put(damaged)
    with pytest.raises(NotFoundError):
        store.get(damaged.capsule_id)
    # Capsule bytes stored as an entry come back as an entry.
    as_entry = Record(record("empty").capsule_id, record("empty").capsule, b"", [], ENTRY)
    store.put(as_entry)
    assert store.get(as_entry.capsule_id).record_class == ENTRY


# ---- Size limit ----------------------------------------------------------------


def _sized(size):
    """A signed capsule record whose capsule, envelope and one unbound original
    total ``size`` bytes."""
    base = record("empty")
    content = bytes(size - len(base.capsule) - len(base.producer_envelope))
    base.artifacts = [Artifact(name="blob", state=PRESENT, content=content)]
    return base


def _sized_entry(size):
    return Record("e" * 64, bytes(size), b"", [], ENTRY)


def _boundary(store, limit):
    for make in (_sized, _sized_entry):
        over = make(limit + 1)
        with pytest.raises(InvalidError):
            store.put(over)
        with pytest.raises(NotFoundError):
            store.get(over.capsule_id)
        exact = make(limit)
        store.put(exact)
        stored = store.get(exact.capsule_id)
        assert stored.capsule == exact.capsule
        assert [a.content for a in stored.artifacts] == [a.content for a in exact.artifacts]
        store.put(exact)  # an identical retry at the limit


def test_default_limit_is_8_mib_on_sqlite(tmp_path):
    _boundary(_class_store("sqlite", tmp_path, admit=[ENTRY]), 8 * MIB)


def test_configured_limit_on_sqlite(tmp_path):
    _boundary(_class_store("sqlite", tmp_path, admit=[ENTRY], max_record_bytes=24 * MIB), 24 * MIB)


def test_ceiling_is_256_mib():
    assert MAX_RECORD_BYTES_CEILING == 256 * MIB
    MemoryArtifactStore("conformance", [TRUSTED], max_record_bytes=256 * MIB)
    with pytest.raises(InvalidError):
        MemoryArtifactStore("conformance", [TRUSTED], max_record_bytes=256 * MIB + 1)


def test_configured_limit_on_postgres(tmp_path):
    store = _class_store("postgres", tmp_path, admit=[ENTRY], max_record_bytes=16 * MIB)
    _boundary(store, 16 * MIB)


def test_configured_limit_on_mysql(tmp_path):
    """16 MiB: above the default, and twice it is below MySQL's default
    max_allowed_packet of 64 MiB."""
    store = _class_store("mysql", tmp_path, admit=[ENTRY], max_record_bytes=16 * MIB)
    _boundary(store, 16 * MIB)


# ---- SQL migration ------------------------------------------------------------


def _old_schema(schema):
    """The DDL as it was before the record_class column."""
    old = "\n".join(line for line in schema.split("\n") if "record_class" not in line)
    assert old != schema
    return old


def _old_sqlite(tmp_path):
    connection = sqlite3.connect(tmp_path / "old.db")
    connection.executescript(_old_schema(SQLITE_SCHEMA))
    return connection, lambda: SqliteArtifactStore, lambda: connection.close()


def _old_mysql(_tmp_path):
    if not MYSQL:
        pytest.skip("set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
    connection = mysql_connection()
    name = f"capsule_migrate_{os.getpid()}"
    with connection.cursor() as cursor:
        cursor.execute(f"DROP DATABASE IF EXISTS {name}")
        cursor.execute(f"CREATE DATABASE {name}")
        cursor.execute(f"USE {name}")
        for statement in _old_schema(MYSQL_SCHEMA).split(";"):
            if statement.strip():
                cursor.execute(statement)

    def close():
        with connection.cursor() as cursor:
            cursor.execute(f"DROP DATABASE {name}")
        connection.close()

    return connection, lambda: MysqlArtifactStore, close


def _old_postgres(_tmp_path):
    need("postgres")
    name = f"capsule_migrate_{os.getpid()}"
    connection = postgres_connection()
    with connection.cursor() as cursor:
        cursor.execute(f"DROP SCHEMA IF EXISTS {name} CASCADE")
        cursor.execute(f"CREATE SCHEMA {name}")
        cursor.execute(f"SET search_path TO {name}")
        for statement in _old_schema(POSTGRES_SCHEMA).split(";"):
            if statement.strip():
                cursor.execute(statement)
    connection.commit()

    def close():
        connection.rollback()
        connection.execute(f"DROP SCHEMA {name} CASCADE")
        connection.commit()
        connection.close()

    return connection, lambda: PostgresArtifactStore, close


@pytest.mark.parametrize(
    "old_database", [_old_sqlite, _old_mysql, _old_postgres], ids=["sqlite", "mysql", "postgres"]
)
def test_migrate_a_database_provisioned_before_record_classes(old_database, tmp_path):
    connection, backend, close = old_database(tmp_path)

    def columns():
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM capsule_store_capsules WHERE 1=0")
        names = [d[0] for d in cursor.description]
        cursor.fetchall()
        cursor.close()
        connection.commit()
        return names

    def checksums():
        cursor = connection.cursor()
        cursor.execute("SELECT capsule_id,record_sha256 FROM capsule_store_capsules ORDER BY capsule_id")
        rows = list(cursor.fetchall())
        cursor.close()
        connection.commit()
        return rows

    try:
        store = backend()(connection, "conformance", [TRUSTED], admit=[ENTRY])
        store.init()
        assert "record_class" not in columns(), "init must not alter an existing table"
        # Unmigrated, capsule records work as before and another class does not.
        basic, entry = record("basic"), record("class.entry")
        store.put(basic)
        store.put(basic)
        assert conformance.diff(record("basic.stored"), store.get(basic.capsule_id)) == ""
        store.init_index(["operator"])
        with pytest.raises(RuntimeError, match="migrate"):
            store.put(entry)
        before = checksums()
        assert before == [(basic.capsule_id, storage_checksum(record("basic.stored")))]

        store.migrate()
        store.migrate()  # idempotent
        assert columns()[-1] == "record_class"
        assert checksums() == before
        assert conformance.diff(record("basic.stored"), store.get(basic.capsule_id)) == ""
        store.put(entry)
        assert store.get(entry.capsule_id).record_class == ENTRY
        # A second store that was open before the migration sees the column too.
        other = backend()(connection, "conformance", [TRUSTED])
        with pytest.raises(UnsupportedError):
            other.get(entry.capsule_id)
        other.reindex(["operator"])
        assert sorted(other.find().ids) == sorted([basic.capsule_id, entry.capsule_id])
    finally:
        close()


def test_a_rolled_back_sqlite_migration_leaves_the_open_store_readable(tmp_path):
    connection = sqlite3.connect(tmp_path / "old.db", isolation_level=None)
    connection.executescript(_old_schema(SQLITE_SCHEMA))
    store = SqliteArtifactStore(connection, "conformance", [TRUSTED])
    basic = record("basic")
    store.put(basic)
    connection.execute("BEGIN")
    store.migrate()
    store.get_tx(connection, basic.capsule_id)
    connection.rollback()
    store.get(basic.capsule_id)
    connection.close()


@pytest.mark.parametrize("backend", ("sqlite", "mysql"))
def test_a_changed_record_class_column_is_corrupt(backend, tmp_path):
    store = _class_store(backend, tmp_path, admit=[ENTRY, UNSIGNED_CAPSULE])
    capsule, entry = record("empty"), record("class.entry")
    store.put(capsule)
    store.put(entry)
    cursor = store._conn.cursor()
    for capsule_id, record_class in ((capsule.capsule_id, ENTRY), (entry.capsule_id, CAPSULE)):
        cursor.execute(
            store._sql("UPDATE capsule_store_capsules SET record_class=? WHERE namespace=? AND capsule_id=?"),
            (record_class, "conformance", capsule_id),
        )
    cursor.close()
    store._conn.commit()
    for capsule_id in (capsule.capsule_id, entry.capsule_id):
        with pytest.raises(CorruptError):
            store.get(capsule_id)


@pytest.mark.parametrize("name", ["class.entry", "class.entry.json", "class.unsigned.stored"])
def test_a_class_record_checksum_differs_from_the_classless_one(name):
    """A library that predates classes recomputes the checksum without
    ``class``, so it reads such a SQL row as corrupt."""
    candidate = record(name)
    classless = copy_record(candidate)
    classless.record_class = CAPSULE
    assert storage_checksum(candidate) != storage_checksum(classless)


def test_jsonl_class_member_that_is_not_a_string_is_corrupt():
    line = encode_record(record("class.entry"))
    assert line.startswith('{"capsule_id":"' + record("class.entry").capsule_id + '","class":"entry",')
    for bad in ("null", "1", '["entry"]'):
        with pytest.raises(CorruptError):
            decode_record(line.replace('"class":"entry"', f'"class":{bad}'))


# ---- The index never parses an entry -------------------------------------------


@pytest.mark.parametrize("backend", CLASS_BACKENDS)
def test_the_index_never_parses_an_entry(backend, tmp_path, monkeypatch):
    store = _class_store(backend, tmp_path, admit=[ENTRY])
    shaped, opaque, signed = record("class.entry.json"), record("class.entry"), record("index.a")
    parsed = []
    original = index_module.decode_strict_json

    def recording(data):
        parsed.append(bytes(data))
        return original(data)

    monkeypatch.setattr(index_module, "decode_strict_json", recording)

    def check():
        every = sorted([shaped.capsule_id, opaque.capsule_id, signed.capsule_id])
        assert sorted(store.find().ids) == every
        assert store.find({"operator": "op-a"}).ids == [signed.capsule_id]
        assert store.find(since="2000-01-01T00:00:00Z").ids == [signed.capsule_id]
        assert signed.capsule in parsed, "the control record is parsed"
        assert shaped.capsule not in parsed and opaque.capsule not in parsed
        parsed.clear()

    store.init_index(["operator"])  # on write
    for candidate in (shaped, opaque, signed):
        store.put(candidate)
    check()
    store.reindex(["operator"])  # on rebuild
    check()
    # On a first build over records already stored.
    fresh_path = tmp_path / "second"
    fresh_path.mkdir()
    store = _class_store(backend, fresh_path, admit=[ENTRY])
    for candidate in (shaped, opaque, signed):
        store.put(candidate)
    parsed.clear()
    store.init_index(["operator"])
    check()
    for candidate in (shaped, opaque):
        assert store.get(candidate.capsule_id).capsule == candidate.capsule


def test_legacy_ledger_admits_no_other_class(tmp_path):
    ledger = LegacyLedger(tmp_path / "ledger.jsonl", "conformance", [TRUSTED])
    ledger.init()
    for name in ("class.entry", "class.unsigned"):
        with pytest.raises(UnsupportedError):
            ledger.put(record(name))
    with pytest.raises(InvalidError):
        ledger.put(record("class.unknown"))


def mysql_wait_for_lock_waits(namespace, n):
    """Waits until ``n`` statements naming ``namespace`` are blocked on a row lock."""
    watcher = mysql_connection()
    watcher.autocommit(True)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with watcher.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*) FROM information_schema.innodb_trx "
                    "WHERE trx_state='LOCK WAIT' AND trx_query LIKE %s",
                    (f"%{namespace}%",),
                )
                if cursor.fetchone()[0] == n:
                    return
            time.sleep(0.15)
        raise AssertionError(f"{n} lock waits never appeared for {namespace}")
    finally:
        watcher.close()


def mysql_store(namespace):
    connection = mysql_connection()
    store = MysqlArtifactStore(connection, namespace, [TRUSTED])
    store.init()
    with connection.cursor() as cursor:
        for table in INDEX_TABLES + ("capsule_store_artifacts", "capsule_store_capsules"):
            cursor.execute(f"DELETE FROM {table} WHERE namespace=%s", (namespace,))
    connection.commit()
    return connection, store


@pytest.mark.skipif(not MYSQL, reason="set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
def test_mysql_queued_identical_puts_all_succeed():
    """Identical puts queued behind an uncommitted first insert all see the
    duplicate key at once when it commits."""
    writers = 16
    for _ in range(3):
        connection, store = mysql_store("py-queued")
        connection.begin()
        store.put_tx(connection, record("effect"))
        others = [mysql_connection() for _ in range(writers)]
        with ThreadPoolExecutor(writers) as pool:
            results = [
                pool.submit(MysqlArtifactStore(other, "py-queued", [TRUSTED]).put, record("effect")) for other in others
            ]
            try:
                mysql_wait_for_lock_waits("py-queued", writers)
                connection.commit()
            finally:
                connection.rollback()  # releases the writers if the wait failed
            for result in results:
                result.result(timeout=60)
        assert store.get(record("effect").capsule_id).capsule_id
        for each in others + [connection]:
            each.close()


@pytest.mark.skipif(not MYSQL, reason="set CAPSULE_STORAGE_TEST_MYSQL for MySQL integration tests")
def test_mysql_duplicate_put_tx_reads_current_and_blocks_purge():
    connection, store = mysql_store("py-dup")
    other = mysql_connection()
    other_store = MysqlArtifactStore(other, "py-dup", [TRUSTED])
    with connection.cursor() as cursor:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
    connection.begin()
    with connection.cursor() as cursor:
        cursor.execute("SELECT COUNT(*) FROM capsule_store_capsules WHERE namespace='py-dup'")
        assert cursor.fetchone() == (0,)
    other_store.put(record("basic"))
    store.put_tx(connection, record("basic"))
    with ThreadPoolExecutor(1) as pool:
        try:
            # Another duplicate does not wait for this transaction.
            pool.submit(other_store.put, record("basic")).result(timeout=10)
            purged = pool.submit(other_store.purge, record("basic").capsule_id)
            mysql_wait_for_lock_waits("py-dup", 1)
            assert not purged.done()
            connection.commit()
        finally:
            connection.rollback()
        purged.result(timeout=60)
    with pytest.raises(PurgedError):
        store.put(record("basic"))
    connection.close()
    other.close()
