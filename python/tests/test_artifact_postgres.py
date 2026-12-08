# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL artifact store: caller transactions, isolation, locking and
retries. The shared conformance suite runs in test_artifact_store.py, which
documents ``CAPSULE_STORAGE_TEST_POSTGRES``."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_artifact_store import INDEX_TABLES, MYSQL, POSTGRES, TRUSTED, need, postgres_connection, record

from capsule_emit.artifact import PURGED, ConflictError, InvalidError, NotFoundError, TxStore, conformance
from capsule_emit.artifact.index import IndexStore
from capsule_emit.artifact.postgres import SCHEMA, PostgresArtifactStore

NAMESPACE = "py-pg-tx"


def test_a_database_run_configures_postgres_too():
    """A job that runs the MySQL tests also runs the PostgreSQL ones, so a
    renamed variable cannot silently drop them."""
    if os.environ.get("CI") and MYSQL:
        assert POSTGRES, "CAPSULE_STORAGE_TEST_POSTGRES is not set"


@pytest.fixture
def database():
    need("postgres")
    connections = []

    def connect(**options):
        connections.append(postgres_connection(**options))
        return connections[-1]

    admin = connect(autocommit=True)
    PostgresArtifactStore(admin, NAMESPACE, [TRUSTED]).init()
    for table in INDEX_TABLES + ("capsule_store_artifacts", "capsule_store_capsules"):
        admin.execute(f"DELETE FROM {table} WHERE namespace=%s", (NAMESPACE,))
    admin.execute("CREATE TABLE IF NOT EXISTS py_business (note TEXT NOT NULL)")
    admin.execute("DELETE FROM py_business")
    yield connect
    for connection in connections:
        connection.close()


def store_on(connection):
    return PostgresArtifactStore(connection, NAMESPACE, [TRUSTED])


def business_rows(connection):
    return connection.execute("SELECT COUNT(*) FROM py_business").fetchone()[0]


def different_record():
    """The basic record's ID with different retention: a conflicting put."""
    other = record("basic")
    other.artifacts[0].content = None
    other.artifacts[0].state = "never_retained"
    other.artifacts[0].content_sha256 = ""
    return other


def wait_for_lock_waiter(admin):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        waiting = admin.execute(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'"
        ).fetchone()[0]
        if waiting:
            return
        time.sleep(0.02)
    raise AssertionError("no statement waited on a lock")


def test_it_implements_the_extensions(database):
    store = store_on(database())
    assert isinstance(store, TxStore) and isinstance(store, IndexStore)


@pytest.mark.parametrize("autocommit", [False, True])
def test_identical_record_commits_and_different_record_rolls_back(database, autocommit):
    admin = database(autocommit=True)
    store = store_on(database(autocommit=autocommit))
    connection = database(autocommit=autocommit)
    store.put(record("basic"))
    with connection.transaction():
        connection.execute("INSERT INTO py_business VALUES ('identical')")
        store.put_tx(connection, record("basic"))
    assert business_rows(admin) == 1
    before = store.get(record("basic").capsule_id)
    with pytest.raises(ConflictError):
        with connection.transaction():
            connection.execute("INSERT INTO py_business VALUES ('different')")
            store.put_tx(connection, different_record())
    assert business_rows(admin) == 1
    assert conformance.diff(before, store.get(record("basic").capsule_id)) == ""


@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_put_tx_requires_read_committed(database, level):
    connection = database(autocommit=True)
    store = store_on(database())
    with pytest.raises(InvalidError, match="READ COMMITTED"):
        with connection.transaction():
            connection.execute(f"SET TRANSACTION ISOLATION LEVEL {level}")
            store.put_tx(connection, record("basic"))
    with pytest.raises(NotFoundError):
        store.get(record("basic").capsule_id)


def test_own_operations_set_their_isolation_level(database):
    connection = database()
    connection.execute("SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE")
    connection.commit()
    store = store_on(connection)
    store.put(record("basic"))
    store.init_index(["operator"])
    assert store.get(record("basic").capsule_id).capsule_id


@pytest.mark.parametrize("autocommit", [False, True])
def test_a_connection_outside_a_transaction_is_refused(database, autocommit):
    connection = database(autocommit=autocommit)
    store = store_on(database())
    with pytest.raises(InvalidError):
        store.put_tx(connection, record("basic"))
    with pytest.raises(InvalidError):
        store.get_tx(connection, record("basic").capsule_id, lock=True)
    with pytest.raises(NotFoundError):
        store.get(record("basic").capsule_id)


def test_a_failed_transaction_is_refused(database):
    import psycopg

    connection = database()
    store = store_on(database())
    with pytest.raises(psycopg.Error):
        connection.execute("SELECT 1/0")
    with pytest.raises(InvalidError):
        store.put_tx(connection, record("basic"))
    with pytest.raises(InvalidError):
        store.get_tx(connection, record("basic").capsule_id)


def test_the_stores_connection_must_be_idle(database):
    connection = database()
    store = store_on(connection)
    connection.execute("SELECT 1")
    with pytest.raises(InvalidError):
        store.put(record("basic"))
    connection.rollback()
    store.put(record("basic"))


def test_a_rolled_back_put_tx_leaves_no_index_rows(database):
    store = store_on(database())
    store.init_index(["operator"])
    connection = database()
    connection.execute("SELECT 1")
    store.put_tx(connection, record("index.a"))
    connection.rollback()
    assert store.find().ids == []


@pytest.mark.parametrize("outcome", ["commit", "rollback"])
def test_a_second_writer_waits_for_the_first(database, outcome):
    """The waiter reconciles with a committed record, or inserts its own."""
    admin = database(autocommit=True)
    first = database()
    store, other = store_on(database()), store_on(database())
    first.execute("SELECT 1")
    store.put_tx(first, record("basic"))
    with ThreadPoolExecutor(1) as pool:
        waiter = pool.submit(other.put, record("basic"))
        try:
            wait_for_lock_waiter(admin)
        finally:
            getattr(first, outcome)()  # before the pool waits for the waiter
        waiter.result(timeout=30)
    assert conformance.diff(record("basic.stored"), store.get(record("basic").capsule_id)) == ""


def test_a_locked_read_blocks_purge(database):
    admin = database(autocommit=True)
    store, purger = store_on(database()), store_on(database())
    store.put(record("basic"))
    connection = database()
    connection.execute("SELECT 1")
    store.get_tx(connection, record("basic").capsule_id, lock=True)
    with ThreadPoolExecutor(1) as pool:
        purge = pool.submit(purger.purge, record("basic").capsule_id)
        try:
            wait_for_lock_waiter(admin)
            assert not purge.done()
        finally:
            connection.commit()
        purge.result(timeout=30)
    assert store.get(record("basic").capsule_id).artifacts[0].state == PURGED


def test_a_declaration_waits_for_an_in_flight_put(database):
    admin = database(autocommit=True)
    store, declarer = store_on(database()), store_on(database())
    connection = database()
    connection.execute("SELECT 1")
    store.put_tx(connection, record("index.a"))
    with ThreadPoolExecutor(1) as pool:
        declaration = pool.submit(declarer.init_index, ["operator"])
        try:
            wait_for_lock_waiter(admin)
        finally:
            connection.commit()
        declaration.result(timeout=30)
    assert store.find().ids == [record("index.a").capsule_id]


class _SqlState(Exception):
    def __init__(self, sqlstate):
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


@pytest.mark.parametrize(("sqlstate", "calls"), [("40001", 5), ("40P01", 5), ("23505", 1)])
def test_retries_are_bounded(monkeypatch, sqlstate, calls):
    store = PostgresArtifactStore(object(), "ns", [TRUSTED])
    seen = []

    def run():
        seen.append(1)
        raise _SqlState(sqlstate)

    monkeypatch.setattr("capsule_emit.artifact.postgres.time.sleep", lambda _s: None)
    with pytest.raises(_SqlState):
        store._retry(run)
    assert len(seen) == calls


def test_a_dict_row_connection_is_read_by_position(database):
    from psycopg.rows import dict_row

    connection = database(row_factory=dict_row)
    store = store_on(connection)
    store.init_index(["operator"])
    store.put(record("index.a"))
    store.put_tx(connection.execute("SELECT 1").connection, record("basic"))
    assert store.get_tx(connection, record("basic").capsule_id).capsule_id == record("basic").capsule_id
    connection.commit()
    assert record("index.a").capsule_id in store.find().ids
    assert connection.row_factory is dict_row


def test_index_tables_are_found_where_search_path_resolves_them(database):
    admin = database(autocommit=True)
    store_on(database()).init_index(["operator"])
    admin.execute("CREATE SCHEMA IF NOT EXISTS py_first")
    try:
        connection = database(autocommit=True)
        connection.execute("SET search_path TO py_first, public")
        connection.autocommit = False
        store = store_on(connection)
        store.put(record("index.a"))
        assert store.find().ids == [record("index.a").capsule_id]
    finally:
        admin.execute("DROP SCHEMA py_first CASCADE")


@pytest.fixture
def two_schemas(database):
    """Two empty schemas, and connections with a search_path over them."""
    admin = database(autocommit=True)
    app, shared = f"py_app_{os.getpid()}", f"py_shared_{os.getpid()}"
    drop = f"DROP SCHEMA IF EXISTS {app}, {shared} CASCADE"
    for statement in (drop, f"CREATE SCHEMA {app}", f"CREATE SCHEMA {shared}"):
        admin.execute(statement)
    opened = []

    def connect(*schemas):
        connection = database(autocommit=True)
        connection.execute("SET search_path TO " + ", ".join(schemas))
        connection.autocommit = False
        opened.append(connection)
        return connection

    yield app, shared, connect, admin
    for connection in opened:
        connection.close()
    admin.execute(drop)


def tables_in(admin, schema):
    return admin.execute("SELECT COUNT(*) FROM pg_tables WHERE schemaname=%s", (schema,)).fetchone()[0]


def provisioning(store):
    return (store.init, lambda: store.init_index(["operator"]), lambda: store.reindex(["operator"]))


def declared_in_shared(shared, connect):
    owner = connect(shared)
    store = store_on(owner)
    store.init_index(["operator"])
    store.put(record("index.a"))
    store.put(record("basic"))
    return owner, store


def test_provisioning_leaves_a_whole_set_in_a_later_schema_in_use(two_schemas):
    app, shared, connect, admin = two_schemas
    declared_in_shared(shared, connect)
    store = store_on(connect(app, shared))
    for provision in provisioning(store):
        provision()
        assert tables_in(admin, app) == 0
    capsule_id = record("index.a").capsule_id
    stored = store.get(record("basic").capsule_id).artifacts
    assert sorted(stored, key=lambda a: a.name) == sorted(record("basic.stored").artifacts, key=lambda a: a.name)
    assert store.find({"operator": "op-a"}).ids == [capsule_id]


@pytest.mark.parametrize(
    "missing",
    [INDEX_TABLES, ("capsule_store_artifacts",), ("capsule_store_index",)],
    ids=["no index tables", "no originals table", "no index values table"],
)
def test_provisioning_refuses_a_partial_set_in_a_later_schema(two_schemas, missing):
    app, shared, connect, admin = two_schemas
    declared_in_shared(shared, connect)
    for table in missing:
        admin.execute(f"DROP TABLE {shared}.{table}")
    for provision in provisioning(store_on(connect(app, shared))):
        with pytest.raises(InvalidError, match="provision them explicitly"):
            provision()
        assert tables_in(admin, app) == 0
    assert tables_in(admin, shared) == 5 - len(missing)


@pytest.mark.parametrize("front", ["TEMPORARY TABLE capsule_store_capsules", "TABLE {app}.capsule_store_capsules"])
def test_reindex_refuses_a_records_table_in_front_of_the_records(two_schemas, front):
    app, shared, connect, _ = two_schemas
    _, owner_store = declared_in_shared(shared, connect)
    later = connect(app, shared)
    like = f"(LIKE {shared}.capsule_store_capsules INCLUDING ALL)"
    later.execute(f"CREATE {front.format(app=app)} {like}")
    later.commit()
    with pytest.raises(InvalidError):
        store_on(later).reindex(["operator"])
    assert owner_store.find({"operator": "op-a"}).ids == [record("index.a").capsule_id]


def test_init_looks_for_the_tables_once_it_holds_the_lock(two_schemas):
    app, shared, connect, admin = two_schemas
    holder = connect(shared)
    store = store_on(connect(app, shared))
    with ThreadPoolExecutor(1) as pool:
        with holder.transaction():
            holder.execute("SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))")
            for statement in SCHEMA.split(";"):
                holder.execute(statement)
            waiting = pool.submit(store.init)
            wait_for_lock_waiter(admin)
        waiting.result(timeout=30)
    assert tables_in(admin, app) == 0


def test_init_adds_the_index_tables_beside_the_records(two_schemas):
    """Compatibility: a database provisioned before the index tables existed."""
    _, shared, connect, admin = two_schemas
    store = store_on(connect(shared))
    store.init()
    for table in INDEX_TABLES:
        admin.execute(f"DROP TABLE {shared}.{table}")
    store.init_index(["operator"])
    assert tables_in(admin, shared) == 5


def test_reindex_checks_the_tables_again_once_it_holds_the_lock(two_schemas):
    app, shared, connect, admin = two_schemas
    _, owner_store = declared_in_shared(shared, connect)
    holder = connect(shared)
    store = store_on(connect(app, shared))
    with ThreadPoolExecutor(1) as pool:
        with holder.transaction():
            holder.execute(f"SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_index:{NAMESPACE}',0))")
            waiting = pool.submit(store.reindex, ["operator"])
            wait_for_lock_waiter(admin)
            admin.execute(f"CREATE TABLE {app}.capsule_store_capsules (LIKE {shared}.capsule_store_capsules)")
        with pytest.raises(InvalidError, match="provision them explicitly"):
            waiting.result(timeout=30)
    assert owner_store.find({"operator": "op-a"}).ids == [record("index.a").capsule_id]
