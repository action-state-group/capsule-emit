# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL artifact store on psycopg 3 (``pip install capsule-emit[postgres]``).

Same tables, rows and locks as the Go, TypeScript and Rust PostgreSQL stores.
The caller owns the connection, its credentials and TLS. A store uses one
connection for its own operations and serializes them; it needs that
connection to be outside a transaction.

``put_tx`` and ``get_tx`` take a psycopg connection to this store's database
that is inside a transaction the caller began (``with
connection.transaction():``, or a CLL PostgreSQL transaction's
``connection``); ``put_tx`` requires it to be ``READ COMMITTED``. The caller
keeps that connection to itself meanwhile.

Importing this module does not import psycopg.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterable, Mapping
from typing import Any, Callable, TypeVar

from ._sql import SqlArtifactStore
from .index import DEFAULT_FIND_LIMIT, Page, normalize_paths
from .record import InvalidError, Record, valid_id

__all__ = ["SCHEMA", "PostgresArtifactStore"]

# Identical to go/artifact/postgres/schema.sql.
SCHEMA = """CREATE TABLE IF NOT EXISTS capsule_store_capsules (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_bytes BYTEA NOT NULL,
 producer_envelope BYTEA NOT NULL,
 record_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 record_class VARCHAR(32) COLLATE "C" NOT NULL DEFAULT 'capsule',
 PRIMARY KEY (namespace, capsule_id)
);

CREATE TABLE IF NOT EXISTS capsule_store_artifacts (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 name VARCHAR(64) COLLATE "C" NOT NULL,
 digest_field VARCHAR(96) COLLATE "C" NOT NULL,
 content_bytes BYTEA NULL,
 content_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 retention_state TEXT NOT NULL CHECK (retention_state IN ('present', 'purged', 'never_retained')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 purged_at TIMESTAMPTZ NULL,
 PRIMARY KEY (namespace, capsule_id, name),
 CONSTRAINT capsule_store_artifacts_parent FOREIGN KEY (namespace, capsule_id)
   REFERENCES capsule_store_capsules (namespace, capsule_id),
 CONSTRAINT capsule_store_artifacts_content CHECK (
   (retention_state = 'present' AND content_bytes IS NOT NULL AND length(content_sha256) = 64 AND purged_at IS NULL)
   OR (retention_state = 'purged' AND content_bytes IS NULL AND length(content_sha256) = 64 AND purged_at IS NOT NULL)
   OR (retention_state = 'never_retained' AND content_bytes IS NULL AND content_sha256 = '' AND purged_at IS NULL)
 )
);

CREATE TABLE IF NOT EXISTS capsule_store_index_paths (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 paths TEXT COLLATE "C" NOT NULL,
 PRIMARY KEY (namespace)
);

CREATE TABLE IF NOT EXISTS capsule_store_index_records (
 seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 capsule_id VARCHAR(64) COLLATE "C" NOT NULL,
 ts BIGINT NULL,
 CONSTRAINT capsule_store_index_records_id UNIQUE (namespace, capsule_id)
);
CREATE INDEX IF NOT EXISTS capsule_store_index_records_ts ON capsule_store_index_records (namespace, ts);

CREATE TABLE IF NOT EXISTS capsule_store_index (
 namespace VARCHAR(64) COLLATE "C" NOT NULL,
 path VARCHAR(255) COLLATE "C" NOT NULL,
 value_sha256 VARCHAR(64) COLLATE "C" NOT NULL,
 seq BIGINT NOT NULL,
 PRIMARY KEY (namespace, path, value_sha256, seq)
)
"""

_SERIALIZATION_FAILURE = "40001"
_DEADLOCK = "40P01"
_MAX_RETRIES = 4
_READ_COMMITTED = "ISOLATION LEVEL READ COMMITTED"
_SNAPSHOT = "ISOLATION LEVEL REPEATABLE READ READ ONLY"

T = TypeVar("T")


def _status(connection: Any) -> str:
    return connection.info.transaction_status.name


# The five tables, in schema order: the two record tables, then the three index
# tables. For those search_path resolves, wherever that is: how many are record
# tables, how many index tables, how many schemas hold them, and how many are in
# the schema that CREATE TABLE writes to.
_RESOLVED_TABLES = (
    "SELECT COUNT(*) FILTER (WHERE t.i<=2), COUNT(*) FILTER (WHERE t.i>2),"
    " COUNT(DISTINCT c.relnamespace), COUNT(*) FILTER (WHERE n.nspname=pg_catalog.current_schema())"
    " FROM pg_catalog.unnest(ARRAY['capsule_store_capsules','capsule_store_artifacts',"
    "'capsule_store_index_paths','capsule_store_index_records','capsule_store_index'])"
    " WITH ORDINALITY AS t(name,i)"
    " JOIN pg_catalog.pg_class c ON c.oid=pg_catalog.to_regclass(t.name::text)"
    " JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace"
)


def _missing_tables(cursor: Any) -> list[str]:
    """The schema statements ``init`` has to run, or ``InvalidError`` for a
    layout it must not add to."""
    cursor.execute(_RESOLVED_TABLES)
    records, indexes, schemas, current = cursor.fetchone()
    statements = SCHEMA.split(";")
    if not records and not indexes:
        return statements
    if records == 2 and indexes == 3 and schemas == 1:
        return []
    if records == 2 and indexes == 0 and current == 2:
        return statements[2:]  # after the two record tables
    raise InvalidError(
        "search_path resolves only some of the artifact tables, finds them in more than one schema, "
        "or finds the record tables behind another schema; provision them explicitly"
    )


class PostgresArtifactStore(SqlArtifactStore):
    """Implements the store contract, its transactional extension
    (:meth:`put_tx`, :meth:`get_tx`) and the index extension
    (:class:`capsule_emit.artifact.index.IndexStore`)."""

    _now = "now()"
    # The tables the statements use, wherever search_path resolves them.
    _index_tables_exist = (
        "SELECT COUNT(to_regclass(name::text)) FROM unnest("
        "ARRAY['capsule_store_index_paths','capsule_store_index_records','capsule_store_index']) AS name"
    )
    _lock_shared = " FOR SHARE"
    _lock_update = " FOR UPDATE"
    _on_conflict = " ON CONFLICT (namespace,capsule_id) DO NOTHING"
    _duplicate_read_shared = False
    # The table the statements use, wherever search_path resolves it.
    _class_column_exists = (
        "SELECT COUNT(*) FROM pg_attribute WHERE attrelid=to_regclass('capsule_store_capsules')"
        " AND attname='record_class' AND NOT attisdropped"
    )
    _add_class_column = (
        "ALTER TABLE capsule_store_capsules ADD COLUMN IF NOT EXISTS record_class "
        "VARCHAR(32) COLLATE \"C\" NOT NULL DEFAULT 'capsule'"
    )
    # PostgreSQL DDL can be rolled back, so a column once seen is not remembered.
    _cache_class_column = False

    def __init__(self, *args: Any, **options: Any) -> None:
        super().__init__(*args, **options)
        self._own = threading.RLock()

    def _cursor(self, connection: Any) -> Any:
        # Rows are read by position, whatever row factory the connection has.
        from psycopg.rows import tuple_row

        return connection.cursor(row_factory=tuple_row)

    def _sql(self, statement: str) -> str:
        return statement.replace("%", "%%").replace("?", "%s")

    def _is_duplicate(self, error: BaseException) -> bool:
        return False  # the insert says ON CONFLICT DO NOTHING

    def _is_duplicate_column(self, error: BaseException) -> bool:
        return False  # the migration says ADD COLUMN IF NOT EXISTS

    def _lock_clause(self, lock: bool) -> str:
        return " FOR UPDATE" if lock else ""

    def _check_tx(self, tx: Any) -> None:
        # Outside a transaction block each statement would commit on its own,
        # releasing every lock and splitting a put in parts.
        if _status(tx) != "INTRANS":
            raise InvalidError("the connection is not inside an open transaction")

    def _before_put(self, cursor: Any) -> None:
        # A REPEATABLE READ snapshot could predate an index declaration that
        # committed before the insert.
        cursor.execute("SELECT current_setting('transaction_isolation')")
        level = cursor.fetchone()[0]
        if level != "read committed":
            raise InvalidError(f"put_tx requires a READ COMMITTED transaction, got {level}")
        self._lock_index(cursor, shared=True)

    def _lock_index(self, cursor: Any, shared: bool) -> None:
        """Orders writes against index declaration for the namespace until the
        transaction ends: a PostgreSQL locking read does not see, or wait for,
        another transaction's uncommitted row."""
        function = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
        cursor.execute(
            f"SELECT {function}(hashtextextended('capsule_store_index:' || %s::text, 0))", (self._namespace,)
        )

    def _insert_index_record(self, cursor: Any, capsule_id: str, ts: Any) -> Any:
        cursor.execute(
            "INSERT INTO capsule_store_index_records (namespace,capsule_id,ts) VALUES(%s,%s,%s)"
            " ON CONFLICT DO NOTHING RETURNING seq",
            (self._namespace, capsule_id, ts),
        )
        row = cursor.fetchone()
        return None if row is None else row[0]

    def _transaction(self, run: Callable[[], T], mode: str = _READ_COMMITTED) -> T:
        """Runs ``run`` in the store's own transaction, whatever the
        connection's default isolation level."""
        with self._own:
            if _status(self._conn) != "IDLE":
                raise InvalidError("the store's connection is inside a transaction")
            with self._conn.transaction():
                with self._cursor(self._conn) as cursor:
                    cursor.execute("SET TRANSACTION " + mode)
                return run()

    def _retry(self, run: Callable[[], T]) -> T:
        """Retries a deadlock or serialization failure of the store's own,
        fully rolled back transaction; ``put_tx`` never retries."""
        for attempt in range(_MAX_RETRIES + 1):
            try:
                return run()
            except Exception as exc:
                retryable = getattr(exc, "sqlstate", None) in (_SERIALIZATION_FAILURE, _DEADLOCK)
                if not retryable or attempt == _MAX_RETRIES:
                    raise
            time.sleep((1 << attempt) * 0.01)
        raise AssertionError("unreachable")

    def _with_cursor(self, run: Callable[[Any], None]) -> None:
        with self._cursor(self._conn) as cursor:
            run(cursor)

    def init(self) -> None:
        """Creates the tables that do not exist yet. Run during provisioning.

        A new table goes to the first schema of ``search_path``, where it would
        hide one of the same name in a later schema. So this creates all five
        tables when ``search_path`` resolves none, the three index tables when
        it resolves only the two record tables and both are in the first
        schema, and nothing when it resolves all five in one schema. Anything
        else raises ``InvalidError``: provision those tables explicitly."""

        def create(cursor: Any) -> None:
            # Held to commit, so that no other init is halfway through creating.
            cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended('capsule_store_init',0))")
            for statement in _missing_tables(cursor):
                cursor.execute(statement)

        self._transaction(lambda: self._with_cursor(create))

    def migrate(self) -> None:
        """Adds the ``record_class`` column to a database provisioned before it
        existed; does nothing once it is there. Run during provisioning."""
        self._transaction(lambda: self._with_cursor(self._migrate))

    def put(self, record: Record) -> None:
        """Admits a record in its own transaction, retrying a deadlock or
        serialization failure at most four times with bounded backoff."""
        self._retry(lambda: self._transaction(lambda: self.put_tx(self._conn, record)))

    def get(self, capsule_id: str) -> Record:
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        return self._transaction(lambda: self._read(self._conn, capsule_id, False), _SNAPSHOT)

    def purge(self, capsule_id: str) -> None:
        """Erases present originals. Requires only the record's existence in the
        namespace, not its integrity or signer."""
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        self._transaction(lambda: self._purge_tx(self._conn, capsule_id))

    def init_index(self, paths: Iterable[str]) -> None:
        """Provisions the tables as :meth:`init` does, then declares paths for
        the namespace and indexes its stored records. The same set again does
        nothing; a different set raises ``ConflictError``."""
        paths = normalize_paths(paths)
        self.init()
        self._declare(lambda: self._declare_tx(self._conn, paths))

    def reindex(self, paths: Iterable[str]) -> None:
        """Replaces the namespace's declared paths and rebuilds its index."""
        paths = normalize_paths(paths)
        self.init()
        self._declare(lambda: self._reindex_tx(self._conn, paths))

    def _declare(self, run: Callable[[], None]) -> None:
        def check(cursor: Any) -> None:
            self._lock_index(cursor, shared=False)
            # The tables may have changed since init committed.
            if _missing_tables(cursor):
                raise InvalidError("the artifact tables changed during provisioning; provision them explicitly")

        def locked() -> None:
            self._with_cursor(check)
            run()

        self._retry(lambda: self._transaction(locked))

    def find(
        self,
        where: Mapping[str, str] | None = None,
        since: str | None = None,
        after: str | None = None,
        limit: int = DEFAULT_FIND_LIMIT,
    ) -> Page:
        """Returns one page of IDs matching the query in admission order."""
        return self._transaction(lambda: self._find_tx(self._conn, where, since, after, limit), _SNAPSHOT)
