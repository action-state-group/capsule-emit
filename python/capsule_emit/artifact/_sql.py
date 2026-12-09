# SPDX-License-Identifier: Apache-2.0
"""Shared logic of the MySQL, PostgreSQL and SQLite artifact stores.

All use the same tables and the same statements as the Go and TypeScript
SQL backends (``docs/artifact-store.md``), so rows written by any language read
in the others. A dialect supplies the placeholder, timestamp expression,
duplicate-key test, locking clauses and transaction control.

The index extension's SQL lives here too, as in the Go module's
``artifact/internal/index/sql.go``: the declaration read, admission at put in
the same transaction, declaration with backfill, reindex and find.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from .index import Page, check_query, decode_paths, encode_paths, extract, normalize_paths, value_key
from .index import cursor as format_cursor
from .record import (
    CAPSULE,
    MAX_TOTAL,
    Artifact,
    ConflictError,
    CorruptError,
    InvalidError,
    NotFoundError,
    PurgedError,
    Record,
    StoreConfig,
    has_purged,
    storage_checksum,
    store_config,
    valid_id,
)


class SqlArtifactStore:
    """Base class; use the MySQL, PostgreSQL or SQLite store."""

    #: SQL that writes ``created_at`` on insert, or "" to use the column default.
    _created_at = ""
    #: SQL expression for ``purged_at``.
    _now = ""
    #: Counts the index tables; returns 3 once they exist.
    _index_tables_exist = ""
    #: End a SELECT that must see, and hold, the latest committed rows
    #: (MySQL FOR SHARE / FOR UPDATE; empty for SQLite, which serializes writers).
    _lock_shared = ""
    _lock_update = ""
    #: Starts an insert that skips rows already present.
    _insert_ignore = ""
    #: Ends the capsule insert where a duplicate must not raise (PostgreSQL
    #: aborts the transaction on a failed statement): no row means duplicate.
    _on_conflict = ""
    #: Whether the duplicate read takes a shared lock, because the failed insert
    #: already holds one (MySQL), or locks the record for update.
    _duplicate_read_shared = True
    #: Counts the record_class column; returns 1 once it exists.
    _class_column_exists = ""
    #: The statement ``migrate`` runs to add it.
    _add_class_column = ""
    #: Whether a column once seen stays: false where the caller's transaction
    #: can roll ``migrate`` back.
    _cache_class_column = True

    def __init__(
        self,
        connection: Any,
        namespace: str,
        trusted: Iterable[bytes] | None = None,
        *,
        admit: Iterable[str] = (),
        any_signer: bool = False,
        max_record_bytes: int = MAX_TOTAL,
        keys: Iterable[bytes] = (),
    ) -> None:
        if connection is None:
            raise InvalidError("store configuration")
        self._config = store_config(namespace, trusted, admit, any_signer, max_record_bytes, keys)
        self._namespace = namespace
        self._conn = connection
        # Set once the index tables are seen; a database provisioned before
        # they existed has no declaration until init_index runs.
        self._index_tables = False
        # Set once the record_class column is seen; a database provisioned
        # before it existed holds only capsule records until migrate runs.
        self._class_column = False

    @property
    def config(self) -> StoreConfig:
        return self._config

    def resolve_record_keys(self) -> None:
        """Also resolve a record's signature with the producer key it carries
        (:data:`~.record.PRODUCER_KEY`); the SQL ledger turns this on."""
        self._config = replace(self._config, record_keys=True)

    @property
    def namespace(self) -> str:
        return self._namespace

    # Dialect hooks -------------------------------------------------------

    def _sql(self, statement: str) -> str:
        """Rewrites ``?`` placeholders for the driver's paramstyle."""
        return statement

    def _is_duplicate(self, error: BaseException) -> bool:
        raise NotImplementedError

    def _lock_clause(self, lock: bool) -> str:
        return ""

    def _check_tx(self, tx: Any) -> None:
        """Refuses a handle a caller's transaction cannot use."""

    def _before_put(self, cursor: Any) -> None:
        """Runs inside put_tx's transaction before it inserts."""

    def _insert_index_record(self, cursor: Any, capsule_id: str, ts: Any) -> Any:
        """Returns the new admission number, or None if already indexed."""
        cursor.execute(
            self._sql(f"{self._insert_ignore} capsule_store_index_records (namespace,capsule_id,ts) VALUES(?,?,?)"),
            (self._namespace, capsule_id, ts),
        )
        return None if cursor.rowcount == 0 else cursor.lastrowid

    def _blob(self, value: Any) -> Any:
        """Converts a driver BLOB value to bytes; None stays None."""
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        raise CorruptError("content_bytes is not a BLOB")

    # Record class column ---------------------------------------------------

    def _has_class_column(self, cursor: Any) -> bool:
        if self._class_column:
            return True
        cursor.execute(self._class_column_exists)
        found = cursor.fetchone()[0] > 0
        self._class_column = found and self._cache_class_column
        return found

    def _is_duplicate_column(self, error: BaseException) -> bool:
        raise NotImplementedError

    def _migrate(self, cursor: Any) -> None:
        if self._has_class_column(cursor):
            return
        try:
            cursor.execute(self._add_class_column)
        except Exception as exc:  # another process migrated first
            if not self._is_duplicate_column(exc):
                raise

    # Contract ------------------------------------------------------------

    def _cursor(self, connection: Any) -> Any:
        return connection.cursor()

    def put_tx(self, tx: Any, record: Record) -> None:
        """Admits a record inside the caller's open transaction on ``tx`` (a
        connection to this store's database). Never commits or retries; on any
        error the caller rolls back the whole transaction."""
        if tx is None:
            raise InvalidError("transaction")
        prepared = self._config.prepare(record)
        checksum = storage_checksum(prepared)
        self._check_tx(tx)
        cursor = self._cursor(tx)
        try:
            self._before_put(cursor)
            duplicate = False
            try:
                columns = "namespace,capsule_id,capsule_bytes,producer_envelope,record_sha256"
                values = "?,?,?,?,?"
                parameters = [
                    self._namespace,
                    prepared.capsule_id,
                    prepared.capsule,
                    prepared.producer_envelope,
                    checksum,
                ]
                # A capsule record takes the column's default, so it is written
                # the same way before and after migrate.
                if prepared.record_class != CAPSULE:
                    if not self._has_class_column(cursor):
                        raise RuntimeError("capsule_store_capsules has no record_class column: run migrate()")
                    columns, values = columns + ",record_class", values + ",?"
                    parameters.append(prepared.record_class)
                if self._created_at:
                    columns, values = columns + ",created_at", values + "," + self._created_at
                cursor.execute(
                    self._sql(f"INSERT INTO capsule_store_capsules ({columns}) VALUES({values}){self._on_conflict}"),
                    tuple(parameters),
                )
                duplicate = bool(self._on_conflict) and cursor.rowcount == 0
            except Exception as exc:
                if not self._is_duplicate(exc):
                    raise
                duplicate = True
            if duplicate:
                # A failed MySQL INSERT leaves a shared lock on the record. Reading it FOR UPDATE
                # would upgrade that lock, and identical puts upgrading together deadlock.
                existing = self._read(tx, prepared.capsule_id, True, shared=self._duplicate_read_shared)
                if storage_checksum(existing) != checksum:
                    raise ConflictError("immutable record conflict") from None
                if has_purged(existing):
                    raise PurgedError("originals were purged") from None
                return
            columns = "namespace,capsule_id,name,digest_field,content_bytes,content_sha256,retention_state"
            values = "?,?,?,?,?,?,?"
            if self._created_at:
                columns, values = columns + ",created_at", values + "," + self._created_at
            for a in prepared.artifacts:
                cursor.execute(
                    self._sql(f"INSERT INTO capsule_store_artifacts ({columns}) VALUES({values})"),
                    (
                        self._namespace,
                        prepared.capsule_id,
                        a.name,
                        a.binding,
                        a.content,
                        a.content_sha256,
                        a.state,
                    ),
                )
            self._admit(cursor, prepared.capsule_id, prepared.capsule, prepared.record_class)
        finally:
            cursor.close()

    def get_tx(self, tx: Any, capsule_id: str, lock: bool = False) -> Record:
        """Reads inside the caller's open transaction on ``tx``. With ``lock``,
        the read serializes with concurrent writers of the same record."""
        if tx is None:
            raise InvalidError("transaction")
        self._check_tx(tx)
        return self._read(tx, capsule_id, lock)

    def _read(self, tx: Any, capsule_id: str, lock: bool, shared: bool = False) -> Record:
        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        lock_clause = self._lock_shared if shared else self._lock_clause(lock)
        cursor = self._cursor(tx)
        try:
            class_column = ",record_class" if self._has_class_column(cursor) else ""
            cursor.execute(
                self._sql(
                    f"SELECT capsule_bytes,producer_envelope,record_sha256{class_column} FROM capsule_store_capsules "
                    "WHERE namespace=? AND capsule_id=?" + lock_clause
                ),
                (self._namespace, capsule_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("capsule not found")
            capsule, envelope, expected, *stored_class = row
            record_class = stored_class[0] if stored_class else CAPSULE
            if not isinstance(record_class, str):
                raise CorruptError("record_class is not text")
            cursor.execute(
                self._sql(
                    "SELECT name,digest_field,content_bytes,content_sha256,retention_state "
                    "FROM capsule_store_artifacts WHERE namespace=? AND capsule_id=? ORDER BY name" + lock_clause
                ),
                (self._namespace, capsule_id),
            )
            artifacts = [
                Artifact(name=name, binding=binding, content=self._blob(content), content_sha256=sha, state=state)
                for name, binding, content, sha, state in cursor.fetchall()
            ]
        finally:
            cursor.close()
        record = Record(
            capsule_id=capsule_id,
            capsule=self._blob(capsule),
            producer_envelope=self._blob(envelope),
            artifacts=artifacts,
            record_class=record_class,
        )
        if storage_checksum(record) != expected:
            raise CorruptError("stored record integrity failure")
        self._config.verify(record)
        return record

    def _purge_tx(self, tx: Any, capsule_id: str) -> None:
        cursor = self._cursor(tx)
        try:
            cursor.execute(
                self._sql(
                    "SELECT capsule_id FROM capsule_store_capsules WHERE namespace=? AND capsule_id=?"
                    + self._lock_clause(True)
                ),
                (self._namespace, capsule_id),
            )
            if cursor.fetchone() is None:
                raise NotFoundError("capsule not found")
            cursor.execute(
                self._sql(
                    "UPDATE capsule_store_artifacts SET content_bytes=NULL,retention_state='purged',"
                    f"purged_at={self._now} WHERE namespace=? AND capsule_id=? AND retention_state='present'"
                ),
                (self._namespace, capsule_id),
            )
        finally:
            cursor.close()

    # Index extension ---------------------------------------------------------

    def _declared(self, cursor: Any, lock: str) -> list | None:
        """Reads the namespace's declaration, or None when there is none."""
        if not self._index_tables:
            cursor.execute(self._index_tables_exist)
            if cursor.fetchone()[0] < 3:
                return None
            self._index_tables = True
        cursor.execute(
            self._sql("SELECT paths FROM capsule_store_index_paths WHERE namespace=?" + lock), (self._namespace,)
        )
        row = cursor.fetchone()
        return None if row is None else decode_paths(row[0])

    def _admit(self, cursor: Any, capsule_id: str, capsule: bytes, record_class: str) -> None:
        """Indexes a record put_tx has just inserted, when the namespace
        declares paths, in the same transaction."""
        paths = self._declared(cursor, self._lock_shared)
        if paths is not None:
            self._index_add(cursor, paths, capsule_id, capsule, record_class)

    def _index_add(self, cursor: Any, paths: list, capsule_id: str, capsule: bytes, record_class: str) -> None:
        extracted = extract(capsule, paths, record_class)
        seq = self._insert_index_record(cursor, capsule_id, extracted.ts)
        if seq is None:
            return  # already indexed
        for path, value in extracted.entries:
            cursor.execute(
                self._sql("INSERT INTO capsule_store_index (namespace,path,value_sha256,seq) VALUES(?,?,?,?)"),
                (self._namespace, path, value_key(value), seq),
            )

    def _declare_tx(self, tx: Any, paths: list) -> None:
        """init_index's declaration, after the caller provisioned the tables."""
        normalized = normalize_paths(paths)
        cursor = self._cursor(tx)
        try:
            current = self._declared(cursor, self._lock_update)
            if current is not None:
                if current != normalized:
                    raise ConflictError(f"namespace already indexes {encode_paths(current)}")
                return
            cursor.execute(
                self._sql("INSERT INTO capsule_store_index_paths (namespace,paths) VALUES(?,?)"),
                (self._namespace, encode_paths(normalized)),
            )
            self._backfill(cursor, normalized)
        finally:
            cursor.close()

    def _reindex_tx(self, tx: Any, paths: list) -> None:
        """Replaces the declaration and rebuilds the index."""
        normalized = normalize_paths(paths)
        cursor = self._cursor(tx)
        try:
            # Lock the declaration first, so a concurrent put waits for the rebuild.
            try:
                self._declared(cursor, self._lock_update)
            except CorruptError:
                pass
            for table in ("capsule_store_index", "capsule_store_index_records", "capsule_store_index_paths"):
                cursor.execute(self._sql(f"DELETE FROM {table} WHERE namespace=?"), (self._namespace,))
            cursor.execute(
                self._sql("INSERT INTO capsule_store_index_paths (namespace,paths) VALUES(?,?)"),
                (self._namespace, encode_paths(normalized)),
            )
            self._backfill(cursor, normalized)
        finally:
            cursor.close()

    def _backfill(self, cursor: Any, paths: list) -> None:
        """Indexes the stored records in creation order. A record whose Capsule
        bytes no longer decode is left out; get reports it as corrupt."""
        class_column = ",record_class" if self._has_class_column(cursor) else ""
        cursor.execute(
            self._sql(
                f"SELECT capsule_id,capsule_bytes{class_column} FROM capsule_store_capsules WHERE namespace=? "
                "ORDER BY created_at,capsule_id" + self._lock_shared
            ),
            (self._namespace,),
        )
        rows = cursor.fetchall()
        for capsule_id, capsule, *stored_class in rows:
            record_class = stored_class[0] if stored_class else CAPSULE
            try:
                self._index_add(cursor, paths, capsule_id, self._blob(capsule), record_class)
            except CorruptError:
                continue

    def _find_tx(self, tx: Any, where: Any, since: Any, after: Any, limit: Any) -> Page:
        cursor = self._cursor(tx)
        try:
            paths = self._declared(cursor, "")
            if paths is None:
                raise InvalidError("no index paths declared")
            c = check_query(where, since, after, limit, paths)
            if not c.where:
                query = (
                    "SELECT r.seq,r.capsule_id FROM capsule_store_index_records r WHERE r.namespace=? AND r.seq>?"
                )
                args: list = [self._namespace, c.after]
            else:
                first_path, first_value = c.where[0]
                query = (
                    "SELECT r.seq,r.capsule_id FROM capsule_store_index i0 JOIN capsule_store_index_records r "
                    "ON r.seq=i0.seq WHERE i0.namespace=? AND i0.path=? AND i0.value_sha256=? AND i0.seq>?"
                )
                args = [self._namespace, first_path, value_key(first_value), c.after]
                for path, value in c.where[1:]:
                    query += (
                        " AND EXISTS (SELECT 1 FROM capsule_store_index i WHERE i.namespace=r.namespace"
                        " AND i.path=? AND i.value_sha256=? AND i.seq=r.seq)"
                    )
                    args += [path, value_key(value)]
            if c.since is not None:
                query += " AND r.ts>=?"
                args.append(c.since)
            query += " ORDER BY r.seq LIMIT ?"
            args.append(c.limit + 1)
            cursor.execute(self._sql(query), tuple(args))
            rows = cursor.fetchall()
        finally:
            cursor.close()
        page = Page(ids=[capsule_id for _, capsule_id in rows[: c.limit]])
        if len(rows) > c.limit:
            page.next = format_cursor(rows[c.limit - 1][0])
        return page
