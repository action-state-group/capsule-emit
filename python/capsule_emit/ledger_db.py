# SPDX-License-Identifier: Apache-2.0
"""Read a ``ledger.db`` ledger directory (capsule-emit#633; ``docs/ledger-db.md``).

Read only: nothing here writes the database. Every read is one SQLite read
transaction on a ``mode=ro`` connection, takes no writer lock, and returns the
ledger lines in leaf order, as the other ledger layouts hold them, so the
callers decode and verify them unchanged.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from cll.log import CorruptError as LogCorruptError

from .ledger_store import LedgerLayoutError

__all__ = [
    "DB_FILENAME",
    "FORMAT_VERSION",
    "LedgerDbCorruptError",
    "LedgerDbError",
    "LedgerDbLog",
    "Leaf",
    "is_ledger_db",
    "read_entries",
    "read_leaves",
    "refuse_write",
    "snapshot",
]

DB_FILENAME = "ledger.db"
FORMAT_VERSION = "1"
#: The CLL log and the artifact store namespace a ledger.db uses.
LOG_ID = "ledger"
NAMESPACE = "ledger"

_BUSY_SECONDS = 5.0


class LedgerDbError(LedgerLayoutError):
    """A ``ledger.db`` that cannot be read."""


class LedgerDbCorruptError(LedgerDbError, LogCorruptError):
    """A ``ledger.db`` that contradicts its own format, such as a leaf with no
    body."""


@dataclass(frozen=True)
class Leaf:
    """One leaf: its position, its ledger line and its ``consequential`` flag."""

    seq: int
    raw: bytes
    consequential: bool


def is_ledger_db(path: str | os.PathLike) -> bool:
    """Whether ``path`` is a directory holding a ``ledger.db``. Such a
    directory is read from that file, whatever else it holds."""
    return Path(path, DB_FILENAME).is_file()


def refuse_write(path: str | os.PathLike) -> None:
    """Raises :class:`LedgerDbError` when ``path`` is a ``ledger.db`` ledger,
    or an SQLite file such as the ``ledger.db`` itself, which nothing here
    writes. Every write entry point calls it before it
    resolves a signer (which may create a key), writes a file or contacts a
    witness, so a refused call has no effect; a directory also holding an old
    ledger store is refused too, so one ledger has one write target."""
    if is_ledger_db(path) or _is_sqlite_file(path):
        raise LedgerDbError(f"{path} is a ledger.db ledger, which this capsule-emit reads but does not write")


def _is_sqlite_file(path: str | os.PathLike) -> bool:
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False  # the write itself reports what is wrong with the file


def _connect(db: Path, *, immutable: bool) -> sqlite3.Connection:
    uri = f"file:{quote(str(db))}?mode=ro" + ("&immutable=1" if immutable else "")
    conn = sqlite3.connect(uri, uri=True, timeout=_BUSY_SECONDS, isolation_level=None)
    try:
        conn.execute("BEGIN")
        # The first read starts the transaction and opens the WAL.
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
    except BaseException:
        conn.close()
        raise
    return conn


def _file_state(db: Path) -> tuple[int, int, int]:
    stat = db.stat()
    return stat.st_ino, stat.st_size, stat.st_mtime_ns


@contextlib.contextmanager
def _read_transaction(root: Path) -> Iterator[sqlite3.Connection]:
    """A connection holding one read transaction over ``root/ledger.db``. A
    copy on read-only media, where SQLite cannot create the files a WAL reader
    needs, is opened with ``immutable=1``, and only when there is no ``-wal``
    file (with one, that would silently skip committed records) and the
    directory cannot be written (in a writable one a writer may be starting).
    Another user may still be able to write it, so what such a connection
    read is refused if a ``-wal`` appeared or the file changed meanwhile."""
    db = Path(os.path.realpath(root / DB_FILENAME))
    wal = db.with_name(db.name + "-wal")
    unlocked = None  # the file as it was, when read with immutable=1
    try:
        conn = _connect(db, immutable=False)
    except sqlite3.OperationalError as exc:
        message = str(exc).lower()
        if (
            "locked" in message
            or "busy" in message
            or wal.exists()
            or os.access(db.parent, os.W_OK)
        ):
            raise LedgerDbError(f"{db}: cannot open for reading: {exc}") from exc
        unlocked = _file_state(db)
        conn = _connect(db, immutable=True)
    try:
        yield conn
        if unlocked is not None and (wal.exists() or _file_state(db) != unlocked):
            raise LedgerDbError(f"{db}: written to while it was read without locks; read it again")
    finally:
        conn.close()


def read_leaves(root: str | os.PathLike) -> list[Leaf]:
    """Every leaf of the ledger at ``root``, in order, from one read
    transaction. Inside :func:`snapshot` for the same ledger, the pinned read."""
    root = Path(root)
    pinned = _pinned.get()
    if pinned is not None and pinned[0] == os.path.realpath(root):
        return pinned[1]
    try:
        with _read_transaction(root) as conn:
            return _leaves(conn, root)
    except sqlite3.Error as exc:
        raise LedgerDbError(f"{root / DB_FILENAME}: cannot read: {exc}") from exc


def _leaves(conn: sqlite3.Connection, root: Path) -> list[Leaf]:
    db = root / DB_FILENAME
    tables = {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "emit_meta" not in tables:
        raise LedgerDbError(f"{db} is not a capsule-emit ledger: it has no emit_meta table")
    row = conn.execute("SELECT value FROM emit_meta WHERE key='format_version'").fetchone()
    if row is None or row[0] != FORMAT_VERSION:
        found = "none" if row is None else repr(row[0])
        raise LedgerDbError(f"{db}: format_version {found} is not one this capsule-emit reads ({FORMAT_VERSION!r})")

    bodies = {
        seq: (consequential, line)
        for seq, consequential, line in conn.execute("SELECT seq,consequential,line FROM emit_leaves")
    }
    entries = conn.execute("SELECT seq,value FROM cll_entries WHERE log_id=? ORDER BY seq", (LOG_ID,)).fetchall()

    leaves: list[Leaf] = []
    for expected, (seq, value) in enumerate(entries, start=1):
        if seq != expected or not isinstance(value, bytes) or len(value) != 32:
            raise LedgerDbCorruptError(f"{db}: the log's entries are not dense 32-byte leaves at seq={expected}")
        capsule_id = value.hex()
        if seq not in bodies:
            raise LedgerDbCorruptError(f"{db}: leaf seq={seq} ({capsule_id}) has no body: no emit_leaves row")
        consequential, line = bodies.pop(seq)
        raw = _record_line(conn, db, seq, capsule_id) if line is None else _stored_line(db, seq, capsule_id, line)
        leaves.append(Leaf(seq, raw, bool(consequential)))
    if bodies:
        raise LedgerDbCorruptError(f"{db}: emit_leaves holds seq={min(bodies)}, which is no leaf of the log")
    return leaves


def _stored_line(db: Path, seq: int, capsule_id: str, line: object) -> bytes:
    if not isinstance(line, bytes) or b"\n" in line:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not one line of bytes")
    try:
        obj = json.loads(line.decode("utf-8"))
    except ValueError as exc:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not JSON: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("capsule_id") != capsule_id:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not the line of capsule_id {capsule_id}")
    return line


def _record_line(conn: sqlite3.Connection, db: Path, seq: int, capsule_id: str) -> bytes:
    """The ledger line of an artifact record: its capsule bytes with the
    Producer Envelope put back as ``signature`` and ``key_id``."""
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    from .artifact.record import Artifact, Record, storage_checksum

    row = conn.execute(
        "SELECT capsule_bytes,producer_envelope,record_sha256 FROM capsule_store_capsules "
        "WHERE namespace=? AND capsule_id=?",
        (NAMESPACE, capsule_id),
    ).fetchone()
    if row is None:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq} ({capsule_id}) has no body: no artifact record")
    capsule, envelope, checksum = row
    artifacts = [
        # No content_bytes: a ledger line holds no original, and the checksum
        # commits each one by its stored digest.
        Artifact(name=name, binding=binding, content_sha256=sha, state=state)
        for name, binding, sha, state in conn.execute(
            "SELECT name,digest_field,content_sha256,retention_state FROM capsule_store_artifacts "
            "WHERE namespace=? AND capsule_id=? ORDER BY name",
            (NAMESPACE, capsule_id),
        )
    ]
    damaged = f"{db}: leaf seq={seq}: the artifact record {capsule_id} is damaged"
    if not isinstance(capsule, bytes) or not isinstance(envelope, bytes):
        raise LedgerDbCorruptError(damaged)
    if storage_checksum(Record(capsule_id, capsule, envelope, artifacts)) != checksum:
        raise LedgerDbCorruptError(damaged + ": its checksum does not match")
    signer = verify_producer_envelope(capsule_id, envelope)
    if signer.public_key is None:
        raise LedgerDbCorruptError(damaged + ": its envelope does not verify")
    if not capsule.startswith(b"{") or not capsule.endswith(b"}") or b"\n" in capsule:
        raise LedgerDbCorruptError(damaged + ": its capsule is not one JSON object on one line")
    try:
        obj = json.loads(capsule.decode("utf-8"))
    except ValueError as exc:
        raise LedgerDbCorruptError(damaged + f": its capsule is not JSON: {exc}") from exc
    if obj.get("capsule_id") != capsule_id:
        raise LedgerDbCorruptError(damaged + ": its capsule is of another capsule_id")
    members = f'"signature":"{envelope.hex()}","key_id":"{signer.public_key.hex()}"'.encode("ascii")
    return capsule[:-1] + b"," + members + b"}"


def read_entries(root: str | os.PathLike) -> list[dict]:
    """:func:`read_leaves` as the ledger-line dicts the other layouts return."""
    entries = []
    for leaf in read_leaves(root):
        try:
            entries.append(json.loads(leaf.raw.decode("utf-8")))
        except ValueError as exc:
            raise LedgerDbCorruptError(f"{Path(root) / DB_FILENAME}: leaf seq={leaf.seq} is not JSON: {exc}") from exc
    return entries


#: (real path, leaves) of the ledger an answer in progress is reading.
_pinned: contextvars.ContextVar[tuple[str, list[Leaf]] | None] = contextvars.ContextVar(
    "capsule_emit_ledger_db_snapshot", default=None
)


@contextlib.contextmanager
def snapshot(path: str | os.PathLike) -> Iterator[None]:
    """Every read of the ``ledger.db`` at ``path`` inside this block returns
    the same read transaction's leaves, so an answer built from several reads
    describes one moment. Does nothing for any other ledger layout."""
    if not is_ledger_db(path):
        yield
        return
    token = _pinned.set((os.path.realpath(path), read_leaves(path)))
    try:
        yield
    finally:
        _pinned.reset(token)


class LedgerDbLog:
    """A ``ledger.db`` as the two inputs of
    ``agent_action_capsule.bundle.proof_source_from_cll(log, log)``: the entry
    log with its checkpoint state, and a record store that resolves records in
    both body places. Read once, when opened."""

    def __init__(self, root: str | os.PathLike) -> None:
        from cll.log import Entry

        from .legacy_ledger import _EPOCH, _is_record, _line_time

        self._entries: list = []
        self._lines: list[dict] = []
        self._raw: list[bytes] = []
        self._records: dict[str, int] = {}
        previous = _EPOCH
        with snapshot(root):
            raws = [leaf.raw for leaf in read_leaves(root)]
            entries = read_entries(root)
        for seq, (raw, obj) in enumerate(zip(raws, entries), start=1):
            self._raw.append(raw)
            previous = _line_time(seq, obj) or previous
            self._entries.append(Entry(seq, bytes.fromhex(obj["capsule_id"]), previous))
            self._lines.append(obj)
            if _is_record(obj):
                self._records[obj["capsule_id"]] = seq - 1

    def scan_entries(self, after_seq: int, limit: int) -> list:
        from cll.log.engine import check_scan

        check_scan(after_seq, limit)
        return self._entries[after_seq : after_seq + limit]

    def load_cll(self):
        """The checkpoint state of the newest stamp that verifies, as
        ``LegacyLedger.load_cll`` derives it."""
        from cll.log import CllState

        from . import ledger as _ledger
        from .legacy_ledger import _cll_state_at

        values = [entry.value for entry in self._entries]
        for obj in reversed(self._lines):
            if obj.get("kind") != _ledger.CHECKPOINT_STAMP_KIND:
                continue
            try:
                return _cll_state_at(values, bytes.fromhex(obj.get("checkpoint_cose") or ""))
            except (TypeError, ValueError):
                continue
        return CllState()

    def get(self, capsule_id: str):
        from .artifact.record import (
            InvalidError,
            NotFoundError,
            _StrictJSONError,
            decode_strict_json,
            valid_id,
        )
        from .legacy_ledger import checked_record

        if not valid_id(capsule_id):
            raise InvalidError("capsule id")
        index = self._records.get(capsule_id)
        if index is None:
            raise NotFoundError("capsule not found")
        # Decoded strictly from the line's bytes, as LegacyLedger.get does.
        try:
            obj = decode_strict_json(self._raw[index])
        except _StrictJSONError as exc:
            raise InvalidError(f"capsule verification: {exc}") from exc
        return checked_record(capsule_id, obj)
