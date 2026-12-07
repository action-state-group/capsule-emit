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
import hashlib
import json
import os
import sqlite3
import sys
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
    except OSError as exc:  # a file that cannot be checked is not written
        raise LedgerDbError(f"{path}: cannot read it to check it is not a database: {exc}") from exc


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


_MOUNTINFO = "/proc/self/mountinfo"


def _on_read_only_media(db: Path) -> bool:
    """Whether ``db`` is on a read-only filesystem, the one case where nothing
    can write it: permission bits do not say, because of ACLs and owners."""
    # The file itself: it can be mounted on its own, apart from its directory.
    if not hasattr(os, "statvfs") or not os.statvfs(db).f_flag & os.ST_RDONLY:
        return False
    return not sys.platform.startswith("linux") or _superblock_read_only(db.stat().st_dev)


def _superblock_read_only(device: int) -> bool:
    """Linux sets ``ST_RDONLY`` on a read-only bind mount too, whose files are
    still written through the other mount: the filesystem's own options say
    whether it is read-only. ``False`` when that cannot be told."""
    key = f"{os.major(device)}:{os.minor(device)}"
    try:
        with open(_MOUNTINFO, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                fields = line.split()
                if len(fields) > 3 and fields[2] == key:
                    return "ro" in fields[-1].split(",")  # the superblock options come last
    except OSError:
        pass
    return False


@contextlib.contextmanager
def _read_transaction(root: Path) -> Iterator[sqlite3.Connection]:
    """A connection holding one read transaction over ``root/ledger.db``. A
    copy on read-only media, where SQLite cannot create the files a WAL reader
    needs, is opened with ``immutable=1``: only on a read-only filesystem,
    since such a connection takes no locks, and only when there is no ``-wal``
    file (with one, that would silently skip committed records)."""
    db = Path(os.path.realpath(root / DB_FILENAME))
    try:
        conn = _connect(db, immutable=False)
    except sqlite3.OperationalError as exc:
        message = str(exc).lower()
        if "locked" in message or "busy" in message or db.with_name(db.name + "-wal").exists() or not _on_read_only_media(db):
            raise LedgerDbError(
                f"{db}: cannot open for reading: {exc}. A reader needs to write the -wal and -shm files "
                "beside it, unless the filesystem itself is read-only"
            ) from exc
        conn = _connect(db, immutable=True)
    try:
        yield conn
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


def _json_line(line: bytes) -> object:
    """``line`` as UTF-8 JSON with no repeated member name and no NaN or
    Infinity; raises ``ValueError`` otherwise."""
    from .artifact.record import _reject_constant, _reject_duplicates

    try:
        return json.loads(line.decode("utf-8"), object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc


def _stored_line(db: Path, seq: int, capsule_id: str, line: object) -> bytes:
    if not isinstance(line, bytes) or b"\n" in line:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not one line of bytes")
    try:
        obj = _json_line(line)
    except ValueError as exc:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not JSON: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("capsule_id") != capsule_id:
        raise LedgerDbCorruptError(f"{db}: leaf seq={seq}: emit_leaves.line is not the line of capsule_id {capsule_id}")
    return line


def _artifact_matches(content: object, sha: str, state: str) -> bool:
    """The storage checksum commits no content and counts purged as present,
    so each artifact's state and bytes are checked on their own."""
    from .artifact.record import NEVER_RETAINED, PRESENT, PURGED, valid_id

    if state == PRESENT:
        return isinstance(content, bytes) and hashlib.sha256(content).hexdigest() == sha
    if state == PURGED:
        return content is None and valid_id(sha)
    return state == NEVER_RETAINED and content is None and sha == ""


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
    rows = conn.execute(
        "SELECT name,digest_field,content_bytes,content_sha256,retention_state FROM capsule_store_artifacts "
        "WHERE namespace=? AND capsule_id=? ORDER BY name",
        (NAMESPACE, capsule_id),
    ).fetchall()
    damaged = f"{db}: leaf seq={seq}: the artifact record {capsule_id} is damaged"
    if not isinstance(capsule, bytes) or not isinstance(envelope, bytes):
        raise LedgerDbCorruptError(damaged)
    artifacts = []
    for name, binding, content, sha, state in rows:
        if not all(isinstance(v, str) for v in (name, binding, sha, state)) or not _artifact_matches(content, sha, state):
            raise LedgerDbCorruptError(damaged + f": the artifact {name!r} does not match its state and content_sha256")
        # No content: a ledger line holds no original.
        artifacts.append(Artifact(name=name, binding=binding, content_sha256=sha, state=state))
    if storage_checksum(Record(capsule_id, capsule, envelope, artifacts)) != checksum:
        raise LedgerDbCorruptError(damaged + ": its checksum does not match")
    signer = verify_producer_envelope(capsule_id, envelope)
    if signer.public_key is None:
        raise LedgerDbCorruptError(damaged + ": its envelope does not verify")
    if not capsule.startswith(b"{") or not capsule.endswith(b"}") or b"\n" in capsule:
        raise LedgerDbCorruptError(damaged + ": its capsule is not one JSON object on one line")
    try:
        obj = _json_line(capsule)
    except ValueError as exc:
        raise LedgerDbCorruptError(damaged + f": its capsule is not JSON: {exc}") from exc
    if obj.get("capsule_id") != capsule_id:
        raise LedgerDbCorruptError(damaged + ": its capsule is of another capsule_id")
    if "signature" in obj or "key_id" in obj:  # the line would repeat them
        raise LedgerDbCorruptError(damaged + ": its capsule has its own signature or key_id member")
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
