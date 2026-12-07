# SPDX-License-Identifier: Apache-2.0
"""Write a ``ledger.db`` ledger as ``docs/ledger-db.md`` describes, from the
lines of a ledger capsule-emit wrote today. capsule-emit has no ``ledger.db``
writer yet, so tests write one here: the CLL and artifact tables through those
libraries, the ``emit_*`` tables from the SQL in the document."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from cll.log import AppendInput
from cll.log import sql as cll_sql
from cll.log import sqlite as cll_sqlite

from capsule_emit.artifact.record import ArtifactError
from capsule_emit.artifact.sqlite import SqliteArtifactStore
from capsule_emit.ledger import NON_CAPSULE_KINDS, read_ledger_entries
from capsule_emit.legacy_ledger import _EPOCH, _line_time, checked_record

DOC = Path(__file__).resolve().parents[4] / "docs" / "ledger-db.md"


def emit_schema() -> str:
    (block,) = re.findall(r"```sql\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S)
    return block


def line_bytes(entry: dict) -> bytes:
    """The exact text capsule-emit writes for a ledger line."""
    return json.dumps(entry, separators=(",", ":")).encode("ascii")


def _record(entry: dict):
    """The artifact record for ``entry`` when it belongs in the store: signed,
    not bookkeeping, and rebuilding to the same line."""
    if entry.get("kind") in NON_CAPSULE_KINDS or "signature" not in entry:
        return None
    try:
        record = checked_record(entry["capsule_id"], entry)
    except ArtifactError:
        return None
    members = f',"signature":"{record.producer_envelope.hex()}","key_id":"{entry["key_id"]}"}}'
    rebuilt = record.capsule[:-1] + members.encode("ascii")
    return record if rebuilt == line_bytes(entry) else None


def create(root: Path) -> sqlite3.Connection:
    """An empty ``ledger.db`` in ``root``, in WAL mode."""
    root.mkdir(parents=True, exist_ok=True)
    db = root / "ledger.db"
    cll_sqlite.init(db, "ledger")
    conn = sqlite3.connect(db, isolation_level=None)
    SqliteArtifactStore(conn, "ledger", [b"\0" * 32]).init()
    conn.executescript(emit_schema())
    conn.execute("INSERT INTO emit_meta(key,value) VALUES('format_version','1')")
    return conn


def append(conn: sqlite3.Connection, entry: dict, *, consequential: bool = True) -> int:
    """One entry in one transaction; returns its ``seq``."""
    record = _record(entry)
    conn.execute("BEGIN IMMEDIATE")
    try:
        line = line_bytes(entry)
        if record is not None:
            key = bytes.fromhex(entry["key_id"])
            SqliteArtifactStore(conn, "ledger", [key]).put_tx(conn, record)
            conn.execute("INSERT OR IGNORE INTO emit_keys(public_key) VALUES(?)", (key,))
            line = None
        seq = cll_sql.append(
            conn.cursor(),
            "ledger",
            AppendInput(bytes.fromhex(entry["capsule_id"]), _line_time(1, entry) or _EPOCH),
        ).entry.seq
        conn.execute("INSERT INTO emit_leaves(seq,consequential,line) VALUES(?,?,?)", (seq, consequential, line))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return seq


def build(source: Path, root: Path, *, consequential: dict[str, bool] | None = None) -> Path:
    """``root/ledger.db`` holding the entries of the ledger at ``source``."""
    conn = create(root)
    try:
        for entry in read_ledger_entries(source):
            append(conn, entry, consequential=(consequential or {}).get(entry["capsule_id"], True))
    finally:
        conn.close()
    return root
