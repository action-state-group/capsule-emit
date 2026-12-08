# SPDX-License-Identifier: Apache-2.0
"""The SQL ledger (``docs/ledger.md``) as the ledger lines every existing
reader takes, through :class:`capsule_emit.sql_ledger.SqlLedger` only.

A locator names a SQL ledger when it is a directory holding ``ledger.db`` or a
``mysql://user:password@host/database#name`` URL. A URL carries a password, so
it is never turned into a ``Path``, put in an error or logged.
"""
from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from cll.log import MAX_SCAN_LIMIT, CllState, Entry

from .artifact.record import ENTRY, NotFoundError, Record, _StrictJSONError, decode_strict_json, valid_id
from .ledger import CHECKPOINT_STAMP_KIND, NON_CAPSULE_KINDS, UNREADABLE_ENTRY_KIND, WITNESS_BACKFILL_KIND
from .sql_ledger import DATABASE_FILE, RefusedError, SqlLedger, _is_bookkeeping

__all__ = [
    "ProofLog",
    "Row",
    "decode_row",
    "refuse_write",
    "display",
    "is_sql_ledger",
    "is_url",
    "ledger_loader",
    "line_of",
    "open_for_read",
    "read_entries",
    "read_rows",
]


@dataclass(frozen=True)
class Row:
    """One position: its leaf value and the ledger line, as bytes."""

    seq: int
    capsule_id: str
    record: Record
    raw: bytes


def is_url(locator: str | os.PathLike) -> bool:
    return os.fspath(locator).startswith("mysql://")


def is_sql_ledger(locator: str | os.PathLike) -> bool:
    """A directory with an older ledger's manifest is that ledger, not this one."""
    text = os.fspath(locator)
    if is_url(text):
        return True
    directory = Path(text)
    return (directory / DATABASE_FILE).is_file() and not (directory / "manifest.json").exists()


def display(locator: str | os.PathLike) -> str:
    """The locator as a message may show it: a URL only by its ledger name."""
    text = os.fspath(locator)
    if not is_url(text):
        return text
    name = text.partition("#")[2]
    return f"the MySQL ledger {name!r}"


@contextlib.contextmanager
def open_for_read(locator: str | os.PathLike) -> Iterator[SqlLedger]:
    """The ledger at ``locator``, provisioning nothing."""
    text = os.fspath(locator)
    name = None
    if is_url(text):
        text, _, name = text.partition("#")
        if not name:
            raise RefusedError("a database URL names its ledger after '#'")
    with SqlLedger.open(text, name, create=False) as ledger:
        yield ledger


def line_of(record_class: str, capsule: bytes, envelope: bytes) -> bytes:
    """The line a record was written from: an ``entry``'s bytes as stored; a
    capsule with its inline ``signature`` and ``key_id`` restored from the
    envelope."""
    if record_class == ENTRY or not envelope:
        return bytes(capsule)
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    value = decode_strict_json(bytes(capsule))
    checked = verify_producer_envelope(value["capsule_id"], bytes(envelope))
    value["signature"] = bytes(envelope).hex()
    if checked.public_key is not None:
        value["key_id"] = checked.public_key.hex()
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def read_rows(ledger: SqlLedger, *, upto: int | None = None) -> Iterator[Row]:
    """Every position up to ``upto`` (the count at the call), in order."""
    bound = ledger.count() if upto is None else upto
    after = 0
    while after < bound:
        page = ledger.entries(after, min(MAX_SCAN_LIMIT, bound - after))
        if not page:
            return
        for position in page:
            record = position.record
            yield Row(
                position.seq,
                record.capsule_id,
                record,
                line_of(record.record_class, record.capsule, record.producer_envelope),
            )
        after = page[-1].seq


def decode_row(row: Row) -> dict | None:
    """The row's line as a ledger entry, or ``None`` when it is not one: not a
    JSON object, an ``entry`` that names another id than its position, or a
    checkpoint stamp or witness backfill that is malformed or does not bind its
    content (``docs/ledger.md``)."""
    try:
        value = decode_strict_json(row.raw)
    except _StrictJSONError:
        return None
    if not isinstance(value, dict) or value.get("capsule_id") != row.capsule_id:
        return None
    kind = value.get("kind")
    if row.record.record_class != ENTRY:
        # A record the store checked as a capsule is never bookkeeping.
        return None if kind in NON_CAPSULE_KINDS else value
    if kind in (CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND) and not _is_bookkeeping(row.record):
        return None
    return value


def read_entries(locator: str | os.PathLike) -> list[dict]:
    """Every position's entry, in order. One that does not decode is reported
    with its position and stands as an ``unreadable_entry``, so later entries
    keep their positions."""
    import logging

    entries = []
    with open_for_read(locator) as ledger:
        for row in read_rows(ledger):
            value = decode_row(row)
            if value is None:
                logging.getLogger(__name__).warning(
                    "position %d of %s is not a readable entry", row.seq, display(locator)
                )
                value = {"capsule_id": row.capsule_id, "kind": UNREADABLE_ENTRY_KIND}
            entries.append(value)
    return entries


def ledger_loader(directory: str) -> Iterator[dict]:
    """The ``agent_action_capsule.ledger_loaders`` entry point, which
    ``agent-action-capsule verify --store`` reads a ``ledger.db`` directory
    with: one mapping per position, ``class`` and ``line``, or a ``refusal``
    for a position :func:`decode_row` does not take. A ledger that cannot be
    read raises."""
    with open_for_read(directory) as ledger:
        for row in read_rows(ledger):
            found = {"position": row.seq, "id": row.capsule_id}
            if decode_row(row) is None:
                found["refusal"] = (
                    "not an entry naming this id, or a checkpoint stamp or witness backfill "
                    "that is malformed or does not bind its content"
                )
            else:
                found["class"] = row.record.record_class
                found["line"] = row.raw
            yield found


def refuse_write(locator: str | os.PathLike) -> None:
    """This release writes no SQL ledger from ``seal()`` and the other ledger
    writers; refuse before a path or file is made from the locator."""
    text = os.fspath(locator)
    looks_like_url = text.lstrip().lower().startswith(("mysql:", "postgres:", "postgresql:"))
    if looks_like_url or is_sql_ledger(text):
        from .ledger_store import LedgerLayoutError

        shown = "a database URL" if looks_like_url else text
        raise LedgerLayoutError(f"{shown}: writing a SQL ledger is not supported yet")


class ProofLog:
    """``bundle``'s proof source over a SQL ledger: its CLL entries and
    checkpoint state, and each record checked as ``LegacyLedger.get`` checks
    a line."""

    def __init__(self, locator: str | os.PathLike) -> None:
        self._context = open_for_read(locator)
        self._ledger = self._context.__enter__()

    def close(self) -> None:
        self._context.__exit__(None, None, None)

    def scan_entries(self, after_seq: int, limit: int) -> list:
        return [
            Entry(p.seq, bytes.fromhex(p.record.capsule_id), p.appended_at)
            for p in self._ledger.entries(after_seq, limit)
        ]

    def load_cll(self) -> CllState:
        """The log's checkpoint state; when this chain has published none, the
        latest stamp it holds, rebuilt and checked against its signed root."""
        state = self._ledger.checkpoint_state()
        if state.checkpoint is not None:
            return state
        values, cose = [], None
        for row in read_rows(self._ledger):
            values.append(bytes.fromhex(row.capsule_id))
            value = decode_row(row)
            if value is not None and value.get("kind") == CHECKPOINT_STAMP_KIND:
                cose = value.get("checkpoint_cose") or cose
        if cose is None:
            return state
        from .legacy_ledger import _cll_state_at

        return _cll_state_at(values, bytes.fromhex(cose))

    def get(self, capsule_id: str) -> Record:
        from .legacy_ledger import _is_record, checked_record

        if not valid_id(capsule_id):
            raise ValueError("capsule id")
        record = self._ledger.get(capsule_id)
        value = decode_strict_json(line_of(record.record_class, record.capsule, record.producer_envelope))
        if not isinstance(value, dict) or not _is_record(value):
            raise NotFoundError("capsule not found")
        return checked_record(capsule_id, value)
