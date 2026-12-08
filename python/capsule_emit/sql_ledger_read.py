# SPDX-License-Identifier: Apache-2.0
"""The SQL ledger (``docs/ledger.md``) as the ledger lines every existing
reader takes, through :class:`capsule_emit.sql_ledger.SqlLedger` only.

A locator names a SQL ledger when it is a directory holding ``ledger.db`` or a
``mysql://user:password@host/database#name`` (or ``postgres://``) URL. A URL carries a password, so
it is never turned into a ``Path``, put in an error or logged.
"""
from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from cll.log import MAX_SCAN_LIMIT, CllState

from ._locator import display, is_url
from .artifact.record import (
    ENTRY,
    ArtifactError,
    NotFoundError,
    Record,
    _StrictJSONError,
    decode_strict_json,
    valid_id,
)
from .ledger import CHECKPOINT_STAMP_KIND, NON_CAPSULE_KINDS, UNREADABLE_ENTRY_KIND, WITNESS_BACKFILL_KIND
from .sql_ledger import DATABASE_FILE, CorruptLedgerError, RefusedError, SqlLedger, _is_bookkeeping

__all__ = [
    "ProofLog",
    "Row",
    "decode_row",
    "refuse_checkpoint",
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


def is_sql_ledger(locator: str | os.PathLike) -> bool:
    """A directory with an older ledger's manifest is that ledger, not this one."""
    text = os.fspath(locator)
    if is_url(text):
        return True
    directory = Path(text)
    return (directory / DATABASE_FILE).is_file() and not (directory / "manifest.json").exists()


@contextlib.contextmanager
def open_for_read(locator: str | os.PathLike) -> Iterator[SqlLedger]:
    """The ledger at ``locator``, for a read or an append, provisioning
    nothing."""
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
        bound, after = ledger.count(), 0
        while after < bound:
            page = ledger.scan_entries(after, min(MAX_SCAN_LIMIT, bound - after))
            if not page:
                raise CorruptLedgerError(f"no entry after position {after}")
            for entry in page:
                after = entry.seq
                yield _loaded(ledger, entry.seq, entry.value.hex())


def _loaded(ledger: SqlLedger, seq: int, capsule_id: str) -> dict:
    found = {"position": seq, "id": capsule_id}
    try:
        record = ledger.get(capsule_id)
        row = Row(seq, capsule_id, record, line_of(record.record_class, record.capsule, record.producer_envelope))
    except (ArtifactError, CorruptLedgerError, ValueError, KeyError, TypeError) as exc:  # this position only
        found["refusal"] = f"the stored record does not read: {type(exc).__name__}"
        return found
    if decode_row(row) is None:
        found["refusal"] = (
            "not an entry naming this id, or a checkpoint stamp or witness backfill "
            "that is malformed or does not bind its content"
        )
    else:
        found["class"] = record.record_class
        found["line"] = row.raw
    return found


def record_classes(locator: str | os.PathLike) -> dict[str, str]:
    """Each entry's stored record class, by id."""
    with open_for_read(locator) as ledger:
        return {row.capsule_id: row.record.record_class for row in read_rows(ledger)}


def refuse_checkpoint(locator: str | os.PathLike) -> None:
    """No checkpoint is cut on a SQL ledger yet; refuse before a path or file
    is made from the locator."""
    text = os.fspath(locator)
    if is_sql_ledger(text):
        from .ledger_store import LedgerLayoutError

        raise LedgerLayoutError(f"{display(text)}: checkpointing a SQL ledger is not supported yet")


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
        return self._ledger.scan_entries(after_seq, limit)

    def load_cll(self) -> CllState:
        """The log's checkpoint state; when this chain has published none, the
        latest stamp the entries reach, rebuilt and checked against its signed
        root."""
        state = self._ledger.checkpoint_state()
        if state.checkpoint is not None:
            return state
        values, statements = [], []
        for row in read_rows(self._ledger):
            values.append(bytes.fromhex(row.capsule_id))
            value = decode_row(row)
            if value is not None and value.get("kind") == CHECKPOINT_STAMP_KIND and value.get("checkpoint_cose"):
                statements.append(bytes.fromhex(value["checkpoint_cose"]))
        from .legacy_ledger import _cll_state_at

        for cose in reversed(statements):
            try:
                return _cll_state_at(values, cose)
            except ValueError:  # covers more than the entries hold
                continue
        return state

    def get(self, capsule_id: str) -> Record:
        from .legacy_ledger import _is_record, checked_record

        if not valid_id(capsule_id):
            raise ValueError("capsule id")
        record = self._ledger.get(capsule_id)
        try:
            value = decode_strict_json(line_of(record.record_class, record.capsule, record.producer_envelope))
        except _StrictJSONError:
            value = None
        if not isinstance(value, dict) or value.get("capsule_id") != capsule_id or not _is_record(value):
            raise NotFoundError("capsule not found")
        return checked_record(capsule_id, value)
