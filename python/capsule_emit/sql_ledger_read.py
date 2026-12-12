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
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from cll.log import MAX_SCAN_LIMIT, CllState
from cll.log import CorruptError as LogCorruptError

from ._locator import display, is_url
from .artifact.record import (
    ENTRY,
    PADDING_RECORD_TYPE,
    ArtifactError,
    NotFoundError,
    Record,
    _StrictJSONError,
    decode_strict_json,
    producer_keys,
    valid_id,
)
from .keys import producer_key_id, verify_producer
from .ledger import (
    CHECKPOINT_STAMP_KIND,
    DISCLOSURE_RECORD_KIND,
    NON_CAPSULE_KINDS,
    UNREADABLE_ENTRY_KIND,
    WITNESS_BACKFILL_KIND,
)
from .sql_ledger import DATABASE_FILE, CorruptLedgerError, RefusedError, SqlLedger, _is_bookkeeping

if TYPE_CHECKING:
    from .legacy_ledger import LedgerLeaves

__all__ = [
    "ProofLog",
    "Row",
    "check_line_content",
    "decode_row",
    "display",
    "is_sql_ledger",
    "is_url",
    "ledger_loader",
    "line_of",
    "open_for_read",
    "read_classified",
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
    keys: tuple = ()


def is_sql_ledger(locator: str | os.PathLike) -> bool:
    """A directory with an older ledger's manifest is that ledger, not this one."""
    text = os.fspath(locator)
    if is_url(text):
        return True
    directory = Path(text)
    return (directory / DATABASE_FILE).is_file() and not (directory / "manifest.json").exists()


@contextlib.contextmanager
def open_for_read(locator: str | os.PathLike, *, keys: Iterable[bytes] = ()) -> Iterator[SqlLedger]:
    """The ledger at ``locator``, for a read or an append, provisioning
    nothing. ``keys`` resolve ML-DSA signatures beside the records' own."""
    text = os.fspath(locator)
    name = None
    if is_url(text):
        text, _, name = text.partition("#")
        if not name:
            raise RefusedError("a database URL names its ledger after '#'")
    with SqlLedger.open(text, name, create=False, keys=keys) as ledger:
        yield ledger


def line_of(record_class: str, capsule: bytes, envelope: bytes, keys: Iterable[bytes] = ()) -> bytes:
    """The line a record was written from: an ``entry``'s bytes as stored; a
    capsule with its inline ``signature`` and ``key_id`` restored from the
    envelope. ``keys`` resolve an ML-DSA one, whose ``key_id`` is its
    ``kid``."""
    if record_class == ENTRY or not envelope:
        return bytes(capsule)
    value = decode_strict_json(bytes(capsule))
    checked = verify_producer(value["capsule_id"], bytes(envelope), keys)
    value["signature"] = bytes(envelope).hex()
    if checked.public_key is not None:
        value["key_id"] = producer_key_id(checked)
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def _line(ledger: SqlLedger, record: Record) -> bytes:
    keys = [*ledger.keys, *producer_keys(record)]
    return line_of(record.record_class, record.capsule, record.producer_envelope, keys)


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
            yield Row(position.seq, record.capsule_id, record, _line(ledger, record), ledger.keys)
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
    if kind in (CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND) and not _is_bookkeeping(row.record, row.keys):
        return None
    return value


def check_line_content(locator: str | os.PathLike, *, keys: Iterable[bytes] = ()) -> list:
    """Every bookkeeping position's content against its id
    (``legacy_ledger.LineContent``). An opaque entry that only names a kind,
    with no content under it, is not bookkeeping. Reads the stored bytes, so
    no record's signature is verified a second time."""
    from .legacy_ledger import check_line, line_kinds

    found = []
    with open_for_read(locator, keys=keys) as ledger:
        bound, after = ledger.count(), 0
        while after < bound:
            page = ledger.entries(after, min(MAX_SCAN_LIMIT, bound - after))
            if not page:
                break
            for position in page:
                record = position.record
                kinds, line = line_kinds(record.capsule)
                if not kinds or line is None or _opaque(kinds, line):
                    continue
                result = check_line(f"position {position.seq}", record.capsule, record.capsule_id)
                if result is None:
                    continue
                row = Row(position.seq, record.capsule_id, record, record.capsule, ledger.keys)
                if result.problem is None and decode_row(row) is None:
                    result = replace(result, problem="it is malformed or its signature does not bind its content")
                found.append(result)
            after = page[-1].seq
    return found


def _opaque(kinds: list, line: dict) -> bool:
    """Whether an entry only names a bookkeeping kind, with none of its content."""
    named = all(kind in (CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND, DISCLOSURE_RECORD_KIND) for kind in kinds)
    return named and set(line) <= {"kind", "capsule_id", "checkpoint_cose"}


def read_entries(locator: str | os.PathLike) -> list[dict]:
    """Every position's entry, in order. One that does not decode is reported
    with its position and stands as an ``unreadable_entry``, so later entries
    keep their positions."""
    return [entry for entry, _ in read_classified(locator)[0]]


def read_classified(
    locator: str | os.PathLike, *, keys: Iterable[bytes] = ()
) -> tuple[list[tuple[dict, str]], tuple[bytes, ...]]:
    """:func:`read_entries`, each entry with its stored record class, and the
    producer keys the records carry, from one read bounded by one count: all
    describe the same prefix of the ledger, however it is written meanwhile.
    ``keys`` resolve a record whose stored key was purged."""
    import logging

    found = []
    stored: dict[bytes, None] = {}
    with open_for_read(locator, keys=keys) as ledger:
        for row in read_rows(ledger):
            stored.update(dict.fromkeys(producer_keys(row.record)))
            value = decode_row(row)
            if value is None:
                logging.getLogger(__name__).warning(
                    "position %d of %s is not a readable entry", row.seq, display(locator)
                )
                value = {"capsule_id": row.capsule_id, "kind": UNREADABLE_ENTRY_KIND}
            found.append((value, row.record.record_class))
    return found, tuple(stored)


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
        row = Row(seq, capsule_id, record, _line(ledger, record), ledger.keys)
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


def _is_stamp(record: Record, line: dict, keys: tuple = ()) -> bool:
    """Whether the entry is a well-formed checkpoint stamp bound to its id,
    whatever its ``checkpoint_cose``, which is checked apart. An entry is
    opaque bytes: anything else is not a stamp."""
    if record.record_class != ENTRY or line.get("kind") != CHECKPOINT_STAMP_KIND:
        return False
    if line.get("capsule_id") != record.capsule_id:
        return False
    stamp = {name: value for name, value in line.items() if name != "checkpoint_cose"}
    return _is_bookkeeping(replace(record, capsule=json.dumps(stamp, separators=(",", ":")).encode()), keys)


def _is_listed(record: Record | None, capsule_id: str, line: dict) -> bool:
    """Whether ``verify`` lists the position as a record: an ``entry`` that
    does not decode to a line naming its id is listed apart."""
    if record is not None and record.record_class == ENTRY and line.get("capsule_id") != capsule_id:
        return False
    return line.get("kind") not in NON_CAPSULE_KINDS and line.get("record_type") != PADDING_RECORD_TYPE


class ProofLog:
    """``bundle``'s proof source over a SQL ledger: its CLL entries and
    checkpoint state, and each record checked as ``LegacyLedger.get`` checks
    a line."""

    def __init__(self, locator: str | os.PathLike, *, keys: Iterable[bytes] = ()) -> None:
        self._context = open_for_read(locator, keys=keys)
        self._ledger = self._context.__enter__()

    def close(self) -> None:
        self._context.__exit__(None, None, None)

    def scan_entries(self, after_seq: int, limit: int) -> list:
        return self._ledger.scan_entries(after_seq, limit)

    def load_cll(self) -> CllState:
        """The log's checkpoint state; when this chain has published none, the
        newest stamp, rebuilt from the entries. Raises ``cll.log.CorruptError``
        when this chain's checkpoint or any stamp contradicts the entries
        (``legacy_ledger.check_checkpoints``)."""
        from .legacy_ledger import _cll_state_at, check_checkpoints

        # The state first: entries only grow, so the rows read after it
        # include everything it covers.
        state = self._ledger.checkpoint_state()
        leaves = self.leaves(state)
        check = check_checkpoints(leaves, self._ledger.keys)
        if check.error:
            raise LogCorruptError(check.error)
        if state.checkpoint is not None or check.newest is None:
            return state
        return _cll_state_at(leaves.values, check.newest, self._ledger.keys)

    def leaves(self, state: CllState | None = None) -> LedgerLeaves:
        """Every entry and checkpoint, from one read. A stamp is taken from
        the stored bytes, so a damaged one is seen rather than skipped."""
        from .legacy_ledger import LedgerLeaves, stamp_statement

        if state is None:
            state = self._ledger.checkpoint_state()
        values, records, statements = [], [], []
        bound, after = self._ledger.count(), 0
        while after < bound:
            page = self._ledger.scan_entries(after, min(MAX_SCAN_LIMIT, bound - after))
            if not page:
                break
            for entry in page:
                if entry.seq != len(values) + 1:
                    raise LogCorruptError(f"positions are not dense after {len(values)}")
                values.append(entry.value)
                record, line = self._stored(entry.value.hex())
                if record is not None and _is_stamp(record, line, self._ledger.keys):
                    statements.append(stamp_statement(line))
                records.append(_is_listed(record, entry.value.hex(), line))
            after = page[-1].seq
        if state.checkpoint is not None:
            statements.append(state.checkpoint.bytes)
        return LedgerLeaves(values, records, statements)

    def _stored(self, capsule_id: str) -> tuple[Record | None, dict]:
        """The record and its stored JSON object (empty when it is not one)."""
        try:
            record = self._ledger.get(capsule_id)
        except ArtifactError as exc:
            # A signed record whose ML-DSA key was purged: comparing roots
            # needs only its id.
            if "envelope_key_unresolved" in str(exc):
                return None, {}
            raise
        try:
            value = decode_strict_json(record.capsule)
        except _StrictJSONError:
            return record, {}
        return record, value if isinstance(value, dict) else {}

    def get(self, capsule_id: str) -> Record:
        from .legacy_ledger import _is_record, checked_record

        if not valid_id(capsule_id):
            raise ValueError("capsule id")
        record = self._ledger.get(capsule_id)
        try:
            value = decode_strict_json(_line(self._ledger, record))
        except _StrictJSONError:
            value = None
        if not isinstance(value, dict) or value.get("capsule_id") != capsule_id or not _is_record(value):
            raise NotFoundError("capsule not found")
        return checked_record(capsule_id, value, keys=(*self._ledger.keys, *producer_keys(record)))
