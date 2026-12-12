# SPDX-License-Identifier: Apache-2.0
"""Every position of a ledger with its class and check result, the one thing
``verify``, ``ledger view`` and ``status`` count from. An ``unsigned_capsule`` or an
``entry`` is not verified evidence (capsule-emit#633 door 2), in every ledger
layout. The names and wording are those of ``agent-action-capsule verify
--store``."""
from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

from .keys import ledger_public_keys
from .signing import AuthorshipVerdict, verify_capsule_signature_tristate, verify_store_signed

__all__ = [
    "Listed",
    "apart_line",
    "apart_summary",
    "checked",
    "classify",
    "count_phrase",
    "held_apart",
    "listed",
    "mark_of",
    "read",
    "view_json",
]


@dataclass(frozen=True)
class Listed:
    """One position. ``record`` is ``None`` for a position no reader can take
    as a record; ``apart`` is the class when it is not a signed capsule;
    ``result`` is the record's check result."""

    capsule_id: str | None
    record: dict | None
    apart: str | None
    result: Any

    @property
    def ok(self) -> bool:
        return self.result is not None and self.result.ok


def listed(path: str | os.PathLike, *, require_signature: bool = False, keys: Iterable[bytes] = ()) -> list[Listed]:
    """The records in ledger order, then the positions that are not records. A
    SQL ledger states each record's class; a record it holds as ``capsule``,
    and every record of another layout, is classed from the line itself."""
    # One read: every answer below describes the same prefix of the ledger.
    entries, stored, keys = read(path, keys=keys)
    return checked(classify(entries, stored, keys=keys), require_signature=require_signature, keys=keys)


def checked(found: list[Listed], *, require_signature: bool = False, keys: Iterable[bytes] = ()) -> list[Listed]:
    """:func:`classify`'s positions with each record's check result: the
    chain checks read the whole ledger, so a caller that may not need them
    (``ledger show`` of an id the ledger lacks) classes first and checks after."""
    records = [position.record for position in found if position.record is not None]
    results = verify_store_signed(records, require_signature=require_signature, keys=keys) if records else []
    # The records come first in ``found``, one result each.
    return [replace(p, result=r) for p, r in zip(found, results)] + found[len(results) :]


def read(
    path: str | os.PathLike, reader: Callable | None = None, *, keys: Iterable[bytes] = ()
) -> tuple[list[dict], dict[str, str], tuple[bytes, ...]]:
    """The ledger's entries in leaf order; for a SQL ledger, the class it
    stored for each id; and the keys that resolve their signatures: ``keys``
    and the ones a SQL ledger keeps beside its records. ``reader`` reads any
    other layout, ``read_ledger_entries`` when not given."""
    from . import sql_ledger_read
    from .ledger import read_ledger_entries

    # With the public keys capsule-emit wrote beside the ledger's signing key.
    keys = tuple(dict.fromkeys((*keys, *ledger_public_keys(path))))  # classing and checking both walk them
    if sql_ledger_read.is_sql_ledger(path):
        classified, stored_keys = sql_ledger_read.read_classified(path, keys=keys)
        entries = [entry for entry, _ in classified]
        classes = {entry.get("capsule_id"): record_class for entry, record_class in classified}
        return entries, classes, (*keys, *stored_keys)
    return (reader or read_ledger_entries)(path), {}, keys


def held_apart(record: dict, keys: Iterable[bytes] = ()) -> str | None:
    """The class of a record no ledger stated one for: ``None`` for a signed
    capsule."""
    return _apart(record, None, keys)


def classify(entries: list[dict], stored: dict[str, str], *, keys: Iterable[bytes] = ()) -> list[Listed]:
    """:func:`listed` for entries already read, without the check results
    (each ``result`` is ``None``): classing a record needs no chain check. A
    ``Listed.record`` is the entry itself, so a caller can tell which positions
    are held apart."""
    from .ledger import UNREADABLE_ENTRY_KIND, capsule_records

    found = []
    for r in capsule_records(entries):
        capsule_id = r.get("capsule_id")
        # A hand-written id that is not a string names no stored class.
        record_class = stored.get(capsule_id) if isinstance(capsule_id, str) else None
        found.append(Listed(capsule_id, r, _apart(r, record_class, keys), None))
    found += [
        Listed(e.get("capsule_id"), None, "entry", None) for e in entries if e.get("kind") == UNREADABLE_ENTRY_KIND
    ]
    return found


def _apart(record: dict, stored: str | None, keys: Iterable[bytes] = ()) -> str | None:
    if stored in ("unsigned_capsule", "entry"):
        return stored
    verdict, _ = verify_capsule_signature_tristate(record, keys=keys)
    if verdict is AuthorshipVerdict.AUTHORED:
        return None
    return "unsigned_capsule" if verdict is AuthorshipVerdict.UNCLAIMED else "entry"


def view_json(found: list[Listed]) -> list[dict]:
    """``ledger view --json``: a capsule as it is; everything else beside its
    class. Never inside the record: a member added there would change what its
    ``capsule_id`` is the digest of."""
    out = []
    for position in found:
        if position.apart is None:
            out.append(position.record)
            continue
        held = {"record_class": position.apart, "not_verified_evidence": position.apart, "checks_ok": position.ok}
        if position.record is None:
            held["capsule_id"] = position.capsule_id
        else:
            held["record"] = position.record
        out.append(held)
    return out


def mark_of(record_class: str) -> str:
    return f"{record_class}, not verified evidence"


def count_phrase(classes: list[str | None]) -> str:
    """What a listing's heading counts: the records held as capsule, and when
    some listed record is held apart (changed after sealing, unsigned), that
    many more, so a ledger of one changed record never heads ``(0 record(s))``
    over a table that lists it."""
    apart = sum(1 for c in classes if c)
    held = len(classes) - apart
    return f"{len(classes)} record(s) listed, {held} held as capsule" if apart else f"{held} record(s)"


def apart_summary(found: list[Listed]) -> str | None:
    """The count line for the positions held apart, or ``None`` when none is."""
    return apart_line(Counter(p.apart for p in found if p.apart))


def apart_line(held: dict[str, int]) -> str | None:
    """:func:`apart_summary` from the number held in each class."""
    if not held:
        return None
    parts = ", ".join(f"{n} {c}" for c, n in sorted(held.items()))
    return f"{sum(held.values())} record(s) not held as capsule, none verified evidence ({parts})"
