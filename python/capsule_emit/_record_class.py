# SPDX-License-Identifier: Apache-2.0
"""Every position of a ledger with its class and check result, the one thing
``verify`` and ``ledger view`` render from. An ``unsigned_capsule`` or an
``entry`` is not verified evidence (capsule-emit#633 door 2), in every ledger
layout. The names and wording are those of ``agent-action-capsule verify
--store``."""
from __future__ import annotations

import os
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .signing import AuthorshipVerdict, verify_capsule_signature_tristate, verify_store_signed

__all__ = ["Listed", "apart_summary", "listed", "mark_of", "view_json"]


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
    from . import sql_ledger_read
    from .ledger import UNREADABLE_ENTRY_KIND, capsule_records, read_ledger_entries

    # One read: every answer below describes the same prefix of the ledger.
    stored: dict[str, str] = {}
    if sql_ledger_read.is_sql_ledger(path):
        classified = sql_ledger_read.read_classified(path)
        entries = [entry for entry, _ in classified]
        stored = {entry.get("capsule_id"): record_class for entry, record_class in classified}
    else:
        entries = read_ledger_entries(path)
    records = capsule_records(entries)
    results = verify_store_signed(records, require_signature=require_signature, keys=keys) if records else []
    found = [
        Listed(r.get("capsule_id"), r, _apart(r, stored.get(r.get("capsule_id")), keys), result)
        for r, result in zip(records, results)
    ]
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


def apart_summary(found: list[Listed]) -> str | None:
    """The count line for the positions held apart, or ``None`` when none is."""
    held = Counter(p.apart for p in found if p.apart)
    if not held:
        return None
    parts = ", ".join(f"{n} {c}" for c, n in sorted(held.items()))
    return f"{sum(held.values())} record(s) not held as capsule, none verified evidence ({parts})"
