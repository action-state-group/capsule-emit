# SPDX-License-Identifier: Apache-2.0
"""Which records of a ledger are not verified evidence (capsule-emit#633 door
2): an ``unsigned_capsule`` or an ``entry``, in every ledger layout. The names
and wording are those of ``agent-action-capsule verify --store``."""
from __future__ import annotations

import os
from collections import Counter

from .signing import AuthorshipVerdict, verify_capsule_signature_tristate

__all__ = ["apart_classes", "apart_summary", "mark_of", "unreadable"]


def apart_classes(records: list[dict], path: str | os.PathLike) -> list[str | None]:
    """For each record, its class when it is held apart from signed capsules,
    else ``None``. A SQL ledger states each record's class; a record it holds
    as ``capsule``, and every record of another layout, is classed from the
    line itself: no signature claimed, or a claim that does not verify."""
    from . import sql_ledger_read

    stored: dict[str, str] = {}
    if sql_ledger_read.is_sql_ledger(path):
        stored = sql_ledger_read.record_classes(path)
    classes: list[str | None] = []
    for record in records:
        held = stored.get(record.get("capsule_id"))
        if held in ("unsigned_capsule", "entry"):
            classes.append(held)
            continue
        verdict, _ = verify_capsule_signature_tristate(record)
        classes.append(
            None
            if verdict is AuthorshipVerdict.AUTHORED
            else "unsigned_capsule"
            if verdict is AuthorshipVerdict.UNCLAIMED
            else "entry"
        )
    return classes


def unreadable(path: str | os.PathLike) -> list[str]:
    """One ``entry`` for each position no reader can take as a record: it is
    listed nowhere, but it is counted."""
    from .ledger import UNREADABLE_ENTRY_KIND, read_ledger_entries

    return ["entry" for e in read_ledger_entries(path) if e.get("kind") == UNREADABLE_ENTRY_KIND]


def mark_of(record_class: str) -> str:
    return f"{record_class}, not verified evidence"


def apart_summary(classes: list[str | None]) -> str | None:
    """The count line for the records held apart, or ``None`` when none is."""
    held = Counter(c for c in classes if c)
    if not held:
        return None
    parts = ", ".join(f"{n} {c}" for c, n in sorted(held.items()))
    return f"{sum(held.values())} record(s) not held as capsule, none verified evidence ({parts})"
