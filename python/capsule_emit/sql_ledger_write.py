# SPDX-License-Identifier: Apache-2.0
"""Writing a ledger line to a SQL ledger: the line becomes one record in the
class its content supports (``docs/ledger.md``), so that a reader rebuilds the
same line."""
from __future__ import annotations

import json
import os

from .artifact.record import (
    CAPSULE,
    ENTRY,
    OPT_IN_CLASSES,
    UNSIGNED_CAPSULE,
    ArtifactError,
    Record,
    valid_id,
    verify,
)
from .sql_ledger import Appended

__all__ = ["record_for", "write"]


def record_for(line: dict) -> Record:
    """``capsule`` for a signed capsule the store authenticates and
    ``unsigned_capsule`` for one that claims no signature; ``entry``, the line
    as it is, for bookkeeping and for anything else."""
    from .ledger import NON_CAPSULE_KINDS
    from .legacy_ledger import _line_form
    from .sql_ledger_read import line_of

    capsule_id = line.get("capsule_id")
    if not valid_id(capsule_id):
        raise ArtifactError("a ledger line needs a 64-hex capsule_id")
    whole = Record(capsule_id, _line_form(line).encode("ascii"), b"", record_class=ENTRY)
    if line.get("kind") in NON_CAPSULE_KINDS:
        return whole
    body = {k: v for k, v in line.items() if k not in ("signature", "key_id")}
    try:
        if "signature" in line or "key_id" in line:
            record = Record(
                capsule_id,
                _line_form(body).encode("ascii"),
                bytes.fromhex(line["signature"]),
                record_class=CAPSULE,
            )
        else:
            record = Record(capsule_id, whole.capsule, b"", record_class=UNSIGNED_CAPSULE)
        verify(record, [], admit=OPT_IN_CLASSES, any_signer=True)
        if json.loads(line_of(record.record_class, record.capsule, record.producer_envelope)) != line:
            return whole
    except (ArtifactError, ValueError, TypeError, KeyError):
        return whole
    return record


def write(locator: str | os.PathLike, line: dict) -> Appended:
    """Appends ``line`` to the SQL ledger at ``locator``, which already exists.
    The identical line again is not written; another line under the id is
    ``ConflictError``."""
    from .sql_ledger_read import open_for_read

    record = _readable(record_for(line))
    with open_for_read(locator) as ledger:  # provisions nothing
        return ledger.append(record)


def _readable(record: Record) -> Record:
    """``record``, unless a reader would report its position as unreadable
    (a malformed checkpoint stamp or witness backfill, a ``NaN``)."""
    from .sql_ledger_read import Row, decode_row, line_of

    raw = line_of(record.record_class, record.capsule, record.producer_envelope)
    if decode_row(Row(1, record.capsule_id, record, raw)) is None:
        raise ArtifactError("this line would not read back from a SQL ledger")
    return record
