# SPDX-License-Identifier: Apache-2.0
"""Writing a ledger line to a SQL ledger: the line becomes one record in the
class its content supports (``docs/ledger.md``), so that a reader rebuilds the
same line."""
from __future__ import annotations

import json
import os
import warnings
from collections.abc import Mapping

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
    as it is, for bookkeeping and for anything else, with a warning when the
    line is not bookkeeping. A line whose producer signature decodes as a
    COSE_Sign1 and fails verification is refused (design section 3, rule 3)."""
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
    signed = "signature" in line or "key_id" in line
    if signed:
        envelope = _envelope(line)
        if envelope is None:
            return _held_as_entry(whole, "its signature members do not decode as a COSE_Sign1")
    try:
        if signed:
            record = Record(capsule_id, _line_form(body).encode("ascii"), envelope, record_class=CAPSULE)
        else:
            record = Record(capsule_id, whole.capsule, b"", record_class=UNSIGNED_CAPSULE)
        verify(record, [], admit=OPT_IN_CLASSES, any_signer=True)
        if json.loads(line_of(record.record_class, record.capsule, record.producer_envelope)) != line:
            return _held_as_entry(whole, "a reader would not rebuild it as written")
    except (ArtifactError, ValueError, TypeError, KeyError) as exc:
        return _held_as_entry(whole, f"it fails the Capsule checks ({exc})")
    return record


_ML_DSA = (-49, -50)


def _sign1_header(data: bytes) -> dict | None:
    """The protected header of ``data`` when it is a COSE_Sign1 by structure (tag
    18 over four elements, byte-string protected header and signature), else
    ``None``. The structure alone decides this: the producer-envelope profile
    rejecting an unprotected header or an oversized value is a failed
    verification of a COSE_Sign1, not evidence that it is not one."""
    import cbor2

    try:
        outer = cbor2.loads(data)
        value = outer.value
        if outer.tag != 18 or not isinstance(value, (list, tuple)) or len(value) != 4:
            return None
        if not isinstance(value[0], bytes) or not isinstance(value[3], bytes):
            return None
        header = cbor2.loads(value[0]) if value[0] else {}  # an empty protected header is allowed
    except Exception:  # parser boundary: anything else is not a COSE_Sign1
        return None
    return dict(header) if isinstance(header, Mapping) else None


def _envelope(line: dict) -> bytes | None:
    """The producer envelope bytes when the signature members decode as a
    COSE_Sign1, else ``None`` (a custom ``Signer``'s output, accepted today).
    A COSE_Sign1 that fails verification is refused. An ML-DSA envelope is not
    judged here: the installed verifier does not check ML-DSA on every
    supported version (it can report a valid one as oversized or of another
    algorithm), so it is left to the content checks, which hold it as an
    entry with a warning unless it verifies; refusing a failed ML-DSA envelope
    belongs with the ML-DSA read paths."""
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    try:
        envelope = bytes.fromhex(line["signature"])
    except (KeyError, ValueError, TypeError):
        return None
    header = _sign1_header(envelope)
    if header is None:
        return None
    codes = sorted({f.code for f in verify_producer_envelope(line["capsule_id"], envelope).findings})
    # The verifier decides what is malformed, so a mistyped, tagged or
    # non-minimal algorithm is never exempt; it only says an ML-DSA algorithm
    # it cannot check, or a value too large for its limit, is not malformed.
    if codes and not (header.get(1) in _ML_DSA and "envelope_malformed" not in codes):
        raise ArtifactError("the producer signature does not verify: " + ",".join(codes))
    return envelope
    codes = sorted({f.code for f in verify_producer_envelope(line["capsule_id"], envelope).findings})
    if codes:
        raise ArtifactError("the producer signature does not verify: " + ",".join(codes))
    return envelope


def _held_as_entry(whole: Record, why: str) -> Record:
    warnings.warn(
        f"ledger line {whole.capsule_id} is held as an entry, as written: {why}",
        stacklevel=3,
    )
    return whole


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
