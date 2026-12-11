# SPDX-License-Identifier: Apache-2.0
"""Records grouped by the OTel span their block names, as the Go
``capsule-verify-records`` groups them
(``go/otelcollector/capsuleexporter/group.go``): the key is the pair of the
trace id's and the span id's SHA-256 digests, so a block holding the ids in
clear and one holding their digests name the same span. Records listed together
name one span; none of them is evidence for another.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

from .keys import cose_keys
from .otel.block import OTEL_BLOCK_KEY, block_problems

_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


def _digest_id(value: str) -> str:
    # A clear id is never as long as a digest.
    if _DIGEST_RE.fullmatch(value):
        return value
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _key_ids(keys: Iterable[bytes]) -> set[str]:
    """The ``key_id`` a record signed by one of ``keys`` carries."""
    keys = list(keys)
    ids = {key.hex() for key in keys if len(key) == 32}
    ml_dsa = cose_keys(keys)
    if ml_dsa:
        from agent_action_capsule import cosekey

        ids.update(cosekey.thumbprint(key, h).hex() for key in ml_dsa for h in ("sha256", "sha384"))
    return ids


class SpanGroups:
    """Collects verified records by span. Add only records that verified.

    With ``keys``, the producers the caller trusts, a record another key signed
    is left out too, as the Go tool (which requires them) leaves it out."""

    def __init__(self, keys: Iterable[bytes] = ()) -> None:
        self._trusted = _key_ids(keys)
        self._groups: dict[tuple[str, str], list[str]] = {}
        self._failed = self._untrusted = self._malformed = self._no_block = 0

    def add_failed(self) -> None:
        self._failed += 1

    def add(self, record: dict, member: str) -> None:
        """``member`` is the line the listing prints for this record."""
        # Hex in either case names the same key, as the verifier reads it.
        if self._trusted and str(record.get("key_id")).lower() not in self._trusted:
            self._untrusted += 1
            return
        attestation = record.get("model_attestation")
        compute = attestation.get("compute_attestation") if isinstance(attestation, dict) else None
        if not isinstance(compute, dict) or OTEL_BLOCK_KEY not in compute:
            self._no_block += 1
            return
        block = compute[OTEL_BLOCK_KEY]
        if block_problems(block):
            self._malformed += 1
            return
        span = (_digest_id(block["trace_id"]), _digest_id(block["span_id"]))
        self._groups.setdefault(span, []).append(member)

    def groups(self) -> list[tuple[tuple[str, str], list[str]]]:
        """Spans with the most records first, equals in the order first seen."""
        return sorted(self._groups.items(), key=lambda item: -len(item[1]))

    def lines(self) -> list[str]:
        """The listing; ``[]`` when no span has two records."""
        groups = self.groups()
        if not groups or len(groups[0][1]) < 2:
            return []
        out = [
            "by span (trace and span id digests; records listed together name the same span, "
            "and none is evidence for another):"
        ]
        for (trace, span), members in groups:
            out.append(f"  trace {trace} span {span}: {_records(len(members))}")
            out.extend(f"    {member}" for member in members)
        left = [
            f"{count} {text}"
            for count, text in (
                (self._failed, "failed verification"),
                (self._untrusted, "signed by no key given with --public-key-file"),
                (self._malformed, "with malformed trace context"),
                (self._no_block, "with no trace context"),
            )
            if count
        ]
        if left:
            out.append(f"not grouped: {', '.join(left)}")
        return out


def _records(n: int) -> str:
    return "1 record" if n == 1 else f"{n} records"
