# SPDX-License-Identifier: Apache-2.0
"""Build the ``org.agentactioncapsule.otel`` block and the sibling
outcome-context block -- draft-palanisamy-scitt-aac-otel-00's "The
`org.agentactioncapsule.otel` Block" section, plus outcome-context
tagging, kept deliberately OUTSIDE that block (see
:func:`build_outcome_context_block`'s docstring for why).

**Where the block lives in v0.** The draft frames `org.agentactioncapsule.otel`
as "a top-level payload member" of the Capsule, parallel to `action_id` /
`operator` / etc. -- but nothing in the currently-installed
`capsule_emit.builder.build_capsule()` (spec -04, format_version "4") accepts an
arbitrary top-level member; only `compute_attestation` (nested under
`model_attestation`) is extensible today, exactly the container
`docs/extensions/mcp-toolset-digest.md`'s `ext.mcp` already uses. v0 places
this block there too: `model_attestation.compute_attestation
["org.agentactioncapsule.otel"]`, via `_emit_capsule(extra_compute=...)`.
The field names, tiers, and shape below are unaffected by which container the
base profile eventually settles on; only the JSON path changes.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import TypedDict

from ..numbers import canonicalize_for_digest
from .allowlist import (
    DEFAULT_SEMCONV_SOURCE,
    RESOURCE_ATTRS,
    SPAN_ID_RE,
    TRACE_FLAGS_RE,
    TRACE_ID_RE,
    Tier,
    tier_for_semconv_attribute,
)
from .attributes import SpanAttributeValue

__all__ = [
    "OTEL_BLOCK_KEY",
    "OUTCOME_CONTEXT_KEY",
    "OTelBlock",
    "build_otel_block",
    "build_outcome_context_block",
]


class OTelBlock(TypedDict, total=False):
    """The ``org.agentactioncapsule.otel`` block's own field set -- the
    draft's field table, transcribed as keys. ``total=False``: every field is
    OPTIONAL per the draft except ``trace_id``/``span_id`` (REQUIRED, but
    typed the same way here since the required-ness is enforced by
    :func:`build_otel_block` always setting them, not by the type checker).
    """

    trace_id: str
    span_id: str
    parent_span_id: str
    trace_flags: str
    tracestate_digest: str
    span_name: str
    resource: dict[str, SpanAttributeValue]
    semconv: dict[str, SpanAttributeValue]

#: The draft's namespaced payload-member name, reused here as the
#: `compute_attestation` key -- see the module docstring's "Where the block
#: lives in v0" note.
OTEL_BLOCK_KEY = "org.agentactioncapsule.otel"

#: A SIBLING key, never nested inside ``OTEL_BLOCK_KEY``. The draft's Privacy
#: Considerations section is explicit: "no field of `org.agentactioncapsule.otel`
#: MAY carry: ... OpenTelemetry baggage entries" -- unconditionally, clear or
#: digested. Outcome-context tagging is derived from baggage by
#: design, so it cannot live inside that block without violating the draft it
#: is required to conform to. Naming follows this repo's existing `ext.*`
#: convention for compute_attestation extension keys (`ext.mcp`,
#: `ext.agentgateway.*`).
OUTCOME_CONTEXT_KEY = "ext.otel.outcome_context"


def _sha256_hex(value: SpanAttributeValue) -> str:
    """SHA-256 over *value* "as received" (the draft's own phrasing for
    ``tracestate_digest``) -- raw UTF-8 bytes of ``str(value)``, not this
    library's JCS-canonicalized ``agent_input_digest``/``core._digest``. The
    two digest algorithms are deliberately different: everything in this
    block digests a single scalar exactly as the span carried it, never a
    JSON structure needing canonical field order.
    """
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _validated_hex(value: str, pattern: re.Pattern[str], field: str) -> str:
    normalized = value.strip().lower()
    if not pattern.match(normalized):
        raise ValueError(
            f"otel block field {field!r} must match {pattern.pattern!r} "
            f"(32/16/2 lowercase hex per W3C Trace Context) -- got {value!r}"
        )
    return normalized


def _validated_id(value: str, pattern: re.Pattern[str], field: str) -> str:
    """A trace or span ID: lowercase hex of the right length, and not all
    zeros -- W3C Trace Context defines the all-zero trace-id and parent-id as
    invalid, so neither identifies a span to correlate with."""
    normalized = _validated_hex(value, pattern, field)
    if not normalized.strip("0"):
        raise ValueError(f"otel block field {field!r} is all zeros, which W3C Trace Context defines as invalid")
    return normalized


#: The JSON-safe integer range (RFC 8785 / I-JSON): a capsule refuses an
#: integer token outside it.
_MAX_SAFE_INTEGER = 2**53 - 1


def _has_unsafe_integer(value: object) -> bool:
    if isinstance(value, (list, tuple)):  # nested too: an OTLP array may hold arrays
        return any(_has_unsafe_integer(item) for item in value)
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) > _MAX_SAFE_INTEGER


def _clear_value(value: SpanAttributeValue) -> SpanAttributeValue | None:
    """*value* as the block carries it in clear, matching the Go reference
    (``emit.CanonicalizeForDigest``): a float, also inside a sequence, becomes
    its RFC 8785 decimal string (``capsule_emit.numbers.float_to_str``),
    since a capsule refuses JSON floats. ``None`` when the value has no such
    form (a NaN or infinity, or an integer outside +/-(2^53-1)): the key is
    omitted and the span still seals (Sherlock2's option B, capsule-emit#519
    parity)."""
    if _has_unsafe_integer(value):
        return None
    try:
        return canonicalize_for_digest(value)
    except ValueError:  # FloatInDigestError: NaN or infinity
        return None


def _digest_only_value(value: SpanAttributeValue) -> str | None:
    """A ``DIGEST_ONLY`` row's value: SHA-256 of a string value's UTF-8
    bytes. A non-string value is omitted, as the Go reference does."""
    return _sha256_hex(value) if isinstance(value, str) else None


def _resource_subset(
    resource_attributes: Mapping[str, SpanAttributeValue] | None,
) -> dict[str, SpanAttributeValue]:
    if not resource_attributes:
        return {}
    subset: dict[str, SpanAttributeValue] = {}
    for key, value in resource_attributes.items():
        if key in RESOURCE_ATTRS and RESOURCE_ATTRS[key] is Tier.CLEAR_SAFE:
            clear = _clear_value(value)
            if clear is not None:
                subset[key] = clear
    return subset


def _semconv_subset(
    attributes: Mapping[str, SpanAttributeValue] | None,
    *,
    table: dict[str, Tier],
    admit_conditional: frozenset[str],
) -> dict[str, SpanAttributeValue]:
    """The ``semconv`` object, or ``{}`` when no attribute is carried.
    ``source`` is always :data:`DEFAULT_SEMCONV_SOURCE`, the commit the one
    allow-list table was transcribed against, and is written last so no
    attribute can replace it."""
    semconv: dict[str, SpanAttributeValue] = {}
    for key, value in (attributes or {}).items():
        tier = tier_for_semconv_attribute(key, table)
        if tier is Tier.CLEAR_SAFE or (tier is Tier.CLEAR_SAFE_CONDITIONAL and key in admit_conditional):
            clear = _clear_value(value)
            if clear is not None:
                semconv[key] = clear
        elif tier is Tier.DIGEST_ONLY:
            digest = _digest_only_value(value)
            if digest is not None:
                semconv[key] = digest
        # tier is None (not allow-listed), a CLEAR_SAFE_CONDITIONAL row the
        # caller did not admit, or NEVER_ENTERS (never a value in `table`
        # under normal operation -- see allowlist.NEVER_ENTERS_SEMCONV's
        # docstring): the key is silently dropped. Default-deny, not a
        # per-key exception list.
    semconv.pop("source", None)
    if semconv:
        semconv["source"] = DEFAULT_SEMCONV_SOURCE
    return semconv


def build_otel_block(
    span_name: str,
    *,
    trace_id: str,
    span_id: str,
    parent_span_id: str | None = None,
    trace_flags: str | None = None,
    tracestate: str | None = None,
    attributes: Mapping[str, SpanAttributeValue] | None = None,
    resource_attributes: Mapping[str, SpanAttributeValue] | None = None,
    clear_trace_context: bool = False,
    admit_conditional: frozenset[str] = frozenset(),
) -> OTelBlock:
    """The ``org.agentactioncapsule.otel`` block for one span.

    *trace_id*/*span_id*/*parent_span_id* are the raw lowercase-hex W3C IDs;
    validated then either passed through clear (only when
    *clear_trace_context* is ``True`` -- see ``allowlist``'s module
    docstring for why v0 defaults this off) or reduced to
    ``SHA-256(id)``, in which case the field name keeps its `_id` suffix
    (`digest_only` values below are still keyed by the same field
    name the draft gives the clear form -- there is no separate
    `trace_id_digest` field; the shape of the value, not the key, carries
    the tier).

    *span_name* is carried only when *clear_trace_context* is ``True``. The
    mapping profile admits it clear and conditional ("only when it is a
    fixed operation name and never user-derived") and defines no digest
    form for it, so without the opt-in it is omitted, not digested.

    *admit_conditional* names the ``CLEAR_SAFE_CONDITIONAL`` semconv keys the
    deployment has checked and admits; every other conditional row is
    omitted. A key named here that is not a conditional row changes nothing.

    The ``semconv`` object's ``source`` is always
    :data:`~capsule_emit.otel.allowlist.DEFAULT_SEMCONV_SOURCE`: it names the
    conventions commit the allow-list table was drawn from, and no caller
    can name another.
    """
    from .allowlist import SEMCONV_ATTRS

    return _build_otel_block(
        span_name,
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_span_id,
        trace_flags=trace_flags,
        tracestate=tracestate,
        attributes=attributes,
        resource_attributes=resource_attributes,
        clear_trace_context=clear_trace_context,
        admit_conditional=admit_conditional,
        table=SEMCONV_ATTRS,
    )


def _build_otel_block(
    span_name: str,
    *,
    trace_id: str,
    span_id: str,
    parent_span_id: str | None,
    trace_flags: str | None,
    tracestate: str | None,
    attributes: Mapping[str, SpanAttributeValue] | None,
    resource_attributes: Mapping[str, SpanAttributeValue] | None,
    clear_trace_context: bool,
    admit_conditional: frozenset[str],
    table: dict[str, Tier],
) -> OTelBlock:
    """:func:`build_otel_block` over an explicit allow-list *table*. Only the
    leak-mutant test in ``tests/test_otel_processor.py`` passes a table other
    than ``SEMCONV_ATTRS``, to run a deliberately broken copy through the real
    code path instead of monkeypatching module state."""
    block: OTelBlock = {}

    trace_id = _validated_id(trace_id, TRACE_ID_RE, "trace_id")
    span_id = _validated_id(span_id, SPAN_ID_RE, "span_id")
    block["trace_id"] = trace_id if clear_trace_context else _sha256_hex(trace_id)
    block["span_id"] = span_id if clear_trace_context else _sha256_hex(span_id)

    if parent_span_id:
        parent_span_id = _validated_id(parent_span_id, SPAN_ID_RE, "parent_span_id")
        block["parent_span_id"] = parent_span_id if clear_trace_context else _sha256_hex(parent_span_id)

    if trace_flags:
        flags = _validated_hex(trace_flags, TRACE_FLAGS_RE, "trace_flags")
        # "00" is carried as absent: OTLP's fixed32 flags cannot tell an
        # explicit 0 from no field, so the Go reference emits trace_flags
        # only when they are non-zero, and this port matches it.
        if flags != "00":
            block["trace_flags"] = flags

    if tracestate:
        # The draft is unconditional here: "tracestate MUST NOT be carried in
        # clear (vendor entries may carry identifiers)" -- no clear_trace_context
        # escape hatch, unlike the IDs above.
        block["tracestate_digest"] = _sha256_hex(tracestate)

    if span_name and clear_trace_context:
        block["span_name"] = span_name

    resource_subset = _resource_subset(resource_attributes)
    if resource_subset:
        block["resource"] = resource_subset

    semconv_subset = _semconv_subset(attributes, table=table, admit_conditional=admit_conditional)
    if semconv_subset:
        block["semconv"] = semconv_subset

    return block


def build_outcome_context_block(
    baggage: Mapping[str, str] | None, *, allowed_keys: frozenset[str]
) -> dict[str, str] | None:
    """The outcome-context tag, sourced from OpenTelemetry Baggage entries.
    *allowed_keys* is an explicit, caller-supplied allow-list; this function
    never reads a baggage entry whose key is not in it, and never invents key
    names of its own.

    **``allowed_keys`` is empty by default at the call site
    (:class:`capsule_emit.otel.processor.CapsuleOTelSpanExporter`).** No
    design note naming the real baggage keys to allow-list exists yet.
    Shipping a guessed key list would violate the "do not invent keys" rule,
    so v0 ships the mechanism wired to nothing; the day the real keys land,
    turning this on is a one-line config change, not a code change.

    Values are always digested, never carried clear -- baggage is
    caller-supplied string data with no allow-list of its own (unlike the
    semconv table above, ANY string can ride in a baggage entry), so this
    function applies the same digest-only default the rest of v0 uses for
    anything it cannot mechanically classify as safe.
    """
    if not baggage or not allowed_keys:
        return None
    tagged = {key: _sha256_hex(value) for key, value in baggage.items() if key in allowed_keys}
    return tagged or None
