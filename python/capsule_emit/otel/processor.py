# SPDX-License-Identifier: Apache-2.0
"""``CapsuleOTelSpanExporter`` -- the OTel processor/exporter itself.

**The Go Collector component is the reference.** Span classification,
the allow-list and the ``org.agentactioncapsule.otel`` block are owned by
capsule-emit's Go OpenTelemetry Collector component (capsule-emit#519), with
this module and :func:`capsule_emit.otel.seal_otlp_file` as its ports. This module composes at the OpenTelemetry *Python SDK*
level -- a ``SpanExporter`` any Python app's ``TracerProvider`` can register
-- the same way every other capsule-emit adapter plugs into its host
framework's own seam.

**Why ``SpanExporter``, not ``SpanProcessor.on_start``.** A capsule can only
be sealed once the action it describes is fully known -- classification,
resource/semconv attributes, and the error/ok outcome all live on the ENDED
span, never the one still running. ``SpanExporter.export()`` receives
already-ended, immutable ``ReadableSpan`` objects, which is exactly the
right shape: one call per span, after the fact, batched or not per the SDK's
own ``BatchSpanProcessor``/``SimpleSpanProcessor`` choice upstream of this
class.

**The exporter never attempts the reverse-join attribute itself, and this is
an OTel SDK constraint, not an oversight.** A ``ReadableSpan`` is immutable
by the time an exporter sees it -- the OpenTelemetry Python SDK's own
``Span.set_attribute()`` silently no-ops once ``end()`` has been called, on
ANY span, not just the exported one. There is no supported way for an
exporter to amend the very span it is exporting. An earlier version of this
module called ``opentelemetry.trace.get_current_span().set_attribute(...)``
from inside ``export()`` as a "best-effort" substitute -- but "current span
at export time" is not the exported span; under a synchronous
``SimpleSpanProcessor`` it is typically the PARENT (the child's context is
already detached by the time ``on_end`` fires), and under async/batched
export it is often nothing at all. Setting the attribute there stamps
a capsule reference onto the wrong span with no indication anything went
wrong -- a false join, which is worse than no join, so v0 does not attempt
it. For a guaranteed-correct join on the SAME span, call
:func:`stamp_capsule_reference` directly from application code BEFORE that
span's own ``span.end()`` -- the one place a live, mutable ``Span`` object is
still available.

**A span sealed inline is not sealed again.** ``seal(...,
trace_context="current")`` (:mod:`capsule_emit.surface`) seals a capsule that
carries the active span's block and, once the seal succeeds, records that
span's ids in an in-process set (:func:`_mark_sealed_inline`).
:meth:`CapsuleOTelSpanExporter.export` skips a span in that set. Nothing
else adds to it: a reference stamp alone never makes the exporter skip a
span.
"""
from __future__ import annotations

import re
import threading
import warnings
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from opentelemetry.sdk.trace.export import SpanExportResult

from agent_action_capsule.contracts import ProvenanceMode

from ..adapters._base import CapsuleEmitterBase
from ..connector import Classification
from ..core import EmitResult
from .attributes import SpanAttributeValue
from .block import (
    OTEL_BLOCK_KEY,
    OUTCOME_CONTEXT_KEY,
    OTelBlock,
    _sha256_hex,
    build_otel_block,
    build_outcome_context_block,
)
from .signal import classify_span_signal_1

__all__ = [
    "ACTION_VERB_ATTRIBUTE",
    "DECISION_ATTRIBUTE",
    "PROFILE_DECISIONS",
    "RECEIPT_DIGEST_ATTRIBUTE",
    "SpanFacts",
    "active_span_otel_block",
    "process_span_facts",
    "stamp_capsule_reference",
    "CapsuleOTelSpanExporter",
]

#: The AAC telemetry-binding profile's minimum attribute set
#: (agent-action-capsule ``docs/telemetry-binding-profile.md``): the
#: referenced capsule's ``capsule_id``, the mediated action's verb and the
#: guard's decision. The profile carries these under its own names, beside
#: any ``gen_ai.*`` attributes, never as a ``gen_ai.*``-shaped name.
RECEIPT_DIGEST_ATTRIBUTE = "receipt.digest"
ACTION_VERB_ATTRIBUTE = "action.verb"
DECISION_ATTRIBUTE = "decision"
#: The profile's five ``decision`` values.
PROFILE_DECISIONS = frozenset({"ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER"})
_CAPSULE_ID_RE = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class SpanFacts:
    """The subset of a ``ReadableSpan`` this module needs, as plain data --
    lets :func:`process_span_facts` and every test exercise the full
    classify -> allow-list -> seal path with zero OpenTelemetry SDK
    dependency; :class:`CapsuleOTelSpanExporter` is the only piece of this
    module that touches the real SDK types, translating a ``ReadableSpan``
    into exactly this shape at the boundary.

    Attributes:
        name: Span name.
        attributes: The span's own attributes -- never a parent's or a
            child's (see ``signal.classify_span_signal_1``'s per-span note).
        resource_attributes: The span's ``Resource`` attributes.
        trace_id: 32-lowercase-hex W3C trace ID.
        span_id: 16-lowercase-hex W3C span ID.
        parent_span_id: 16-lowercase-hex W3C span ID of the parent, or
            ``None`` for a root span.
        trace_flags: 2-lowercase-hex W3C trace flags, or ``None``.
        tracestate: The ``tracestate`` value, or ``None`` -- digested
            unconditionally (:mod:`capsule_emit.otel.block`), never read for
            any other purpose. From an OTLP file
            (:func:`capsule_emit.otel.backfill.seal_otlp_file`) it is the
            value exactly as received, as the Go Collector component reads
            it. From an SDK span it is the SDK's own serialization
            (``TraceState.to_header()``): the OpenTelemetry Python SDK parses
            the header and keeps no raw bytes, so a header with optional
            whitespace around its list members digests differently here than
            in the Go reference; a header already in that form digests the
            same.
        status_is_error: Whether the span's OTel ``Status`` is ``ERROR``.
        baggage: OpenTelemetry Baggage entries read from the current Context
            at ``export()`` call time, or ``None`` -- consulted ONLY for the
            caller-allow-listed keys in outcome-context tagging
            (:func:`capsule_emit.otel.block.build_outcome_context_block`);
            never otherwise read. Reliable under synchronous export (e.g.
            ``SimpleSpanProcessor``, where the originating Context is still
            attached); empty under async/batched export, same as every
            other "current context at export time" signal in this module --
            a missed tag, never a wrong one, since :func:`build_outcome_context_block`
            only ever adds keys, it does not invent values.
    """

    name: str
    attributes: Mapping[str, SpanAttributeValue]
    resource_attributes: Mapping[str, SpanAttributeValue] | None
    trace_id: str
    span_id: str
    parent_span_id: str | None
    trace_flags: str | None
    tracestate: str | None
    status_is_error: bool
    baggage: Mapping[str, str] | None = None


def process_span_facts(
    facts: SpanFacts,
    *,
    operator: str,
    developer: str,
    ledger: str | None = None,
    anchor: bool | None = None,
    clear_trace_context: bool = False,
    outcome_context_baggage_keys: frozenset[str] = frozenset(),
    admit_conditional: frozenset[str] = frozenset(),
    provenance_mode: ProvenanceMode | None = None,
    extra_compute: Mapping[str, Any] | None = None,
) -> EmitResult | None:
    """Classify *facts*, and seal a capsule iff it classifies ``EFFECT``.

    Returns ``None`` for an ``OBSERVATION`` -- v0 does not seal reads by
    default, the same "why reads are not sealed by default" posture
    ``docs/whats-consequential.md`` states for every other adapter (a read
    worth capturing is Signal 2's job, engine-side, direct ``seal()``, not
    this passive span tap). Returns ``None`` (warns, never raises) if sealing
    itself fails -- a broken ledger or anchor endpoint must not crash the
    host application's OTel export path, the same contract every other
    capsule-emit adapter makes.

    **The span name never reaches ``action_id`` in clear
    unless *clear_trace_context* says so.** A review caught this:
    an earlier version of this function passed the raw span name straight
    through as the emitter's ``action`` (and therefore into the sealed
    capsule's ``action_id`` and ``effect.type``, both plain, undigested
    fields) regardless of *clear_trace_context* -- while the SAME name was
    correctly gated inside ``otel_block["span_name"]``. That is exactly the
    "clear-safe, conditional ... never user-derived" span name the draft
    itself warns about (many real OTel instrumentations DO put dynamic data
    in a span name, e.g. an HTTP client span named with an unrendered
    route). ``action_label`` below applies the identical gate everywhere the
    name could leave the process.

    *admit_conditional* is passed through to
    :func:`capsule_emit.otel.block.build_otel_block`: the conditional semconv
    rows the deployment has checked and admits.

    *provenance_mode* and *extra_compute* are for the backfill importer
    (:func:`capsule_emit.otel.backfill.seal_otlp_file`); the live exporter
    never sets either. *extra_compute* members are added beside the
    ``org.agentactioncapsule.otel`` block and never replace it.

    **The record carries no ``effect`` member.** A span says that an
    operation ended and with what status, never the effect's response, so
    this tap cannot meet the confirmed-effect invariant (-05 section 5.3: no
    ``confirmed`` without a ``response_digest`` over the observed response,
    and ``failed`` is a runtime-reported failure with state known). The span
    status is committed only in ``agent_output_digest``. The record says it
    came from telemetry with top-level ``provenance: "collector"`` and
    ``runtime: "otel"``; the Go Collector exporter, the reference, writes
    ``runtime: "otel-collector"`` because that names the Collector component.
    """
    name = facts.name or "unknown"
    classification = classify_span_signal_1(name, facts.attributes or {})
    if classification is not Classification.EFFECT:
        return None
    action_label = name if clear_trace_context else _sha256_hex(name)

    try:
        # The block gets the span's own name: an empty one is omitted, as in
        # the Go reference, never written as the "unknown" fallback, which
        # only names the capsule's action and feeds the classifier (it
        # refuses an empty name).
        otel_block = build_otel_block(
            facts.name,
            trace_id=facts.trace_id,
            span_id=facts.span_id,
            parent_span_id=facts.parent_span_id,
            trace_flags=facts.trace_flags,
            tracestate=facts.tracestate,
            attributes=facts.attributes,
            resource_attributes=facts.resource_attributes,
            clear_trace_context=clear_trace_context,
            admit_conditional=admit_conditional,
        )
    except ValueError as exc:
        warnings.warn(f"capsule-emit otel: malformed span identifiers for {name!r}: {exc}", RuntimeWarning, stacklevel=2)
        return None

    compute_members: dict[str, Any] = {**(extra_compute or {}), OTEL_BLOCK_KEY: otel_block}
    outcome_context = build_outcome_context_block(facts.baggage, allowed_keys=outcome_context_baggage_keys)
    if outcome_context:
        compute_members[OUTCOME_CONTEXT_KEY] = outcome_context

    emitter = CapsuleEmitterBase(operator=operator, developer=developer, ledger=ledger, anchor=anchor)
    try:
        return emitter.emit_capsule(
            action_label,
            {"span_name": name},
            {"status": "ERROR" if facts.status_is_error else "OK"},
            runtime="otel",
            provenance="collector",
            action_type="fyi",
            extra_compute=compute_members,
            provenance_mode=provenance_mode,
        )
    except Exception as exc:  # noqa: BLE001 -- adapter boundary: never break the host's export path
        warnings.warn(f"capsule-emit otel: seal failed for span {name!r}: {exc}", RuntimeWarning, stacklevel=2)
        return None


def stamp_capsule_reference(
    span: Any,
    capsule_id: str | None,
    *,
    action_verb: str,
    decision: str | None = None,
) -> dict[str, str]:
    """Stamp a reference to a sealed capsule on a live span, in the AAC
    telemetry-binding profile's field names (agent-action-capsule
    ``docs/telemetry-binding-profile.md``, "Minimum attribute set").

    Sets ``receipt.digest`` to *capsule_id*, ``action.verb`` to
    *action_verb* and, when the caller has one, ``decision`` to *decision*.
    Without a decision the field is not set at all, never set empty (the
    profile forbids placeholders). With no *capsule_id* (no capsule was
    sealed) nothing is set: the profile's conformance rule 1 says to emit no
    event rather than fabricate a digest.

    The profile lists all three fields as MUST. A span stamped without
    ``decision`` carries a partial reference: it still finds the capsule,
    but is not a conforming profile event.

    Call it before ``span.end()``; an ended span ignores new attributes (see
    the module docstring). Returns the attributes it asked the span to set;
    a tracer's attribute limits may still drop or truncate them.

    Raises:
        ValueError: *capsule_id* is not 64 lowercase hex characters,
            *action_verb* is empty, *decision* is not one of :data:`PROFILE_DECISIONS`, or *span*
            already carries a different ``receipt.digest``. Nothing is set
            when it raises.
    """
    if capsule_id is None or capsule_id == "":
        return {}
    if not isinstance(capsule_id, str) or not _CAPSULE_ID_RE.fullmatch(capsule_id):
        raise ValueError(
            f"receipt.digest must be a capsule_id: 64 lowercase hex characters (SHA-256), got {capsule_id!r}"
        )
    if not isinstance(action_verb, str) or not action_verb.strip():
        raise ValueError(f"action.verb is required (the profile's MUST), got {action_verb!r}")
    if decision is not None and decision not in PROFILE_DECISIONS:
        raise ValueError(f"decision must be one of {sorted(PROFILE_DECISIONS)}, got {decision!r}")
    existing = getattr(span, "attributes", None)
    if isinstance(existing, Mapping) and existing.get(RECEIPT_DIGEST_ATTRIBUTE) != capsule_id:
        # A span attribute cannot be removed, so stamping over another
        # reference (or a stray verb or decision with no receipt) would leave
        # its fields beside this capsule's receipt.digest.
        present = [k for k in (RECEIPT_DIGEST_ATTRIBUTE, ACTION_VERB_ATTRIBUTE, DECISION_ATTRIBUTE) if k in existing]
        if present:
            raise ValueError(
                f"span already carries {present} for another reference; a span carries one capsule reference"
            )
    stamped = {RECEIPT_DIGEST_ATTRIBUTE: capsule_id, ACTION_VERB_ATTRIBUTE: action_verb}
    if decision:
        stamped[DECISION_ATTRIBUTE] = decision
    for key, value in stamped.items():
        span.set_attribute(key, value)
    return stamped


#: Spans that ``seal(..., trace_context="current")`` sealed, keyed by their
#: integer ``(trace_id, span_id)``: the SDK hands the exporter a new
#: ``ReadableSpan`` object at ``end()``, so the live span object itself cannot
#: be the key. In-process only, since the exporter that reads it runs in the
#: same ``TracerProvider``. Keys are kept (several exporters may see one
#: span) and evicted oldest-first past :data:`_SEALED_INLINE_MAX`, which is
#: well above the SDK batch processor's default queue (2048 spans); a span
#: exported after its key was evicted is sealed again by the exporter.
_SEALED_INLINE: OrderedDict[tuple[int, int], bool] = OrderedDict()
_SEALED_INLINE_MAX = 16384
_SEALED_INLINE_LOCK = threading.Lock()


def _span_key(span: Any) -> tuple[int, int] | None:
    ctx = span.get_span_context() if hasattr(span, "get_span_context") else getattr(span, "context", None)
    if ctx is None or not getattr(ctx, "is_valid", False):
        return None
    return (ctx.trace_id, ctx.span_id)


def _mark_sealed_inline(span: Any) -> None:
    """Record that *span* was sealed inline. Only a recording span is marked:
    nothing else reaches this process's exporter."""
    if not getattr(span, "is_recording", lambda: False)():
        return
    key = _span_key(span)
    if key is None:
        return
    with _SEALED_INLINE_LOCK:
        _SEALED_INLINE[key] = True
        _SEALED_INLINE.move_to_end(key)
        while len(_SEALED_INLINE) > _SEALED_INLINE_MAX:
            _SEALED_INLINE.popitem(last=False)


def _is_sealed_inline(span: Any) -> bool:
    """Whether *span* was sealed inline. The mark is not consumed: several
    exporters on one ``TracerProvider`` each receive the same ended span."""
    key = _span_key(span)
    if key is None:
        return False
    with _SEALED_INLINE_LOCK:
        return key in _SEALED_INLINE


def active_span_otel_block() -> tuple[Any, OTelBlock] | None:
    """The active OpenTelemetry span and its ``org.agentactioncapsule.otel``
    block, built exactly as :class:`CapsuleOTelSpanExporter` builds it for
    that span with its default options (digest-only ids). ``None`` when
    ``opentelemetry`` is not installed, no span is active, or the span's ids
    are not valid. The block reflects the span's attributes at call time.
    """
    try:
        from opentelemetry import trace
    except ImportError:
        return None
    span = trace.get_current_span()
    ctx = span.get_span_context()
    if not ctx.is_valid:
        return None
    if hasattr(span, "attributes") and hasattr(span, "resource"):
        facts = _facts_from_readable_span(span)
    else:  # a span without SDK data, e.g. a propagated remote parent: ids only
        facts = _facts_from_context(ctx)
    try:
        block = build_otel_block(
            facts.name,
            trace_id=facts.trace_id,
            span_id=facts.span_id,
            parent_span_id=facts.parent_span_id,
            trace_flags=facts.trace_flags,
            tracestate=facts.tracestate,
            attributes=facts.attributes,
            resource_attributes=facts.resource_attributes,
        )
    except ValueError:
        return None
    return span, block


def _facts_from_readable_span(span: Any, *, baggage: Mapping[str, str] | None = None) -> SpanFacts:
    from opentelemetry.trace import format_span_id, format_trace_id

    ctx = span.context
    parent_span_id = None
    if span.parent is not None:
        parent_span_id = format_span_id(span.parent.span_id)
    tracestate = _sdk_tracestate(ctx)
    status_is_error = False
    if span.status is not None:
        status_is_error = span.status.status_code.name == "ERROR"
    return SpanFacts(
        name=span.name,
        attributes=dict(span.attributes or {}),
        resource_attributes=dict(span.resource.attributes) if span.resource is not None else None,
        trace_id=format_trace_id(ctx.trace_id),
        span_id=format_span_id(ctx.span_id),
        parent_span_id=parent_span_id,
        trace_flags=f"{int(ctx.trace_flags):02x}",
        tracestate=tracestate,
        status_is_error=status_is_error,
        baggage=baggage,
    )


def _sdk_tracestate(ctx: Any) -> str | None:
    """The SDK's serialization of *ctx*'s ``TraceState``, or ``None``. The SDK
    keeps no raw header bytes, so this is the value the digest covers for an
    SDK span (see :attr:`SpanFacts.tracestate`)."""
    return ctx.trace_state.to_header() if ctx.trace_state else None


def _facts_from_context(ctx: Any) -> SpanFacts:
    """Span facts from a bare ``SpanContext``: ids, flags and tracestate, no
    name, attributes, resource or parent."""
    from opentelemetry.trace import format_span_id, format_trace_id

    tracestate = _sdk_tracestate(ctx)
    return SpanFacts(
        name="",
        attributes={},
        resource_attributes=None,
        trace_id=format_trace_id(ctx.trace_id),
        span_id=format_span_id(ctx.span_id),
        parent_span_id=None,
        trace_flags=f"{int(ctx.trace_flags):02x}",
        tracestate=tracestate,
        status_is_error=False,
    )


class CapsuleOTelSpanExporter:
    """``opentelemetry.sdk.trace.export.SpanExporter`` that seals one capsule
    per span classified ``EFFECT``.

        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor
        from capsule_emit.otel import CapsuleOTelSpanExporter

        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(
            CapsuleOTelSpanExporter(operator="acme-co", developer="my-agent@v1")
        ))

    Requires ``pip install "capsule-emit[otel]"`` (opentelemetry-sdk) --
    imported lazily inside :meth:`export`, never at module import time, so
    the rest of :mod:`capsule_emit.otel` (and every test that only needs
    :class:`SpanFacts`) stays importable without it.

    ``tracestate_digest`` covers the SDK's serialization of the span's
    ``TraceState`` (:attr:`SpanFacts.tracestate`), since the SDK keeps no raw
    header: it equals the Go Collector component's digest whenever the
    received header is already in that form.
    """

    def __init__(
        self,
        *,
        operator: str,
        developer: str,
        ledger: str | None = None,
        anchor: bool | None = None,
        clear_trace_context: bool = False,
        outcome_context_baggage_keys: frozenset[str] = frozenset(),
        admit_conditional: frozenset[str] = frozenset(),
    ) -> None:
        self._operator = operator
        self._developer = developer
        self._ledger = ledger
        self._anchor = anchor
        self._clear_trace_context = clear_trace_context
        self._outcome_context_baggage_keys = outcome_context_baggage_keys
        self._admit_conditional = admit_conditional

    def export(self, spans: Sequence[Any]) -> SpanExportResult:
        from opentelemetry.baggage import get_all as get_current_baggage
        from opentelemetry.sdk.trace.export import SpanExportResult

        # Read once per export() call, not per span: Baggage lives on the
        # Context, not on any individual ReadableSpan, and every span in
        # *spans* is exported under the same call. Empty under async/batched
        # export, where no Context is attached by the time this runs -- see
        # SpanFacts.baggage's docstring.
        baggage = dict(get_current_baggage()) or None

        for span in spans:
            if _is_sealed_inline(span):
                continue  # seal(..., trace_context="current") already sealed this span
            facts = _facts_from_readable_span(span, baggage=baggage)
            process_span_facts(
                facts,
                operator=self._operator,
                developer=self._developer,
                ledger=self._ledger,
                anchor=self._anchor,
                clear_trace_context=self._clear_trace_context,
                outcome_context_baggage_keys=self._outcome_context_baggage_keys,
                admit_conditional=self._admit_conditional,
            )
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None

    def force_flush(self, timeout_millis: int = 30000) -> bool:  # noqa: ARG002 -- SpanExporter interface
        return True
