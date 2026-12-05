# SPDX-License-Identifier: Apache-2.0
"""Signal 1, read off an OpenTelemetry span — the reference implementation of
``docs/whats-consequential.md``'s "Reading Signal 1 off an OpenTelemetry
span" section. The connector taxonomy's earlier Signal 1 work covered MCP
and LangChain retrofits but not OTel spans; this module fills that gap.

Deliberately does NOT reimplement the priority-order/fail-safe-default rule:
:data:`capsule_emit.connector.ConnectorEvent` already models ``http_method``
and ``commit_step_present`` as two of Signal 1's four inputs, and
:func:`capsule_emit.connector.classify_signal_1` already implements
"first signal present wins, unknown defaults to EFFECT". This module's only
job is translating OTel span attribute names the connector taxonomy has no
field for (``db.operation.name``, ``messaging.operation.type``,
``rpc.method``) into that same shared rule, so the priority order and the
fail-safe default live in exactly one place.
"""
from __future__ import annotations

from collections.abc import Mapping

from .. import _otel_table as _table
from ..connector import Classification, ConnectorEvent, classify_signal_1
from .attributes import SpanAttributeValue

__all__ = ["GENAI_INFERENCE_OPERATIONS", "classify_span_signal_1", "is_model_inference_span"]

#: ``gen_ai.operation.name`` values that name a model inference call, from the
#: pinned GenAI semconv (``allowlist.DEFAULT_SEMCONV_SOURCE``). Steven's ruling
#: on capsule-emit#516 (option B, 2026-12-03): such a span is an observation
#: and is not sealed by default. The set, and every other set this module
#: reads, comes from the Go reference's table (:mod:`capsule_emit._otel_table`,
#: generated from ``go/otelcollector/capsuleexporter/table.go``, which says
#: why each operation is in or out).
GENAI_INFERENCE_OPERATIONS = _table.INFERENCE_OPERATIONS


# DB and messaging values are trimmed of ASCII whitespace and case-folded only
# when they are pure ASCII, as the Go reference does: semconv values are ASCII
# enumerations, so a value holding any other character is unrecognized rather
# than mapped into a known one (str.upper maps U+017F to "S", so "\u017felect"
# would read SELECT). On an ASCII string str.upper/lower and Go's
# strings.ToUpper/ToLower agree.
def _db_operation_signal(op: str) -> bool | None:
    if not op.isascii():
        return None
    normalized = op.strip(_table.TRIM_CHARACTERS).upper()
    if normalized in _table.WRITE_DB_OPERATIONS:
        return True
    if normalized in _table.READ_DB_OPERATIONS:
        return False
    return None


def _messaging_operation_signal(op: str) -> bool | None:
    if not op.isascii():
        return None
    normalized = op.strip(_table.TRIM_CHARACTERS).lower()
    if normalized in _table.WRITE_MESSAGING_OPERATIONS:
        return True
    if normalized in _table.READ_MESSAGING_OPERATIONS:
        return False
    return None


# rpc.method carries no MCP-style hint and no HTTP verb -- only a bare method
# name (docs/whats-consequential.md, "OTel span" table: "an rpc.method name
# that does not read unambiguously as a verb" falls to the fail-safe). The
# table's prefixes are the unambiguous case; anything else is ambiguous by
# design.
def _rpc_method_signal(method: str) -> bool | None:
    if method.startswith(_table.MUTATING_RPC_PREFIXES):
        return True
    if method.startswith(_table.QUERY_RPC_PREFIXES):
        return False
    return None


def _span_commit_step_signal(attributes: Mapping[str, SpanAttributeValue]) -> bool | None:
    """``True``/``False``/``None`` — Signal 1's ``commit_step_present`` slot,
    read off whichever of ``db.operation.name`` / ``messaging.operation.type``
    / ``rpc.method`` is present, in that priority order (the order the
    taxonomy doc lists them in). Only reached when the span carries no
    ``http.request.method`` (see :func:`classify_span_signal_1`) -- span kind
    ``CLIENT`` alone, with none of these attributes present, is "not evidence
    of a read either way" per the taxonomy doc and falls straight through to
    ``classify_signal_1``'s own fail-safe default.
    """
    db_op = attributes.get(_table.DB_OPERATION_ATTRIBUTE)
    if isinstance(db_op, str):
        signal = _db_operation_signal(db_op)
        if signal is not None:
            return signal
    messaging_op = attributes.get(_table.MESSAGING_OPERATION_ATTRIBUTE)
    if isinstance(messaging_op, str):
        signal = _messaging_operation_signal(messaging_op)
        if signal is not None:
            return signal
    rpc_method = attributes.get(_table.RPC_METHOD_ATTRIBUTE)
    if isinstance(rpc_method, str):
        signal = _rpc_method_signal(rpc_method)
        if signal is not None:
            return signal
    return None


def _names_a_tool(attributes: Mapping[str, SpanAttributeValue]) -> bool:
    tool = attributes.get(_table.TOOL_NAME_ATTRIBUTE)
    return isinstance(tool, str) and bool(tool.strip())


def is_model_inference_span(attributes: Mapping[str, SpanAttributeValue]) -> bool:
    """Whether a span is a GenAI model-inference call: its
    ``gen_ai.operation.name`` is in :data:`GENAI_INFERENCE_OPERATIONS` and it
    carries no ``gen_ai.tool.name`` that is non-empty after trimming. The
    exporters classify such a span ``OBSERVATION``; the agentgateway trace
    join counts exactly these spans as model calls.
    """
    operation = attributes.get(_table.OPERATION_NAME_ATTRIBUTE)
    return (
        isinstance(operation, str)
        and operation in GENAI_INFERENCE_OPERATIONS
        and not _names_a_tool(attributes)
    )


def classify_span_signal_1(name: str, attributes: Mapping[str, SpanAttributeValue]) -> Classification:
    """Classify one span's own attributes -- never a parent's (worked example
    4: "classify per-span, not per-request" -- a caller that wants
    request-level classification must pass the request span's own
    attributes, not fold a child's into it).

    ``http.request.method`` takes priority when present (the taxonomy doc's
    table lists it first, and it is the one row :func:`classify_signal_1`
    already models directly via ``http_method``); everything else resolves to
    ``commit_step_present`` and shares that rule's priority + fail-safe
    default. A value holding a non-ASCII character is never read as a
    known one: such an HTTP method is an effect, and such a DB or messaging
    value decides nothing.

    A GenAI model-inference span (``gen_ai.operation.name`` in
    :data:`GENAI_INFERENCE_OPERATIONS`) classifies ``OBSERVATION`` before any
    of that, unless it also names a tool (``gen_ai.tool.name``): a model call
    is not an action done, and a tool span keeps the rules above.
    """
    if is_model_inference_span(attributes):
        return Classification.OBSERVATION
    http_method = attributes.get(_table.HTTP_METHOD_ATTRIBUTE)
    if isinstance(http_method, str) and http_method:
        event = ConnectorEvent(name=name, http_method=http_method)
        # An OTel-only guard: a method with a non-ASCII character is not one
        # of the ASCII read-only methods, so it is an effect, as in the Go
        # reference. classify_signal_1 itself keeps str.upper() for the
        # connector's other callers. The event is built first so its name
        # check still applies.
        if not http_method.isascii():
            return Classification.EFFECT
    else:
        event = ConnectorEvent(name=name, commit_step_present=_span_commit_step_signal(attributes))
    return classify_signal_1(event)
