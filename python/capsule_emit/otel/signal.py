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

from ..connector import Classification, ConnectorEvent, classify_signal_1
from .attributes import SpanAttributeValue

__all__ = ["GENAI_INFERENCE_OPERATIONS", "classify_span_signal_1"]

#: ``gen_ai.operation.name`` values that name a model inference call, from the
#: pinned GenAI semconv (``allowlist.DEFAULT_SEMCONV_SOURCE``,
#: ``model/gen-ai/registry.yaml``). Steven's ruling on capsule-emit#516
#: (option B, 2026-12-03): such a span is an observation and is not sealed by
#: default. Deliberately absent, so they keep the fail-safe default:
#: ``fetch_response`` (the registry: "without performing inference"),
#: ``retrieval`` (a vector-store search, not a model call), ``execute_tool``,
#: and the agent, workflow, plan and memory operations.
GENAI_INFERENCE_OPERATIONS = frozenset({"chat", "generate_content", "text_completion", "embeddings"})

_WRITE_DB_OPS = frozenset({"INSERT", "UPDATE", "DELETE", "MERGE"})
_READ_DB_OPS = frozenset({"SELECT"})

_WRITE_MESSAGING_OPS = frozenset({"create", "send", "settle"})
_READ_MESSAGING_OPS = frozenset({"receive", "process"})

# rpc.method carries no MCP-style hint and no HTTP verb -- only a bare method
# name (docs/whats-consequential.md, "OTel span" table: "an rpc.method name
# that does not read unambiguously as a verb" falls to the fail-safe). These
# prefixes are the unambiguous case; anything else is ambiguous by design.
_MUTATING_RPC_PREFIXES = (
    "Create", "Update", "Delete", "Put", "Post", "Insert", "Remove", "Set",
    "Write", "Patch", "Merge", "Cancel", "Submit", "Register", "Revoke", "Grant",
)
_QUERY_RPC_PREFIXES = (
    "Get", "List", "Describe", "Read", "Query", "Find", "Search", "Lookup",
    "Check", "Head", "Fetch", "Watch",
)


def _db_operation_signal(op: str) -> bool | None:
    normalized = op.strip().upper()
    if normalized in _WRITE_DB_OPS:
        return True
    if normalized in _READ_DB_OPS:
        return False
    return None


def _messaging_operation_signal(op: str) -> bool | None:
    normalized = op.strip().lower()
    if normalized in _WRITE_MESSAGING_OPS:
        return True
    if normalized in _READ_MESSAGING_OPS:
        return False
    return None


def _rpc_method_signal(method: str) -> bool | None:
    if method.startswith(_MUTATING_RPC_PREFIXES):
        return True
    if method.startswith(_QUERY_RPC_PREFIXES):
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
    db_op = attributes.get("db.operation.name")
    if isinstance(db_op, str):
        signal = _db_operation_signal(db_op)
        if signal is not None:
            return signal
    messaging_op = attributes.get("messaging.operation.type")
    if isinstance(messaging_op, str):
        signal = _messaging_operation_signal(messaging_op)
        if signal is not None:
            return signal
    rpc_method = attributes.get("rpc.method")
    if isinstance(rpc_method, str):
        signal = _rpc_method_signal(rpc_method)
        if signal is not None:
            return signal
    return None


def _names_a_tool(attributes: Mapping[str, SpanAttributeValue]) -> bool:
    tool = attributes.get("gen_ai.tool.name")
    return isinstance(tool, str) and bool(tool.strip())


def classify_span_signal_1(name: str, attributes: Mapping[str, SpanAttributeValue]) -> Classification:
    """Classify one span's own attributes -- never a parent's (worked example
    4: "classify per-span, not per-request" -- a caller that wants
    request-level classification must pass the request span's own
    attributes, not fold a child's into it).

    ``http.request.method`` takes priority when present (the taxonomy doc's
    table lists it first, and it is the one row :func:`classify_signal_1`
    already models directly via ``http_method``); everything else resolves to
    ``commit_step_present`` and shares that rule's priority + fail-safe
    default.

    A GenAI model-inference span (``gen_ai.operation.name`` in
    :data:`GENAI_INFERENCE_OPERATIONS`) classifies ``OBSERVATION`` before any
    of that, unless it also names a tool (``gen_ai.tool.name``): a model call
    is not an action done, and a tool span keeps the rules above.
    """
    operation = attributes.get("gen_ai.operation.name")
    if (
        isinstance(operation, str)
        and operation in GENAI_INFERENCE_OPERATIONS
        and not _names_a_tool(attributes)
    ):
        return Classification.OBSERVATION
    http_method = attributes.get("http.request.method")
    if isinstance(http_method, str) and http_method:
        event = ConnectorEvent(name=name, http_method=http_method)
    else:
        event = ConnectorEvent(name=name, commit_step_present=_span_commit_step_signal(attributes))
    return classify_signal_1(event)
