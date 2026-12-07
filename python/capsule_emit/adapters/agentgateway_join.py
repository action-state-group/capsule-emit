# SPDX-License-Identifier: Apache-2.0
"""Join effect records to model calls by trace id (best effort).

Design note option B (``docs/design/otel-carriage.md``, section 4).  The
agentgateway adapter seals the W3C trace context a ``tools/call`` arrived with
as the ``org.agentactioncapsule.otel`` block.  Given the adopter's own trace
export (OTLP/JSON, one document or JSON Lines), this tool shows each effect record
in one of these states:

* **matched**: the provided export holds exactly one model call earlier in the
  same trace;
* **unresolved**: it holds several, so the call is not tied to one of them;
* **unmatched**: the provided export holds no earlier model call in this
  trace.  An export can miss spans, so this never says that no decision
  preceded the effect;
* **no trace**: the record carries no trace context (no
  ``org.agentactioncapsule.otel`` block);
* **trace not in export**: the record's trace is not in the provided export
  (unsampled or not exported);
* **can't place in time**: the trace is in the export, but no time at or
  before the call's start is known, so nothing is counted;
* **malformed trace context**: the record's block is not one a producer
  could have sealed (:func:`capsule_emit.otel.block.block_problems`), so it
  is not joined: it is neither looked up nor used for a boundary, and the row
  lists the problems found (``block_problems``).  The record's own
  verification is unaffected, and the join goes on with the other records.

Every record carrying the block is joined, whatever produced it (the
agentgateway adapter, the Python SDK exporter, ``seal_otlp_file`` or the Go
Collector exporter), as is an agentgateway record without one.  Each row is
judged on its own record's block.

This is correlation at trace level for review, never proof that a decision
caused an effect: one trace can hold several model and tool calls, and the
trace id is whatever the agent propagated.

The export is read directly, not through ``seal_otlp_file`` (which filters and
seals spans).  Trace ids are compared as the block stores them: ``SHA-256`` of
the 32-character lowercase hex id as UTF-8 (design note section 4 item 4), or
the clear id when a record was sealed with clear trace context.

A model call is a span that passes the exporters' model-inference test
(:func:`capsule_emit.otel.signal.is_model_inference_span`): an inference
operation, embeddings included, without a non-blank ``gen_ai.tool.name``.
"Earlier" means the model span started before the row's boundary, which is
always at or before the start of the call:

* an agentgateway planned record: the start of the gateway or client span its
  block names when that span is in the export (``span``), else the planned
  record's own timestamp, sealed before the tool ran (``record_time``; gateway
  and export clocks may differ);
* a record from the Python SDK exporter, ``seal_otlp_file`` or the Go
  Collector exporter, whose block names the effect's own span: that span's
  start (``span``);
* an agentgateway outcome on its own row: the span its block names only when
  that context was copied from the planned record, since otherwise it names
  the response side, after the tool ran.

Any other case is **can't place in time**.

Run::

    python -m capsule_emit.adapters.agentgateway_join \\
        --ledger ./capsule-ledger --traces traces.json --traces more.jsonl --json

Exit status: 0 when the join ran (whatever the states), 2 when an input could
not be read; a malformed export is an error, never shown as unmatched or no
trace.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from capsule_emit.ledger import read_ledger
from capsule_emit.otel.block import OTEL_BLOCK_KEY, block_problems
from capsule_emit.otel.signal import GENAI_INFERENCE_OPERATIONS, is_model_inference_span

__all__ = [
    "SOURCE_GRPC",
    "SOURCE_HEADERS",
    "SOURCE_PLANNED",
    "STATES",
    "TRACE_CONTEXT_KEY",
    "MODEL_OPERATIONS",
    "NOTE",
    "InputError",
    "JoinRow",
    "join",
    "load_export",
    "main",
]

#: ``compute_attestation`` key the agentgateway adapter seals beside the
#: ``org.agentactioncapsule.otel`` block, and its ``source`` values: which span
#: the block's ``span_id`` names.  Defined here, not in the adapter, so this
#: tool imports without grpc.
TRACE_CONTEXT_KEY = "ext.agentgateway.trace_context"
SOURCE_GRPC = "grpc_metadata"        # the gateway's guardrail span
SOURCE_HEADERS = "request_headers"   # the agent's client span
SOURCE_PLANNED = "planned_record"    # copied from the planned record

#: The ``gen_ai.operation.name`` values a model call can carry: the exporters'
#: inference operations (:data:`capsule_emit.otel.signal.GENAI_INFERENCE_OPERATIONS`).
#: The join counts a span as a model call exactly when it passes the exporters'
#: test, :func:`capsule_emit.otel.signal.is_model_inference_span`, which also
#: excludes a span carrying a non-blank ``gen_ai.tool.name``.
MODEL_OPERATIONS = GENAI_INFERENCE_OPERATIONS

#: The statement every output starts with.
NOTE = (
    "Best-effort, trace-level join. A row is matched when the provided export holds "
    "exactly one model call earlier in the same trace. This is correlation for review, "
    "not proof that a model call caused the effect: one trace can hold several model "
    "and tool calls, the trace id is the agent's claim, and an export can miss spans."
)

NO_TRACE = "no trace"
NOT_IN_EXPORT = "trace not in export"
CANNOT_PLACE = "can't place in time"
MALFORMED = "malformed trace context"
STATES = ("matched", "unresolved", "unmatched", NO_TRACE, NOT_IN_EXPORT, CANNOT_PLACE, MALFORMED)
CAUSE_NO_CONTEXT = "no_trace_context_on_record"
CAUSE_NOT_IN_EXPORT = "trace_not_in_export"
CAUSE_NO_BOUNDARY = "no_request_side_boundary"
CAUSE_MALFORMED = "otel_block_malformed"

#: Runtimes whose block names the effect's own span (the Python SDK exporter
#: and ``seal_otlp_file`` seal ``otel``; the Go Collector exporter seals
#: ``otel-collector``; none of them writes an ``effect`` member), so that
#: span's start is the start of the call.
SELF_SPAN_RUNTIMES = frozenset({"otel", "otel-collector"})
AGENTGATEWAY = "agentgateway"

_UUID_SUFFIX = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class InputError(Exception):
    """An input file or record could not be read; the join does not run."""


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# -- export ---------------------------------------------------------------


@dataclass(frozen=True)
class _Span:
    span_id: str
    start_ns: int
    model: bool


@dataclass
class _Export:
    #: clear trace id -> span id -> span
    traces: dict[str, dict[str, _Span]] = field(default_factory=dict)
    #: SHA-256(trace id) -> clear trace id
    by_digest: dict[str, str] = field(default_factory=dict)
    #: clear trace id -> SHA-256(span id) -> clear span id
    span_digests: dict[str, dict[str, str]] = field(default_factory=dict)
    #: clear trace id -> sorted model-call start times, built on first use
    _model_starts: dict[str, list[int]] = field(default_factory=dict)

    def add(self, trace_id: str, span: _Span, where: str = "") -> None:
        spans = self.traces.setdefault(trace_id, {})
        # The same span in two files (or twice in one) counts once; two
        # copies that disagree would make the result depend on file order.
        seen = spans.setdefault(span.span_id, span)
        if seen != span:
            raise InputError(
                f"{where}: span {trace_id}/{span.span_id} appears again with a different "
                "start time or model-call classification"
            )
        self.by_digest.setdefault(_sha256(trace_id), trace_id)
        self.span_digests.setdefault(trace_id, {})[_sha256(span.span_id)] = span.span_id
        self._model_starts.pop(trace_id, None)

    def earlier_model_calls(self, trace_id: str, boundary: int) -> int:
        """Model calls in the trace that started strictly before *boundary*."""
        starts = self._model_starts.get(trace_id)
        if starts is None:
            starts = sorted(s.start_ns for s in self.traces[trace_id].values() if s.model)
            self._model_starts[trace_id] = starts
        return bisect.bisect_left(starts, boundary)

    def find(self, block_trace_id: str) -> str | None:
        if _HEX64.match(block_trace_id):
            return self.by_digest.get(block_trace_id)
        if _HEX32.match(block_trace_id):
            return block_trace_id if block_trace_id in self.traces else None
        return None


def _otlp_id(value: Any, nbytes: int, where: str, what: str) -> str:
    """An OTLP/JSON id as lowercase hex.

    OTLP/JSON encodes ids as hex; some exporters write base64 (the protobuf
    JSON mapping).  Either is accepted, and the decoded length is checked.
    """
    if not isinstance(value, str) or not value:
        raise InputError(f"{where}: span {what} missing or not a string")
    lowered = value.lower()
    if len(lowered) == nbytes * 2 and all(c in "0123456789abcdef" for c in lowered):
        return _nonzero(lowered, where, what)
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != nbytes:
        raise InputError(f"{where}: span {what} {value!r} is neither {nbytes * 2}-char hex nor base64 of {nbytes} bytes")
    return _nonzero(raw.hex(), where, what)


def _nonzero(hex_id: str, where: str, what: str) -> str:
    if not hex_id.strip("0"):
        raise InputError(f"{where}: span {what} is all zeros")
    return hex_id


def _nanos(value: Any, where: str) -> int:
    if isinstance(value, bool):
        raise InputError(f"{where}: startTimeUnixNano is not an integer")
    # fixed64 in the OTLP proto: 0 <= value < 2**64.
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        value = int(value)
    if isinstance(value, int) and 0 <= value < 2**64:
        return value
    raise InputError(f"{where}: startTimeUnixNano missing or not an unsigned 64-bit integer")


#: The span attributes the model-call test reads (:func:`is_model_inference_span`).
_MODEL_TEST_KEYS = ("gen_ai.operation.name", "gen_ai.tool.name")


def _is_model_call(attributes: Any, where: str) -> bool:
    """Whether a span passes the exporters' model-inference test.

    Only the attributes that test reads are decoded.  A ``stringValue`` is
    passed as the string; another AnyValue type is passed as a non-string,
    which the test treats as naming no operation or no tool, as the exporters
    do.  Either key appearing twice, a value that is not an AnyValue object,
    or a ``stringValue`` that is not a string, is an error.
    """
    if attributes is None:
        return False
    if not isinstance(attributes, list):
        raise InputError(f"{where}: span attributes is not a list")
    found: dict[str, Any] = {}
    for attr in attributes:
        if not isinstance(attr, dict) or not isinstance(attr.get("key"), str):
            raise InputError(f"{where}: span attribute is not a {{key, value}} object")
        key = attr["key"]
        if key not in _MODEL_TEST_KEYS:
            continue
        if key in found:
            raise InputError(f"{where}: {key} appears more than once")
        value = attr.get("value")
        if not isinstance(value, dict):
            raise InputError(f"{where}: {key} is not an OTLP AnyValue object (such as a stringValue)")
        if "stringValue" in value:
            if not isinstance(value["stringValue"], str):
                raise InputError(f"{where}: {key} has a stringValue that is not a string")
            found[key] = value["stringValue"]
        else:
            # Another AnyValue type (intValue, boolValue, ...): not a string,
            # so it names no operation and no tool, as in the exporters.
            found[key] = value
    return is_model_inference_span(found)


def _list(container: dict[str, Any], key: str, where: str) -> list[Any]:
    value = container.get(key, [])
    if not isinstance(value, list):
        raise InputError(f"{where}: {key} is not a list")
    return value


def _add_document(export: _Export, doc: Any, where: str) -> None:
    if not isinstance(doc, dict) or "resourceSpans" not in doc:
        raise InputError(f"{where}: not an OTLP/JSON traces document (no resourceSpans)")
    for rs in _list(doc, "resourceSpans", where):
        if not isinstance(rs, dict):
            raise InputError(f"{where}: resourceSpans entry is not an object")
        scopes = _list(rs, "scopeSpans", where) + _list(rs, "instrumentationLibrarySpans", where)
        for scope in scopes:
            if not isinstance(scope, dict):
                raise InputError(f"{where}: scopeSpans entry is not an object")
            for span in _list(scope, "spans", where):
                if not isinstance(span, dict):
                    raise InputError(f"{where}: span is not an object")
                trace_id = _otlp_id(span.get("traceId"), 16, where, "traceId")
                span_id = _otlp_id(span.get("spanId"), 8, where, "spanId")
                start = _nanos(span.get("startTimeUnixNano"), where)
                model = _is_model_call(span.get("attributes"), where)
                export.add(trace_id, _Span(span_id, start, model), where)


def _json_lines(text: str, path: str, whole: ValueError) -> list[tuple[Any, str]]:
    """Parse *text* as JSON Lines after it failed as one document.

    A line that is not valid JSON is reported with its number.  When the
    whole text failed for a reason other than syntax (a number past the
    integer-digit limit) and its lines are not JSON on their own, it was one
    pretty-printed document, and the original error is reported for the file.
    """
    docs: list[tuple[Any, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            docs.append((json.loads(line), f"{path}:{lineno}"))
        except json.JSONDecodeError as exc:
            if not isinstance(whole, json.JSONDecodeError):
                raise InputError(f"{path}: invalid JSON: {whole}") from whole
            raise InputError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
        except ValueError as exc:
            raise InputError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return docs


def load_export(paths: Iterable[str | Path], export: _Export | None = None) -> _Export:
    """Read OTLP/JSON trace files (one document each, or JSON Lines)."""
    export = export if export is not None else _Export()
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise InputError(f"{path}: cannot read: {exc}") from exc
        # Any ValueError from the parser (invalid JSON, or a number past the
        # interpreter's integer-digit limit) is an input error, never a crash.
        try:
            docs: list[tuple[Any, str]] = [(json.loads(text), str(path))]
        except ValueError as whole:
            docs = _json_lines(text, str(path), whole)
        for doc, where in docs:
            _add_document(export, doc, where)
    return export


# -- ledger ---------------------------------------------------------------


@dataclass
class JoinRow:
    """One joined effect record (an agentgateway tools/call with its outcome
    folded in, or one record of its own) and its join state."""

    capsule_id: str
    tool: str
    outcome: str | None
    outcome_capsule_id: str | None
    state: str
    cause: str | None = None
    basis: str | None = None
    earlier_model_calls: int | None = None
    trace_source: str | None = None
    #: Whether the record has an ``effect`` member; the records of the Python
    #: exporter, ``seal_otlp_file`` and the Go Collector exporter have none (a
    #: span end is not an observed response), so their outcome is not recorded.
    effect_member: bool = True
    #: For a ``malformed trace context`` row, the problem codes
    #: (:data:`capsule_emit.otel.block.BLOCK_PROBLEM_CODES`); else ``None``.
    block_problems: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "capsule_id": self.capsule_id,
            "tool": self.tool,
            "outcome": self.outcome,
            "outcome_capsule_id": self.outcome_capsule_id,
            "state": self.state,
            "cause": self.cause,
            "basis": self.basis,
            "earlier_model_calls": self.earlier_model_calls,
            "trace_source": self.trace_source,
            "effect_member": self.effect_member,
            "block_problems": self.block_problems,
        }


def _compute(record: dict[str, Any]) -> dict[str, Any]:
    ma = record.get("model_attestation")
    ca = ma.get("compute_attestation") if isinstance(ma, dict) else None
    return ca if isinstance(ca, dict) else {}


def _record_nanos(record: dict[str, Any]) -> int:
    ts = record.get("timestamp")
    if not isinstance(ts, str):
        raise InputError(f"record {record.get('capsule_id')}: no timestamp")
    text = ts.strip().replace("Z", "+00:00")
    # fromisoformat on Python 3.9 takes at most 6 fractional digits.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise InputError(f"record {record.get('capsule_id')}: bad timestamp {ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def _has_block(record: dict[str, Any]) -> bool:
    """Whether the record carries the block member at all (JSON ``null``
    included, which is a malformed block, not an absent one)."""
    return OTEL_BLOCK_KEY in _compute(record)


#: Each record's block problems, by ``id()`` of the record, computed once
#: per join (:func:`_check_blocks`): pairing and the rows both read them.
_Problems = dict[int, list[str]]


def _check_blocks(records: list[dict[str, Any]]) -> _Problems:
    """The problems of each record's block; ``[]`` when it has none or is
    absent."""
    return {
        id(r): block_problems(_compute(r)[OTEL_BLOCK_KEY]) if _has_block(r) else []
        for r in records
    }


def _block(record: dict[str, Any], problems: _Problems) -> dict[str, Any] | None:
    """The record's block when it is well formed, else ``None`` (absent, or
    malformed)."""
    if not _has_block(record) or problems[id(record)]:
        return None
    block: dict[str, Any] = _compute(record)[OTEL_BLOCK_KEY]
    return block


def _source(record: dict[str, Any]) -> str | None:
    tc = _compute(record).get(TRACE_CONTEXT_KEY)
    return tc.get("source") if isinstance(tc, dict) else None


def _span_in_trace(export: _Export, trace: str, block_span_id: Any) -> _Span | None:
    if not isinstance(block_span_id, str):
        return None
    spans = export.traces[trace]
    if _HEX16.match(block_span_id):
        return spans.get(block_span_id)
    span_id = export.span_digests[trace].get(block_span_id)
    return spans[span_id] if span_id is not None else None


def _state(
    export: _Export,
    record: dict[str, Any],
    problems: _Problems,
    span_is_request: bool,
    time_is_request: bool,
) -> tuple[str, str | None, str | None, int | None]:
    """``(state, cause, basis, earlier)`` for one row, from its own block.

    Precedence: a malformed block is ``malformed trace context``, and nothing in it
    is read; no block is ``no trace``; a trace the export does not hold is
    ``trace not in export``; only then is a boundary chosen, and it must be at
    or before the call's start.  *span_is_request* says the span the block
    names starts at or before the call; *time_is_request* says the record was
    sealed before the call (an agentgateway planned record).  With neither
    available the row can't be placed in time and nothing is counted.
    """
    if problems[id(record)]:
        return MALFORMED, CAUSE_MALFORMED, None, None
    block = _block(record, problems)
    if block is None:
        return NO_TRACE, CAUSE_NO_CONTEXT, None, None
    trace = export.find(block["trace_id"])
    if trace is None:
        return NOT_IN_EXPORT, CAUSE_NOT_IN_EXPORT, None, None
    named = _span_in_trace(export, trace, block.get("span_id")) if span_is_request else None
    if named is not None:
        boundary, basis = named.start_ns, "span"
    elif time_is_request:
        boundary, basis = _record_nanos(record), "record_time"
    else:
        return CANNOT_PLACE, CAUSE_NO_BOUNDARY, None, None
    earlier = export.earlier_model_calls(trace, boundary)
    state = "unmatched" if earlier == 0 else "matched" if earlier == 1 else "unresolved"
    return state, None, basis, earlier


def _traces_conflict(planned: dict[str, Any], outcome: dict[str, Any], problems: _Problems) -> bool:
    """The outcome names a trace the planned record does not.

    Order pairing can chain a late response to the next call's plan
    (capsule-emit#542); a response that names another trace is then shown as
    its own row rather than folded into a call it does not belong to.  An
    outcome with a block chained to a planned record without a well-formed
    one is its own row too, so its trace context is judged rather than
    hidden, and so is an outcome whose block is malformed, which is shown as
    such rather than hidden in the planned record's row.
    """
    if not _has_block(outcome):
        return False
    a, b = _block(planned, problems), _block(outcome, problems)
    if b is None:
        return True
    return a is None or _digest_form(a["trace_id"]) != _digest_form(b["trace_id"])


def _digest_form(trace_id: str) -> str:
    """A block's trace id as the digest, whether it was sealed clear or not."""
    return _sha256(trace_id) if _HEX32.match(trace_id) else trace_id


def _effect(record: dict[str, Any]) -> dict[str, Any] | None:
    effect = record.get("effect")
    return effect if isinstance(effect, dict) else None


def _label(record: dict[str, Any]) -> str:
    """The row label: ``effect.type``, or for a record with no ``effect``
    member (every OTel exporter's) its ``action_id`` without the
    trailing ``/<uuid>``: the span name, or its digest, as sealed."""
    effect = _effect(record)
    if effect is not None:
        return str(effect.get("type"))
    return _UUID_SUFFIX.sub("", str(record.get("action_id")))


def join(records: Iterable[dict[str, Any]], export: _Export) -> list[JoinRow]:
    """Join effect records (in ledger order) to *export*.

    Every record carrying an ``org.agentactioncapsule.otel`` block is a row,
    whatever produced it, and so is an agentgateway record without one
    (``no trace``).  An agentgateway outcome that confirms a planned record is
    folded into that record's row; pairing stays among agentgateway records.
    """
    records = list(records)
    problems = _check_blocks(records)
    ag = [r for r in records if _compute(r).get("runtime") == AGENTGATEWAY]
    planned = {
        r["capsule_id"]: r
        for r in ag
        if (_effect(r) or {}).get("status") == "planned"
    }
    outcome_of: dict[str, dict[str, Any]] = {}
    folded: set[int] = set()
    for r in ag:
        if r.get("capsule_id") in planned:
            continue
        chain = r.get("chain") if isinstance(r.get("chain"), dict) else {}
        parent = chain.get("parent_capsule_id")
        if (
            chain.get("relation") == "confirms"
            and parent in planned
            and parent not in outcome_of
            and not _traces_conflict(planned[parent], r, problems)
        ):
            outcome_of[parent] = r
            folded.add(id(r))

    rows: list[JoinRow] = []
    for r in records:
        runtime = _compute(r).get("runtime")
        is_ag = runtime == AGENTGATEWAY
        if id(r) in folded or not (is_ag or _has_block(r)):
            continue
        cid = r.get("capsule_id")
        effect = _effect(r)
        if is_ag and cid in planned:
            # Each row is judged on its own block: a planned record without
            # one is "no trace", whatever its outcome carries.
            out = outcome_of.get(cid)
            state, cause, basis, earlier = _state(export, r, problems, True, True)
            rows.append(JoinRow(
                capsule_id=cid,
                tool=_label(r),
                outcome=(_effect(out) or {}).get("status") if out is not None else None,
                outcome_capsule_id=out.get("capsule_id") if out is not None else None,
                state=state, cause=cause, basis=basis, earlier_model_calls=earlier,
                trace_source=_source(r),
                block_problems=problems[id(r)] or None,
            ))
            continue
        if is_ag:
            # An outcome on its own row: its block names the response-side
            # span unless the context was copied from the planned record.
            span_is_request = _source(r) == SOURCE_PLANNED
        else:
            # Any other producer: only those whose block names the effect's
            # own span give a boundary; for the rest the side is unknown.
            span_is_request = isinstance(runtime, str) and runtime in SELF_SPAN_RUNTIMES
        state, cause, basis, earlier = _state(export, r, problems, span_is_request, False)
        rows.append(JoinRow(
            capsule_id=str(cid),
            tool=_label(r),
            outcome=effect.get("status") if effect is not None else None,
            outcome_capsule_id=str(cid) if effect is not None else None,
            state=state, cause=cause, basis=basis, earlier_model_calls=earlier,
            trace_source=_source(r) if is_ag else None,
            effect_member=effect is not None,
            block_problems=problems[id(r)] or None,
        ))
    return rows


# -- output ---------------------------------------------------------------


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _printable(value: str) -> str:
    """Ledger text made safe for a terminal: control characters escaped, so
    a tool name can neither add a line nor move the cursor."""
    return _CONTROL.sub(lambda m: f"\\u{ord(m.group()):04x}", value)


def _detail(row: JoinRow) -> str:
    if row.state == MALFORMED:
        return (
            f"the record's trace context (its {OTEL_BLOCK_KEY} block) is malformed "
            f"({', '.join(row.block_problems or [])}), so it is not joined"
        )
    if row.state == NO_TRACE:
        return "the record carries no trace context"
    if row.state == NOT_IN_EXPORT:
        return "the record's trace is not in the provided export (unsampled or not exported)"
    if row.state == CANNOT_PLACE:
        return (
            "the trace is in the provided export, but no time at or before the call's "
            "start is known, so earlier model calls are not counted"
        )
    if row.state == "unmatched":
        text = "the provided export holds no earlier model call in this trace"
    elif row.state == "matched":
        text = "the provided export holds one earlier model call in this trace"
    else:
        text = (
            f"the provided export holds {row.earlier_model_calls} earlier model calls "
            "in this trace; not tied to one"
        )
    return f"{text} (boundary: {row.basis})"


def _outcome_text(row: JoinRow) -> str:
    if row.outcome is not None:
        return row.outcome
    if not row.effect_member:
        return "no status in this record"
    return "no outcome record"


def summary(rows: list[JoinRow]) -> dict[str, int]:
    counts = {s: 0 for s in STATES}
    for row in rows:
        counts[row.state] += 1
    # Cause counts, kept beside the states for JSON readers of earlier
    # versions; each cause now belongs to exactly one state.
    for cause in (CAUSE_NO_CONTEXT, CAUSE_NOT_IN_EXPORT, CAUSE_NO_BOUNDARY, CAUSE_MALFORMED):
        counts[cause] = sum(1 for r in rows if r.cause == cause)
    return counts


_STATE_WIDTH = max(len(state) for state in STATES)


def render_text(rows: list[JoinRow]) -> str:
    lines = [NOTE, ""]
    for row in rows:
        lines.append(
            f"{row.state:<{_STATE_WIDTH}}  {_printable(row.tool)}  [{_printable(_outcome_text(row))}]  "
            f"{_printable(row.capsule_id[:16])}  {_detail(row)}"
        )
    c = summary(rows)
    lines += [
        "",
        f"rows {len(rows)}: " + ", ".join(f"{state} {c[state]}" for state in STATES),
    ]
    return "\n".join(lines)


def render_json(rows: list[JoinRow]) -> str:
    return json.dumps(
        {"note": NOTE, "rows": [r.as_dict() for r in rows], "summary": summary(rows)},
        indent=2,
    )


def _records(ledger: str) -> Iterator[dict[str, Any]]:
    try:
        yield from read_ledger(ledger)
    except InputError:
        raise
    except Exception as exc:
        raise InputError(f"{ledger}: cannot read ledger: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m capsule_emit.adapters.agentgateway_join",
        description="Best-effort, trace-level join of effect records carrying trace context to "
        "model calls in an OTLP/JSON trace export. Not proof of causation.",
    )
    parser.add_argument("--ledger", required=True, help="capsule-emit ledger (directory or flat file)")
    parser.add_argument(
        "--traces", required=True, action="append",
        help="OTLP/JSON trace export (one document or JSON Lines); repeat for several files",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    if not Path(args.ledger).exists():
        print(f"error: {args.ledger}: no such ledger", file=sys.stderr)
        return 2
    try:
        export = load_export(args.traces)
        rows = join(list(_records(args.ledger)), export)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(render_json(rows) if args.json else render_text(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
