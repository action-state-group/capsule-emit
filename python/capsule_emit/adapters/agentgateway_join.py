# SPDX-License-Identifier: Apache-2.0
"""Join agentgateway effect records to model calls by trace id (best effort).

Design note option B (``docs/design/otel-carriage.md``, section 4).  The
agentgateway adapter seals the W3C trace context a ``tools/call`` arrived with
as the ``org.agentactioncapsule.otel`` block.  Given the adopter's own trace
export (OTLP/JSON, one document or JSON Lines), this tool shows each tool call
in one of four states:

* **matched**: the provided export holds exactly one model call earlier in the
  same trace;
* **unresolved**: it holds several, so the call is not tied to one of them;
* **unmatched**: the provided export holds no earlier model call in this
  trace.  An export can miss spans, so this never says that no decision
  preceded the effect;
* **no trace**, with its cause: the record carries no trace context, or the
  record's trace is not in the provided export (unsampled or not exported).

This is correlation at trace level for review, never proof that a decision
caused an effect: one trace can hold several model and tool calls, and the
trace id is whatever the agent propagated.

The export is read directly, not through ``seal_otlp_file`` (which filters and
seals spans).  Trace ids are compared as the block stores them: ``SHA-256`` of
the 32-character lowercase hex id as UTF-8 (design note section 4 item 4), or
the clear id when a record was sealed with clear trace context.

A model call here is a generation call: a span whose ``gen_ai.operation.name``
is one of :data:`MODEL_OPERATIONS` (embeddings calls are not counted: they
choose no tool).  "Earlier" means the model span started before the
row's boundary: the start of the gateway or client span the planned record's
block names when that span is in the export (``span``), else the planned
record's own timestamp (``record_time``; gateway and export clocks may
differ).  An outcome sealed without a planned record in the ledger is its own
row and uses the response side (``response_span`` / ``response_record_time``),
which is later than the call itself, so it can count a model call made while
the tool ran.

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
from capsule_emit.otel.block import OTEL_BLOCK_KEY
from capsule_emit.otel.signal import GENAI_INFERENCE_OPERATIONS

__all__ = [
    "SOURCE_GRPC",
    "SOURCE_HEADERS",
    "SOURCE_PLANNED",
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

#: The generation calls the join counts: the OTel inference operations
#: (:data:`capsule_emit.otel.signal.GENAI_INFERENCE_OPERATIONS`, from the Go
#: reference's table) minus ``embeddings``.  An embeddings call produces no
#: model output and so chooses no tool; counting it would turn matched rows
#: into unresolved ones.  ``execute_tool`` and the agent operations are not
#: inference operations, so they are not counted either.
MODEL_OPERATIONS = GENAI_INFERENCE_OPERATIONS - {"embeddings"}

#: The statement every output starts with.
NOTE = (
    "Best-effort, trace-level join. A row is matched when the provided export holds "
    "exactly one model call earlier in the same trace. This is correlation for review, "
    "not proof that a model call caused the effect: one trace can hold several model "
    "and tool calls, the trace id is the agent's claim, and an export can miss spans."
)

STATES = ("matched", "unresolved", "unmatched", "no trace")
CAUSE_NO_CONTEXT = "no_trace_context_on_record"
CAUSE_NOT_IN_EXPORT = "trace_not_in_export"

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

    def add(self, trace_id: str, span: _Span, where: str = "") -> None:
        spans = self.traces.setdefault(trace_id, {})
        # The same span in two files (or twice in one) counts once; two
        # copies that disagree would make the result depend on file order.
        seen = spans.setdefault(span.span_id, span)
        if seen != span:
            raise InputError(
                f"{where}: span {trace_id}/{span.span_id} appears again with a different "
                "start time or operation"
            )
        self.by_digest.setdefault(_sha256(trace_id), trace_id)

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


def _operation(attributes: Any, where: str) -> str | None:
    if attributes is None:
        return None
    if not isinstance(attributes, list):
        raise InputError(f"{where}: span attributes is not a list")
    operation: str | None = None
    for attr in attributes:
        if not isinstance(attr, dict) or not isinstance(attr.get("key"), str):
            raise InputError(f"{where}: span attribute is not a {{key, value}} object")
        if attr["key"] == "gen_ai.operation.name":
            if operation is not None:
                raise InputError(f"{where}: gen_ai.operation.name appears more than once")
            value = attr.get("value")
            if not isinstance(value, dict) or not isinstance(value.get("stringValue"), str):
                raise InputError(f"{where}: gen_ai.operation.name is not a stringValue")
            operation = value["stringValue"]
    return operation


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
                op = _operation(span.get("attributes"), where)
                export.add(trace_id, _Span(span_id, start, op in MODEL_OPERATIONS), where)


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
    """One tools/call (or one unchained outcome) and its join state."""

    capsule_id: str
    tool: str
    outcome: str | None
    outcome_capsule_id: str | None
    state: str
    cause: str | None = None
    basis: str | None = None
    earlier_model_calls: int | None = None
    trace_source: str | None = None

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


def _block(record: dict[str, Any]) -> dict[str, Any] | None:
    block = _compute(record).get(OTEL_BLOCK_KEY)
    if block is None:
        return None
    if not isinstance(block, dict) or not isinstance(block.get("trace_id"), str):
        raise InputError(f"record {record.get('capsule_id')}: malformed {OTEL_BLOCK_KEY} block")
    return block


def _source(record: dict[str, Any]) -> str | None:
    tc = _compute(record).get(TRACE_CONTEXT_KEY)
    return tc.get("source") if isinstance(tc, dict) else None


def _span_in_trace(spans: dict[str, _Span], block_span_id: Any) -> _Span | None:
    if not isinstance(block_span_id, str):
        return None
    if _HEX16.match(block_span_id):
        return spans.get(block_span_id)
    for span_id, span in spans.items():
        if _sha256(span_id) == block_span_id:
            return span
    return None


def _state(
    export: _Export,
    block: dict[str, Any] | None,
    time_record: dict[str, Any],
    time_block: dict[str, Any] | None,
    response_side: bool,
    span_is_request: bool = True,
) -> tuple[str, str | None, str | None, int | None]:
    """``(state, cause, basis, earlier)`` for one row."""
    if block is None:
        return "no trace", CAUSE_NO_CONTEXT, None, None
    trace = export.find(block["trace_id"])
    if trace is None:
        return "no trace", CAUSE_NOT_IN_EXPORT, None, None
    spans = export.traces[trace]
    named = None
    if time_block is not None and time_block.get("trace_id") == block["trace_id"]:
        named = _span_in_trace(spans, time_block.get("span_id"))
    if named is not None:
        boundary, basis = named.start_ns, "span"
    else:
        boundary, basis = _record_nanos(time_record), "record_time"
    # On an unchained outcome the record time is the response's, and so is
    # the named span unless the context was copied from the planned record.
    if response_side and (named is None or not span_is_request):
        basis = "response_" + basis
    earlier = sum(1 for s in spans.values() if s.model and s.start_ns < boundary)
    state = "unmatched" if earlier == 0 else "matched" if earlier == 1 else "unresolved"
    return state, None, basis, earlier


def _traces_conflict(planned: dict[str, Any], outcome: dict[str, Any]) -> bool:
    """Both records name a trace and the traces differ.

    Order pairing can chain a late response to the next call's plan
    (capsule-emit#542); a response that names another trace is then shown as
    its own row rather than folded into a call it does not belong to.
    """
    a, b = _block(planned), _block(outcome)
    return a is not None and b is not None and _digest_form(a["trace_id"]) != _digest_form(b["trace_id"])


def _digest_form(trace_id: str) -> str:
    """A block's trace id as the digest, whether it was sealed clear or not."""
    return _sha256(trace_id) if _HEX32.match(trace_id) else trace_id


def join(records: Iterable[dict[str, Any]], export: _Export) -> list[JoinRow]:
    """Join agentgateway records (in ledger order) to *export*."""
    ag = [r for r in records if _compute(r).get("runtime") == "agentgateway"]
    planned = {
        r["capsule_id"]: r
        for r in ag
        if isinstance(r.get("effect"), dict) and r["effect"].get("status") == "planned"
    }
    outcome_of: dict[str, dict[str, Any]] = {}
    standalone: list[dict[str, Any]] = []
    for r in ag:
        if r.get("capsule_id") in planned:
            continue
        chain = r.get("chain") if isinstance(r.get("chain"), dict) else {}
        parent = chain.get("parent_capsule_id")
        if (
            chain.get("relation") == "confirms"
            and parent in planned
            and parent not in outcome_of
            and not _traces_conflict(planned[parent], r)
        ):
            outcome_of[parent] = r
        else:
            standalone.append(r)

    standalone_ids = {id(r) for r in standalone}
    rows: list[JoinRow] = []
    for r in ag:
        cid = r.get("capsule_id")
        if cid in planned:
            out = outcome_of.get(cid)
            own = _block(r)
            block = own if own is not None else (_block(out) if out is not None else None)
            # The boundary is always the planned phase: the outcome's block
            # names a response-side span, after the tool ran.
            state, cause, basis, earlier = _state(export, block, r, own, response_side=False)
            source = _source(r) if own is not None else (_source(out) if out is not None else None)
            rows.append(JoinRow(
                capsule_id=cid,
                tool=str(r["effect"].get("type")),
                outcome=out["effect"].get("status") if out is not None else None,
                outcome_capsule_id=out.get("capsule_id") if out is not None else None,
                state=state, cause=cause, basis=basis, earlier_model_calls=earlier,
                trace_source=source,
            ))
        elif id(r) in standalone_ids:
            block = _block(r)
            state, cause, basis, earlier = _state(
                export, block, r, block, response_side=True,
                span_is_request=_source(r) == SOURCE_PLANNED,
            )
            effect = r.get("effect") if isinstance(r.get("effect"), dict) else {}
            rows.append(JoinRow(
                capsule_id=str(cid),
                tool=str(effect.get("type")),
                outcome=effect.get("status"),
                outcome_capsule_id=str(cid),
                state=state, cause=cause, basis=basis, earlier_model_calls=earlier,
                trace_source=_source(r),
            ))
    return rows


# -- output ---------------------------------------------------------------


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _printable(value: str) -> str:
    """Ledger text made safe for a terminal: control characters escaped, so
    a tool name can neither add a line nor move the cursor."""
    return _CONTROL.sub(lambda m: f"\\u{ord(m.group()):04x}", value)


def _detail(row: JoinRow) -> str:
    if row.state == "no trace":
        if row.cause == CAUSE_NO_CONTEXT:
            return "the record carries no trace context"
        return "the record's trace is not in the provided export (unsampled or not exported)"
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


def summary(rows: list[JoinRow]) -> dict[str, int]:
    counts = {s: 0 for s in STATES}
    for row in rows:
        counts[row.state] += 1
    counts[CAUSE_NO_CONTEXT] = sum(1 for r in rows if r.cause == CAUSE_NO_CONTEXT)
    counts[CAUSE_NOT_IN_EXPORT] = sum(1 for r in rows if r.cause == CAUSE_NOT_IN_EXPORT)
    return counts


def render_text(rows: list[JoinRow]) -> str:
    lines = [NOTE, ""]
    for row in rows:
        outcome = row.outcome or "no outcome record"
        lines.append(
            f"{row.state:<10}  {_printable(row.tool)}  [{_printable(outcome)}]  "
            f"{_printable(row.capsule_id[:16])}  {_detail(row)}"
        )
    c = summary(rows)
    lines += [
        "",
        f"rows {len(rows)}: matched {c['matched']}, unresolved {c['unresolved']}, "
        f"unmatched {c['unmatched']}, no trace {c['no trace']} "
        f"(no trace context on record {c[CAUSE_NO_CONTEXT]}, "
        f"trace not in export {c[CAUSE_NOT_IN_EXPORT]})",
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
        description="Best-effort, trace-level join of agentgateway effect records to "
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
