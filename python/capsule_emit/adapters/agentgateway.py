# SPDX-License-Identifier: Apache-2.0
"""agentgateway adapter for capsule-emit.

Implements agentgateway's ``mcpGuardrails`` ``ExtMcp`` gRPC hook so that every
MCP ``tools/call`` routed through agentgateway is sealed into verifiable
Agent Action Capsules.  Read-only MCP methods (``tools/list``, ``resources/read``,
etc.) are filtered at the **gateway config layer** — they never reach this service.

Architecture::

    LLM agent
      ↓  MCP tools/call
    agentgateway (Rust proxy)
      ↓  mcpGuardrails gRPC CheckRequest  → capsule-emit (PLANNED capsule sealed)
      ↓  forwards to upstream MCP server
      ↑  response from MCP server
      ↑  mcpGuardrails gRPC CheckResponse → capsule-emit (outcome capsule sealed,
      ↑                                      chained to the planned one)
      ↑  response to LLM agent

Two records per call
--------------------
``CheckRequest`` seals a **planned** capsule (``effect.status="planned"``) the
moment the gateway shows us the call — before any other processor, the
upstream server, or the transport gets a say.  ``CheckResponse`` seals the
**outcome**: ``effect.status="confirmed"`` when the tool result is a normal
result, ``verdict="errored"`` / ``effect.status="failed"`` when it is a
JSON-RPC error or carries ``isError: true``; either way ``confirms``-chained
to the planned capsule.

This is the same planned → confirmed/failed shape the LangChain listener
seals, and it is what makes a call that never produces a response — a
guardrail processor listed *before* this one rejecting it, an upstream
transport error, a gateway restart — leave a receipt instead of nothing.
agentgateway runs processors in order and the first ``Reject`` short-circuits
the request phase; the response phase is never run for that call.  With a
single sealed-at-response record, such a call was invisible.  With the
planned record it is a capsule whose outcome never arrived, which is exactly
what happened.

Pairing
-------
The ExtMcp proto carries no per-call identifier, so request and response are
paired by order.  Pairing is only ever *asserted* when it is unambiguous:

* one planned call pending → the response is chained to it;
* a pending planned call older than ``CAPSULE_AG_PENDING_TTL`` seconds is
  expired first (its planned capsule is the record of it) so a dropped
  response cannot shift every later pairing by one;
* more than one pending after expiry (concurrent HTTP sessions, or a rejected
  call whose response never came and has not yet expired) → the outcome is
  sealed **unchained**, naming the candidate planned capsule ids under
  ``compute_attestation["ext.agentgateway.pairing"]``, and every pending
  entry is cleared (their planned capsules stand; none of them can claim a
  later response either) so the next call pairs cleanly.  A guessed pairing
  is a false record; an unresolved one is a true one.

Gateway config snippet (config.yaml)::

    policies:
      mcpGuardrails:
        processors:
          # List this processor AFTER any processor that can reject a call
          # if you want the planned record to reflect only calls that reached
          # the backend; list it FIRST to record every attempt, refused or not.
          - kind: remote
            host: "localhost:50051"
            methods:
              "tools/call": full
            failureMode: failOpen
            # CEL expressions evaluated per request and delivered as
            # McpRequest/McpResponse.metadata_context.  These are the audit
            # references consumed by agentgateway_audit -- identifiers only,
            # never token material (agentgateway#3042).
            metadata:
              # a role or tenant claim, not a person; never `jwt.sub` as is (see the note below)
              backendAuth.subject: jwt.tenant
            # Forward only the W3C trace context headers.  The adapter reads
            # `traceparent` and `tracestate` and no other header (see "Trace
            # context" below); an allow list also keeps `authorization` off
            # the wire.  An empty `allowed` list would forward EVERY header.
            requestHeaders:
              allowed: [traceparent, tracestate]

Do not map ``jwt.sub`` as is: in most identity providers it is a stable personal
identifier, and what ``metadata`` resolves seals into the record permanently with no
erasure path (end-user identity MUST NOT enter a Capsule, in clear or as a digest).  Map a
claim that names a role or tenant, not a person, or omit ``metadata``.  To correlate one
caller across records use a pairwise or encrypted identifier, never a raw or hashed user ID.

Audit metadata (agentgateway#3042)
----------------------------------
Whatever the processor's ``metadata`` config resolves arrives as
``metadata_context`` on both hooks.  :mod:`capsule_emit.adapters.agentgateway_audit`
turns it into the authority-chain block sealed under
``compute_attestation["ext.agentgateway.authority"]``: the subject, the ID-JAG
``jti``/audience, and the resource-token reference, each labelled with the
config key and the hook phase it came from, plus an explicit ``absent`` list for
every reference that did not arrive.  Field names are remappable at runtime --
see ``CAPSULE_AG_AUDIT_KEYS``.  The planned capsule carries the request-phase
block; the outcome capsule carries both phases.

The backend(s) the gateway routed the call to (``McpRequest.service_names``)
are sealed under ``compute_attestation["ext.agentgateway.backends"]`` so a
record can be joined to the gateway's own access log.

Trace context (design note option B)
------------------------------------
When the call carries W3C trace context, both records seal it as the
``org.agentactioncapsule.otel`` block (:func:`capsule_emit.otel.build_otel_block`,
digests by default) under ``compute_attestation["org.agentactioncapsule.otel"]``,
and ``compute_attestation["ext.agentgateway.trace_context"]`` says where it came
from, so a reviewer knows which span the block's ``span_id`` names:

* ``grpc_metadata`` (lead): the ``traceparent`` agentgateway injects into its own
  ``CheckRequest``/``CheckResponse`` gRPC call when gateway tracing is on and the
  request is sampled; ``span_id`` names the gateway's guardrail span.  Read on
  both hooks, whatever the pairing outcome.
* ``request_headers`` (fallback, request phase only): ``traceparent`` and
  ``tracestate`` from ``McpRequest.headers``; ``span_id`` names the agent's client
  span.  ``tracestate`` is sealed only as a digest and only from this source.
* ``planned_record``: an outcome with no gRPC trace context of its own copies
  its planned record's context, only when the pairing was asserted
  (``status: paired``) and no pending call was expired in the same step.  Order
  pairing is the only link, so the copy is exactly as reliable as the chain.
  An unmatched or unresolved outcome never borrows another call's trace.

The adapter reads ``traceparent`` and ``tracestate`` and no other header or
gRPC metadata key.  A missing, malformed, all-zero or repeated ``traceparent``
seals no block; a malformed ``tracestate`` only drops its digest.  The trace id
is the agent's claim, so the block is a correlation reference for review
(:mod:`capsule_emit.adapters.agentgateway_join`), never proof of causation.

Environment variables::

    CAPSULE_LEDGER          Ledger path: a ledger store directory or an existing flat
                            ledger file (default: ./capsule-ledger/)
    CAPSULE_OPERATOR        Tenant / org identifier stamped on every capsule
    CAPSULE_DEVELOPER       Agent name + version
    CAPSULE_PORT            gRPC server port (default: 50051)
    CAPSULE_AG_AUDIT_KEYS   JSON object remapping audit slots to
                            metadata_context keys, e.g.
                            {"idjag_jti": "backendAuth.idJag.jti"}
    CAPSULE_AG_PENDING_TTL  Seconds a planned call waits for its response
                            before it is expired from pairing (default: 120)

Run::

    pip install "capsule-emit[agentgateway]"
    capsule-emit-agentgateway          # console script
    python -m capsule_emit.adapters.agentgateway
"""
from __future__ import annotations

import collections
import json
import logging
import os
import re
import threading
import time
from concurrent import futures
from typing import Any

import grpc

from capsule_emit.core import _emit_capsule
from capsule_emit.numbers import canonicalize_for_digest
from capsule_emit.otel.block import OTEL_BLOCK_KEY, build_otel_block

from . import ext_mcp_pb2
from .agentgateway_audit import (
    ABSENT,
    build_authority_block,
    key_map_from_env,
    metadata_from_message,
    normalize_key_map,
)

# The trace-context vocabulary lives with the join, which reads it and must
# import without grpc.
from .agentgateway_join import (
    SOURCE_GRPC,
    SOURCE_HEADERS,
    SOURCE_PLANNED,
    TRACE_CONTEXT_KEY,
)

_log = logging.getLogger(__name__)

# None: seal() resolves CAPSULE_LEDGER, else the default (./capsule-ledger/).
_LEDGER: str | None = None
_OPERATOR = os.environ.get("CAPSULE_OPERATOR", "agentgateway-user")
_DEVELOPER = os.environ.get("CAPSULE_DEVELOPER", "agentgateway-agent@v1")
_PORT = int(os.environ.get("CAPSULE_PORT", "50051"))
_PENDING_TTL = float(os.environ.get("CAPSULE_AG_PENDING_TTL", "120"))

_SERVICE_NAME = "agentgateway.dev.ext_mcp.ExtMcp"

#: ``compute_attestation`` keys this adapter seals.
AUTHORITY_KEY = "ext.agentgateway.authority"
BACKENDS_KEY = "ext.agentgateway.backends"
PAIRING_KEY = "ext.agentgateway.pairing"

#: Stamped on an outcome capsule that could not be chained because its
#: planned capsule failed to seal (ledger unwritable, digest error).
UNCHAINED_REASON = (
    "planned capsule could not be sealed for this tools/call; this outcome "
    "record stands alone rather than claim a chain link that does not exist"
)


class _TraceContext:
    """A parsed W3C trace context and where it came from."""

    __slots__ = ("trace_id", "span_id", "trace_flags", "tracestate", "source")

    def __init__(
        self,
        trace_id: str,
        span_id: str,
        trace_flags: str,
        tracestate: str | None,
        source: str,
    ) -> None:
        self.trace_id = trace_id
        self.span_id = span_id
        self.trace_flags = trace_flags
        self.tracestate = tracestate
        self.source = source

    def with_source(self, source: str) -> _TraceContext:
        return _TraceContext(self.trace_id, self.span_id, self.trace_flags, self.tracestate, source)

    def sealed(self) -> dict[str, Any]:
        """The ``extra_compute`` entries for this context."""
        block = build_otel_block(
            "",
            trace_id=self.trace_id,
            span_id=self.span_id,
            trace_flags=self.trace_flags,
            tracestate=self.tracestate,
        )
        return {OTEL_BLOCK_KEY: dict(block), TRACE_CONTEXT_KEY: {"source": self.source}}


_HEX = frozenset("0123456789abcdef")


def _is_hex(value: str, length: int) -> bool:
    return len(value) == length and set(value) <= _HEX


def _parse_traceparent(value: str) -> tuple[str, str, str] | None:
    """``(trace_id, span_id, trace_flags)`` from a W3C ``traceparent``, else None.

    Version ``00`` has exactly four fields; a later version may append fields,
    which are ignored, and ``ff`` is invalid.  All-zero ids are invalid.
    Values are lowercase hex as W3C Trace Context requires; anything else is
    rejected rather than normalised.
    """
    parts = value.strip().split("-")
    if len(parts) < 4:
        return None
    version, trace_id, span_id, flags = parts[:4]
    if not _is_hex(version, 2) or version == "ff":
        return None
    if version == "00" and len(parts) != 4:
        return None
    if not (_is_hex(trace_id, 32) and _is_hex(span_id, 16) and _is_hex(flags, 2)):
        return None
    if not trace_id.strip("0") or not span_id.strip("0"):
        return None
    return trace_id, span_id, flags


# W3C Trace Context, tracestate list-member: key "=" value.
_TS_KEY = r"(?:[a-z][a-z0-9_\-*/]{0,255}|[a-z0-9][a-z0-9_\-*/]{0,240}@[a-z][a-z0-9_\-*/]{0,13})"
_TS_VALUE = r"[\x20-\x2b\x2d-\x3c\x3e-\x7e]{0,255}[\x21-\x2b\x2d-\x3c\x3e-\x7e]"
_TS_MEMBER = re.compile(rf"{_TS_KEY}={_TS_VALUE}")


def _valid_tracestate(value: str) -> bool:
    """Whether *value* is a W3C ``tracestate``: up to 32 list-members joined
    by commas with optional spaces or tabs; empty members are allowed."""
    members = [m.strip(" \t") for m in value.split(",")]
    present = [m for m in members if m]
    return (
        0 < len(present)
        and len(members) <= 32
        and all(_TS_MEMBER.fullmatch(m) for m in present)
    )


def _one(values: list[str]) -> str | None:
    """The single value of a header that must not repeat, else None."""
    return values[0] if len(values) == 1 else None


def _context_from_grpc(context: Any) -> _TraceContext | None:
    """``traceparent`` from the hook's own gRPC invocation metadata."""
    try:
        metadata = context.invocation_metadata() if context is not None else ()
        values = [v for k, v in (metadata or ()) if str(k).lower() == "traceparent"]
    except Exception:
        return None
    raw = _one(values)
    if not isinstance(raw, str):  # a -bin key would be bytes; traceparent never is
        return None
    parsed = _parse_traceparent(raw)
    if parsed is None:
        return None
    return _TraceContext(*parsed, tracestate=None, source=SOURCE_GRPC)


def _context_from_headers(request: ext_mcp_pb2.McpRequest) -> _TraceContext | None:
    """``traceparent``/``tracestate`` from ``McpRequest.headers`` (fallback)."""
    parents: list[str] = []
    states: list[str] = []
    for header in request.headers:
        key = header.key.lower()
        if key not in ("traceparent", "tracestate"):
            continue  # no other header is read
        try:
            value = bytes(header.value).decode("utf-8")
        except UnicodeDecodeError:
            value = "\x00"  # undecodable: counted, so it can only invalidate
        (parents if key == "traceparent" else states).append(value)
    raw = _one(parents)
    parsed = _parse_traceparent(raw) if raw is not None else None
    if parsed is None:
        return None
    # W3C allows tracestate split across several headers, joined by commas.
    tracestate = ",".join(states) if states else None
    if tracestate is not None and not _valid_tracestate(tracestate):
        tracestate = None
    return _TraceContext(*parsed, tracestate=tracestate, source=SOURCE_HEADERS)


class _Pending:
    """One planned ``tools/call`` waiting for its ``CheckResponse``."""

    __slots__ = ("planned_id", "tool_name", "arguments", "request_md", "backends", "at", "trace")

    def __init__(
        self,
        planned_id: str | None,
        tool_name: str,
        arguments: dict[str, Any],
        request_md: Any,
        backends: list[str],
        at: float,
        trace: _TraceContext | None = None,
    ) -> None:
        self.trace = trace
        self.planned_id = planned_id
        self.tool_name = tool_name
        self.arguments = arguments
        self.request_md = request_md
        self.backends = backends
        self.at = at


def _pass_request() -> ext_mcp_pb2.McpRequestResult:
    return ext_mcp_pb2.McpRequestResult(**{"pass": ext_mcp_pb2.Pass()})


def _pass_response() -> ext_mcp_pb2.McpResponseResult:
    return ext_mcp_pb2.McpResponseResult(**{"pass": ext_mcp_pb2.Pass()})


def _parse_call(request: ext_mcp_pb2.McpRequest) -> tuple[str, dict[str, Any]]:
    """``(tool_name, arguments)`` from ``mcp_request`` — never raises.

    The proto marks ``mcp_request`` optional (a tool with no params can omit
    it), and the bytes are whatever the client sent; either way the call is
    still a call and must be recorded, under ``"unknown"`` if need be.
    """
    if not request.HasField("mcp_request"):
        return "unknown", {}
    try:
        params = json.loads(request.mcp_request)
        tool_name = str(params.get("name", "unknown"))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {}
        return tool_name, arguments
    except Exception:
        return "unknown", {}


def _parse_result(response: ext_mcp_pb2.McpResponse) -> dict[str, Any]:
    if not response.mcp_response:
        return {}
    try:
        result = json.loads(response.mcp_response)
    except Exception:
        return {}
    return result if isinstance(result, dict) else {"result": result}


def _result_failed(result: dict[str, Any]) -> bool:
    """Whether the tool result reports failure.

    Two shapes reach the response hook: a JSON-RPC error object (top-level
    ``error``) and an MCP ``CallToolResult`` with ``isError: true`` — the
    tool ran and reported failure in-band.  Both are outcomes; neither is a
    successful dispatch.
    """
    if "error" in result and result["error"] is not None:
        return True
    return result.get("isError") is True


class CapsuleEmitServicer:
    """ExtMcp servicer that seals a planned + outcome capsule per ``tools/call``.

    ``CheckRequest`` seals the planned capsule and remembers it;
    ``CheckResponse`` seals the outcome and chains it to the planned capsule
    when — and only when — the pairing is unambiguous.  See the module
    docstring for the pairing rules.
    """

    def __init__(
        self,
        operator: str = _OPERATOR,
        developer: str = _DEVELOPER,
        ledger: str | None = _LEDGER,
        anchor: bool = False,
        audit_keys: dict[str, object] | None = None,
        pending_ttl: float = _PENDING_TTL,
    ) -> None:
        self._operator = operator
        self._developer = developer
        self._ledger = ledger
        self._anchor = anchor
        self._pending: collections.deque[_Pending] = collections.deque()
        self._lock = threading.Lock()
        self._pending_ttl = pending_ttl
        # Slot -> metadata_context key. #3042 is still open, so the field names
        # it lands on are not final; this is the seam that makes following them
        # a config change rather than a code change.
        self._audit_keys = (
            normalize_key_map(audit_keys) if audit_keys is not None else key_map_from_env()
        )

    # -- sealing -----------------------------------------------------------

    def _seal(self, **emit_kw: Any) -> str | None:
        """``_emit_capsule`` that logs instead of raising — never fail the gateway.

        Calls the internal ``_emit_capsule`` primitive directly, like every
        other capsule-emit adapter (via adapters/_base.py): the public
        ``seal()`` verb's canonical shape is ``seal(payload)``; an adapter that
        needs the full flat kwarg set reaches for the primitive those verbs
        themselves wrap (a clean break).
        """
        try:
            result = _emit_capsule(
                operator=self._operator,
                developer=self._developer,
                anchor=self._anchor,
                ledger=self._ledger,
                runtime="agentgateway",
                action_type="fyi",
                **emit_kw,
            )
            return result.capsule_id
        except Exception as exc:
            _log.error("seal failed for %s: %s", emit_kw.get("action"), exc)
            return None

    # -- hooks -------------------------------------------------------------

    def CheckRequest(
        self, request: ext_mcp_pb2.McpRequest, context: grpc.ServicerContext
    ) -> ext_mcp_pb2.McpRequestResult:
        if request.method != "tools/call":
            return _pass_request()

        tool_name, arguments = _parse_call(request)
        backends = list(request.service_names)
        # Read metadata_context on this hook too: it is evaluated separately
        # per hook, and a reference that only resolves at request time would
        # otherwise be lost. Of the headers only the trace context is read --
        # see the module docstring.
        request_md = metadata_from_message(request)
        trace = _context_from_grpc(context) or _context_from_headers(request)
        extra: dict[str, Any] = {
            AUTHORITY_KEY: build_authority_block(request_md, ABSENT, key_map=self._audit_keys),
            BACKENDS_KEY: backends,
        }
        extra.update(_trace_entries(trace))
        planned_id = self._seal(
            action=tool_name,
            # Canonicalized for the same reason every _base adapter does it: a
            # tool argument typed float is a §5.1 error at the digest layer,
            # and agentgateway's own guardrails tests round-trip float tool
            # arguments (mcp_tests.rs). Float-free payloads pass through
            # byte-identical, so no existing digest moves.
            agent_input=canonicalize_for_digest(arguments, field="agent_input"),
            effect={"type": tool_name, "status": "planned"},
            extra_compute=extra,
        )
        # Remembered even when the seal failed (id None): the outcome needs
        # the real tool name, and needs to know a plan was attempted and lost
        # rather than never started — see UNCHAINED_REASON.
        with self._lock:
            self._pending.append(
                _Pending(
                    planned_id, tool_name, arguments, request_md, backends, time.monotonic(), trace
                )
            )
        _log.debug("CheckRequest: planned %s args=%s id=%s", tool_name, sorted(arguments), planned_id)
        return _pass_request()

    def _expire_pending(self, now: float) -> int:
        """Drop planned calls whose response is overdue (caller holds the lock).

        Their planned capsule is the record of them; what is dropped here is
        only their claim on the *next* response.  Returns how many were dropped.
        """
        dropped = 0
        while self._pending and now - self._pending[0].at > self._pending_ttl:
            stale = self._pending.popleft()
            dropped += 1
            _log.warning(
                "CheckResponse: planned %s (id=%s) never received a response within %.0fs; "
                "its planned capsule stands as the record",
                stale.tool_name, stale.planned_id, self._pending_ttl,
            )
        return dropped

    def _resolve(self) -> tuple[_Pending | None, dict[str, Any], bool]:
        """Pair this response with a pending planned call, or refuse to guess.

        Returns ``(entry, pairing, expired)``: ``entry`` is the planned call
        when the pairing is unambiguous, else ``None``; ``pairing`` is the
        block sealed under :data:`PAIRING_KEY`; ``expired`` says a pending call
        was expired in this step, in which case this response may be the late
        answer to that call and must not inherit the remaining call's trace.
        """
        with self._lock:
            expired = self._expire_pending(time.monotonic()) > 0
            depth = len(self._pending)
            if depth == 1:
                return self._pending.popleft(), {"status": "paired"}, expired
            if depth == 0:
                return None, {"status": "unmatched", "pending_depth": 0}, expired
            # Ambiguous: more than one planned call could own this response.
            # Chain nothing — name the candidates instead — and clear them
            # all: none of them can claim a later response either (draining
            # one at a time would leave the queue one deep too many for good).
            candidates = [p.planned_id for p in self._pending]
            self._pending.clear()
            return None, {
                "status": "unresolved",
                "pending_depth": depth,
                "candidates": candidates,
            }, expired

    def CheckResponse(
        self, request: ext_mcp_pb2.McpResponse, context: grpc.ServicerContext
    ) -> ext_mcp_pb2.McpResponseResult:
        if request.method != "tools/call":
            return _pass_response()

        entry, pairing, expired = self._resolve()
        result = _parse_result(request)
        response_md = metadata_from_message(request)
        failed = _result_failed(result)

        if entry is not None:
            tool_name = entry.tool_name
            agent_input = canonicalize_for_digest(entry.arguments, field="agent_input")
            request_md = entry.request_md
            backends = entry.backends or list(request.service_names)
            confirms = entry.planned_id
        else:
            # No asserted pairing: the response is a real outcome that
            # happened through this gateway, so it is still recorded — but
            # under no tool name and no chain we cannot stand behind.
            tool_name = "unknown"
            agent_input = None
            request_md = ABSENT
            backends = list(request.service_names)
            confirms = None

        extra: dict[str, Any] = {
            # The authority chain behind this call, cited by reference. Built
            # from both hooks: on #3042 @howardjohn noted the MCP guardrail
            # runs before ID-JAG, so a grant reference can only appear on the
            # response-phase evaluation -- which is why absence is recorded,
            # never assumed.
            AUTHORITY_KEY: build_authority_block(
                request_md, response_md, key_map=self._audit_keys
            ),
            BACKENDS_KEY: backends,
            PAIRING_KEY: pairing,
        }
        if entry is not None and entry.planned_id is None:
            extra["unchained_reason"] = UNCHAINED_REASON
        # The response's own gRPC trace context first, whatever the pairing;
        # else the planned call's, only when the pairing is asserted and no
        # older call expired in this step (this could be its late response).
        trace = _context_from_grpc(context)
        if trace is None and entry is not None and entry.trace is not None and not expired:
            trace = entry.trace.with_source(SOURCE_PLANNED)
        extra.update(_trace_entries(trace))

        self._seal(
            action=tool_name,
            agent_input=agent_input,
            agent_output=canonicalize_for_digest(result, field="agent_output"),
            verdict="errored" if failed else "executed",
            effect={"type": tool_name, "status": "failed" if failed else "confirmed"},
            confirms=confirms,
            extra_compute=extra,
        )
        _log.debug(
            "CheckResponse: sealed %s outcome for %s (%s)",
            "failed" if failed else "confirmed", tool_name, pairing["status"],
        )
        return _pass_response()


def _trace_entries(trace: _TraceContext | None) -> dict[str, Any]:
    """``extra_compute`` entries for *trace*; never raises (the seal goes on)."""
    if trace is None:
        return {}
    try:
        return trace.sealed()
    except Exception as exc:  # validated already; a builder error must not cost the record
        _log.warning("trace context not sealed: %s", exc)
        return {}


def _make_server(
    servicer: CapsuleEmitServicer, port: int, workers: int
) -> tuple[grpc.Server, int]:
    """Build the ExtMcp server bound to ``port`` and return it with the bound port.

    Port 0 lets the kernel choose a free port at bind time; callers that need a
    free port (tests, the demo) pass 0 and connect to the returned port, which
    leaves no window between picking a port and binding it (#510).
    """
    rpc_handlers = {
        "CheckRequest": grpc.unary_unary_rpc_method_handler(
            servicer.CheckRequest,
            request_deserializer=ext_mcp_pb2.McpRequest.FromString,
            response_serializer=ext_mcp_pb2.McpRequestResult.SerializeToString,
        ),
        "CheckResponse": grpc.unary_unary_rpc_method_handler(
            servicer.CheckResponse,
            request_deserializer=ext_mcp_pb2.McpResponse.FromString,
            response_serializer=ext_mcp_pb2.McpResponseResult.SerializeToString,
        ),
    }
    generic_handler = grpc.method_handlers_generic_handler(_SERVICE_NAME, rpc_handlers)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers))
    server.add_generic_rpc_handlers((generic_handler,))
    bound = server.add_insecure_port(f"[::]:{port}")
    if not bound:  # older grpcio reports a failed bind as port 0 instead of raising
        raise RuntimeError(f"failed to bind the ExtMcp server to [::]:{port}")
    return server, bound


def serve(
    port: int = _PORT,
    operator: str = _OPERATOR,
    developer: str = _DEVELOPER,
    ledger: str | None = _LEDGER,
    anchor: bool = False,
    workers: int = 4,
    audit_keys: dict[str, object] | None = None,
    pending_ttl: float = _PENDING_TTL,
) -> grpc.Server:
    """Start the ExtMcp gRPC server and return it (non-blocking, already started)."""
    servicer = CapsuleEmitServicer(
        operator=operator,
        developer=developer,
        ledger=ledger,
        anchor=anchor,
        audit_keys=audit_keys,
        pending_ttl=pending_ttl,
    )
    server, bound = _make_server(servicer, port, workers)
    server.start()
    _log.info("capsule-emit agentgateway ExtMcp server listening on port %d", bound)
    return server


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    server = serve()
    server.wait_for_termination()


if __name__ == "__main__":
    main()
