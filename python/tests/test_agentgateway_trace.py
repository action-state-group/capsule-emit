# SPDX-License-Identifier: Apache-2.0
"""Trace context on agentgateway records (design note option B, #520).

The adapter seals the W3C trace context a ``tools/call`` arrived with as the
``org.agentactioncapsule.otel`` block: from the gRPC metadata agentgateway
injects into its own guardrail call (lead), else from ``McpRequest.headers``
(request phase only).  An outcome copies its planned record's context only
when the pairing is asserted, so a call that cannot be paired never borrows
another call's trace.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from capsule_emit import read_ledger
from capsule_emit.adapters import agentgateway as ag
from capsule_emit.adapters import ext_mcp_pb2
from capsule_emit.adapters.agentgateway import (
    OTEL_BLOCK_KEY,
    PAIRING_KEY,
    SOURCE_GRPC,
    SOURCE_HEADERS,
    SOURCE_PLANNED,
    TRACE_CONTEXT_KEY,
    CapsuleEmitServicer,
    _parse_traceparent,
)
from capsule_emit.verification import verify_capsule

T1 = "4bf92f3577b34da6a3ce929d0e0e4736"
S1 = "00f067aa0ba902b7"
T2 = "0af7651916cd43dd8448eb211c80319c"
S2 = "b7ad6b7169203331"
S3 = "53995c3f42cd8ad8"


def tp(trace: str, span: str, flags: str = "01") -> str:
    return f"00-{trace}-{span}-{flags}"


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class Ctx:
    """A stand-in ``grpc.ServicerContext`` carrying invocation metadata."""

    def __init__(self, *metadata: tuple[str, str]) -> None:
        self._md = tuple(metadata)

    def invocation_metadata(self):
        return self._md


@pytest.fixture()
def servicer(tmp_path):
    ledger = tmp_path / "capsules.jsonl"
    return CapsuleEmitServicer(
        operator="test-org", developer="test-agent@v1", ledger=str(ledger), anchor=False
    ), ledger


def request(svc, ctx=None, *, tool="submit_order", headers=()):
    svc.CheckRequest(ext_mcp_pb2.McpRequest(
        method="tools/call",
        service_names=["b"],
        mcp_request=json.dumps({"name": tool, "arguments": {"a": "1"}}).encode(),
        headers=[ext_mcp_pb2.McpHeader(key=k, value=v) for k, v in headers],
    ), ctx)


def response(svc, ctx=None):
    svc.CheckResponse(ext_mcp_pb2.McpResponse(
        method="tools/call", service_names=["b"], mcp_response=b'{"ok": true}',
    ), ctx)


def compute(record):
    return record["model_attestation"]["compute_attestation"]


def block(record):
    return compute(record).get(OTEL_BLOCK_KEY)


def source(record):
    tc = compute(record).get(TRACE_CONTEXT_KEY)
    return tc and tc["source"]


# -- gRPC metadata (lead) ------------------------------------------------------


def test_grpc_metadata_on_both_hooks(servicer):
    svc, ledger = servicer
    request(svc, Ctx(("traceparent", tp(T1, S1))))
    response(svc, Ctx(("traceparent", tp(T1, S2))))
    planned, outcome = read_ledger(ledger)
    assert block(planned) == {"trace_id": sha(T1), "span_id": sha(S1), "trace_flags": "01"}
    assert source(planned) == SOURCE_GRPC
    # The outcome names the response-phase guardrail span, not the planned one.
    assert block(outcome) == {"trace_id": sha(T1), "span_id": sha(S2), "trace_flags": "01"}
    assert source(outcome) == SOURCE_GRPC
    for rec in (planned, outcome):
        assert verify_capsule(rec).ok


def test_grpc_metadata_wins_over_headers(servicer):
    svc, ledger = servicer
    request(svc, Ctx(("traceparent", tp(T1, S1))),
            headers=[("traceparent", tp(T2, S2).encode()), ("tracestate", b"v=1")])
    (planned,) = read_ledger(ledger)
    assert block(planned)["trace_id"] == sha(T1)
    # tracestate belongs to the agent's header context, not the gateway span.
    assert "tracestate_digest" not in block(planned)
    assert source(planned) == SOURCE_GRPC


@pytest.mark.parametrize("pending", [0, 2])
def test_response_own_metadata_sealed_whatever_the_pairing(servicer, pending):
    svc, ledger = servicer
    for _ in range(pending):
        request(svc, Ctx(("traceparent", tp(T2, S2))))
    response(svc, Ctx(("traceparent", tp(T1, S3))))
    outcome = read_ledger(ledger)[-1]
    assert compute(outcome)[PAIRING_KEY]["status"] == ("unmatched" if pending == 0 else "unresolved")
    assert block(outcome)["trace_id"] == sha(T1)
    assert block(outcome)["span_id"] == sha(S3)
    assert source(outcome) == SOURCE_GRPC


# -- request-header fallback ---------------------------------------------------


def test_header_fallback_paired_outcome_copies_planned(servicer):
    svc, ledger = servicer
    request(svc, headers=[("TraceParent", tp(T1, S1).encode()), ("tracestate", b"vendor=abc")])
    response(svc)
    planned, outcome = read_ledger(ledger)
    expected = {
        "trace_id": sha(T1), "span_id": sha(S1), "trace_flags": "01",
        "tracestate_digest": sha("vendor=abc"),
    }
    assert block(planned) == expected
    assert source(planned) == SOURCE_HEADERS
    assert compute(outcome)[PAIRING_KEY] == {"status": "paired"}
    assert block(outcome) == expected
    assert source(outcome) == SOURCE_PLANNED


def test_header_fallback_split_tracestate_joined(servicer):
    svc, ledger = servicer
    request(svc, headers=[("traceparent", tp(T1, S1).encode()),
                          ("tracestate", b"a=1"), ("tracestate", b"b=2")])
    (planned,) = read_ledger(ledger)
    assert block(planned)["tracestate_digest"] == sha("a=1,b=2")


def test_other_headers_are_never_sealed(servicer):
    svc, ledger = servicer
    secret = "Bearer sk-not-a-real-token"
    request(svc, headers=[("authorization", secret.encode()), ("x-user", b"alice"),
                          ("traceparent", tp(T1, S1).encode())])
    (planned,) = read_ledger(ledger)
    text = json.dumps(planned)
    for leaked in (secret, sha(secret), "alice", sha("alice"), "authorization", "x-user"):
        assert leaked not in text


def test_unresolved_outcome_never_borrows(servicer):
    svc, ledger = servicer
    request(svc, headers=[("traceparent", tp(T1, S1).encode())])
    request(svc, headers=[("traceparent", tp(T2, S2).encode())])
    response(svc)
    outcome = read_ledger(ledger)[-1]
    assert compute(outcome)[PAIRING_KEY]["status"] == "unresolved"
    assert block(outcome) is None
    assert TRACE_CONTEXT_KEY not in compute(outcome)


def test_unmatched_outcome_never_borrows(servicer):
    svc, ledger = servicer
    request(svc, headers=[("traceparent", tp(T1, S1).encode())])
    response(svc)
    response(svc)  # a second response with nothing pending
    outcome = read_ledger(ledger)[-1]
    assert compute(outcome)[PAIRING_KEY]["status"] == "unmatched"
    assert block(outcome) is None


def test_late_response_after_expiry_never_borrows_the_next_call(tmp_path, monkeypatch):
    """A expires, B is planned, then A's late response arrives: order pairing
    chains it to B, but it must not carry B's trace."""
    clock = [1000.0]
    monkeypatch.setattr(ag.time, "monotonic", lambda: clock[0])
    ledger = tmp_path / "capsules.jsonl"
    svc = CapsuleEmitServicer(
        operator="o", developer="d", ledger=str(ledger), anchor=False, pending_ttl=10,
    )
    request(svc, headers=[("traceparent", tp(T1, S1).encode())], tool="a")
    clock[0] += 60
    request(svc, headers=[("traceparent", tp(T2, S2).encode())], tool="b")
    response(svc)
    outcome = read_ledger(ledger)[-1]
    assert compute(outcome)[PAIRING_KEY] == {"status": "paired"}
    assert block(outcome) is None
    assert TRACE_CONTEXT_KEY not in compute(outcome)


def test_no_trace_context_seals_no_block(servicer):
    svc, ledger = servicer
    request(svc)
    response(svc)
    for rec in read_ledger(ledger):
        assert OTEL_BLOCK_KEY not in compute(rec)
        assert TRACE_CONTEXT_KEY not in compute(rec)


@pytest.mark.parametrize("headers", [
    [("traceparent", b"garbage")],
    [("traceparent", tp("0" * 32, S1).encode())],
    [("traceparent", tp(T1, "0" * 16).encode())],
    [("traceparent", tp(T1, S1).upper().encode())],
    [("traceparent", tp(T1, S1).encode()), ("traceparent", tp(T2, S2).encode())],
    [("traceparent", b"\xff\xfe-not-utf8")],
])
def test_bad_traceparent_seals_record_without_block(servicer, headers):
    svc, ledger = servicer
    request(svc, headers=headers)
    (planned,) = read_ledger(ledger)
    assert planned["effect"]["status"] == "planned"
    assert block(planned) is None


@pytest.mark.parametrize("state", [b"\xff\xfe", b"bad\x01value", b"x" * 600])
def test_bad_tracestate_drops_only_its_digest(servicer, state):
    svc, ledger = servicer
    request(svc, headers=[("traceparent", tp(T1, S1).encode()), ("tracestate", state)])
    (planned,) = read_ledger(ledger)
    assert block(planned)["trace_id"] == sha(T1)
    assert "tracestate_digest" not in block(planned)


def test_bad_grpc_metadata_falls_back_to_headers(servicer):
    svc, ledger = servicer
    request(svc, Ctx(("traceparent", "nonsense")), headers=[("traceparent", tp(T1, S1).encode())])
    (planned,) = read_ledger(ledger)
    assert source(planned) == SOURCE_HEADERS


def test_end_to_end_over_grpc_metadata(tmp_path):
    """The real gRPC path: metadata the client sends reaches the hooks."""
    import grpc

    ledger = tmp_path / "capsules.jsonl"
    svc = CapsuleEmitServicer(operator="o", developer="d", ledger=str(ledger), anchor=False)
    srv, port = ag._make_server(svc, 0, workers=2)
    srv.start()
    try:
        ch = grpc.insecure_channel(f"localhost:{port}")
        req = ch.unary_unary(
            "/agentgateway.dev.ext_mcp.ExtMcp/CheckRequest",
            request_serializer=ext_mcp_pb2.McpRequest.SerializeToString,
            response_deserializer=ext_mcp_pb2.McpRequestResult.FromString,
        )
        resp = ch.unary_unary(
            "/agentgateway.dev.ext_mcp.ExtMcp/CheckResponse",
            request_serializer=ext_mcp_pb2.McpResponse.SerializeToString,
            response_deserializer=ext_mcp_pb2.McpResponseResult.FromString,
        )
        req(ext_mcp_pb2.McpRequest(method="tools/call", mcp_request=b'{"name":"t"}'),
            metadata=(("traceparent", tp(T1, S1)),))
        resp(ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b"{}"),
             metadata=(("traceparent", tp(T1, S2)),))
        ch.close()
    finally:
        srv.stop(grace=0)
    planned, outcome = read_ledger(ledger)
    assert block(planned)["span_id"] == sha(S1)
    assert block(outcome)["span_id"] == sha(S2)


@pytest.mark.parametrize("value,expected", [
    (tp(T1, S1), (T1, S1, "01")),
    (f"01-{T1}-{S1}-00-extra", (T1, S1, "00")),
    (f"00-{T1}-{S1}-01-extra", None),
    (f"ff-{T1}-{S1}-01", None),
    (f"00-{T1}-{S1}", None),
    (f"00-{T1[:-1]}-{S1}-01", None),
])
def test_parse_traceparent(value, expected):
    assert _parse_traceparent(value) == expected


@pytest.mark.parametrize("state,kept", [
    (b"vendor", False),            # a member without "=value"
    (b"a=1,\tb=2", True),          # tab is optional whitespace between members
    (b"a=1,,b=2", True),           # empty members are allowed
    (b"A=1", False),               # keys are lowercase
    (b"t@sys=v", True),            # multi-tenant key
    (b"a=1" + b"," * 31, True),    # 32 members, 31 of them empty
    (b"a=1" + b"," * 32, False),   # 33 members
])
def test_tracestate_grammar(servicer, state, kept):
    svc, ledger = servicer
    request(svc, headers=[("traceparent", tp(T1, S1).encode()), ("tracestate", state)])
    (planned,) = read_ledger(ledger)
    assert ("tracestate_digest" in block(planned)) is kept
