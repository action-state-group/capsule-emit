# SPDX-License-Identifier: Apache-2.0
"""The agentgateway trace join (design note option B, #520).

Each tools/call is shown as matched, unresolved, unmatched or no trace, and
"no trace" says which of its two causes applies.  The join is best effort at
trace level: the tests assert only what the provided export holds, never that
a decision caused an effect.
"""
from __future__ import annotations

import base64
import json
import time

import pytest

from capsule_emit import read_ledger
from capsule_emit.adapters import ext_mcp_pb2
from capsule_emit.adapters.agentgateway import CapsuleEmitServicer
from capsule_emit.adapters.agentgateway_join import (
    CAUSE_NO_CONTEXT,
    CAUSE_NOT_IN_EXPORT,
    NOTE,
    InputError,
    join,
    load_export,
    main,
)

T1 = "4bf92f3577b34da6a3ce929d0e0e4736"
T2 = "0af7651916cd43dd8448eb211c80319c"
T3 = "11112222333344445555666677778888"
GW_REQ = "00f067aa0ba902b7"   # gateway guardrail span, request phase
GW_RESP = "b7ad6b7169203331"  # gateway guardrail span, response phase
M1, M2, M3 = "1111111111111111", "2222222222222222", "3333333333333333"

SEC = 1_000_000_000


class Ctx:
    def __init__(self, traceparent=None):
        self._md = (("traceparent", traceparent),) if traceparent else ()

    def invocation_metadata(self):
        return self._md


def tp(trace, span):
    return f"00-{trace}-{span}-01"


def call(svc, *, tool, req=None, resp=None, headers=()):
    svc.CheckRequest(ext_mcp_pb2.McpRequest(
        method="tools/call",
        mcp_request=json.dumps({"name": tool, "arguments": {}}).encode(),
        headers=[ext_mcp_pb2.McpHeader(key=k, value=v) for k, v in headers],
    ), Ctx(req))
    if resp is not False:
        svc.CheckResponse(
            ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b"{}"), Ctx(resp)
        )


def span(trace, span_id, start, op=None):
    attrs = [{"key": "gen_ai.operation.name", "value": {"stringValue": op}}] if op else []
    return {"traceId": trace, "spanId": span_id, "name": op or "gateway",
            "startTimeUnixNano": str(start), "endTimeUnixNano": str(start + 1), "attributes": attrs}


def doc(*spans):
    return {"resourceSpans": [{"resource": {"attributes": []},
                               "scopeSpans": [{"scope": {"name": "t"}, "spans": list(spans)}]}]}


@pytest.fixture()
def svc(tmp_path):
    ledger = tmp_path / "capsules.jsonl"
    return CapsuleEmitServicer(operator="o", developer="d", ledger=str(ledger), anchor=False), ledger


def write(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def by_tool(rows):
    return {r.tool: r for r in rows}


def test_four_states_and_both_no_trace_causes(svc, tmp_path):
    s, ledger = svc
    call(s, tool="one", req=tp(T1, GW_REQ), resp=tp(T1, GW_RESP))
    call(s, tool="several", req=tp(T2, GW_REQ), resp=tp(T2, GW_RESP))
    call(s, tool="none", req=tp(T3, GW_REQ), resp=tp(T3, GW_RESP))
    call(s, tool="nocontext")
    call(s, tool="missing", req=tp("9" * 32, GW_REQ), resp=False)  # its response never came
    t = 100 * SEC
    export = load_export([write(tmp_path, "t.json", doc(
        # T1: an embeddings call before the tool call is not a generation
        # call, so "one" still counts exactly one model call.
        span(T1, M1, t - 5, "chat"), span(T1, M3, t - 4, "embeddings"), span(T1, GW_REQ, t),
        span(T2, M1, t - 5, "chat"), span(T2, M2, t - 3, "text_completion"), span(T2, GW_REQ, t),
        # T3: the only model call starts after the tool call, and a tool span
        # (not a model call) comes before it.
        span(T3, M3, t - 9, "execute_tool"), span(T3, GW_REQ, t), span(T3, M1, t + 5, "chat"),
    ))])
    rows = by_tool(join(read_ledger(ledger), export))
    assert len(rows) == 5
    assert (rows["one"].state, rows["one"].earlier_model_calls, rows["one"].basis) == ("matched", 1, "span")
    assert (rows["several"].state, rows["several"].earlier_model_calls) == ("unresolved", 2)
    assert (rows["none"].state, rows["none"].earlier_model_calls) == ("unmatched", 0)
    # Present trace context, trace absent from the export: no trace, never unmatched.
    assert (rows["missing"].state, rows["missing"].cause) == ("no trace", CAUSE_NOT_IN_EXPORT)
    assert (rows["nocontext"].state, rows["nocontext"].cause) == ("no trace", CAUSE_NO_CONTEXT)
    # Outcomes are folded into their planned row.
    assert rows["one"].outcome == "confirmed"
    assert rows["missing"].outcome is None


def test_boundary_is_the_planned_phase_not_the_response(svc, tmp_path):
    """A model call made while the tool ran is not earlier than the call."""
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ), resp=tp(T1, GW_RESP))
    t = 100 * SEC
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, GW_REQ, t), span(T1, M1, t + 2, "chat"), span(T1, GW_RESP, t + 4),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert row.state == "unmatched"


def test_planned_without_context_uses_outcome_trace_but_planned_time(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", resp=tp(T1, GW_RESP))
    now = time.time_ns()
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, now - 3600 * SEC, "chat"),
        # Starts after the planned record was sealed, before the response span.
        span(T1, M2, now + 3600 * SEC, "chat"),
        span(T1, GW_RESP, now + 7200 * SEC),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.basis, row.trace_source) == ("matched", "record_time", "grpc_metadata")


def test_record_time_basis_when_named_span_not_exported(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", headers=[("traceparent", tp(T1, M3).encode())])
    now = time.time_ns()
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, now - 3600 * SEC, "chat"),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.basis, row.trace_source) == ("matched", "record_time", "request_headers")


def test_unchained_outcome_is_its_own_row_on_the_response_side(svc, tmp_path):
    s, ledger = svc
    s.CheckResponse(ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b"{}"),
                    Ctx(tp(T1, GW_RESP)))
    t = 100 * SEC
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, t - 1, "chat"), span(T1, GW_RESP, t),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.basis, row.outcome) == ("matched", "response_span", "confirmed")


def test_outcome_whose_planned_record_is_not_in_the_ledger_is_kept(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ), resp=tp(T1, GW_RESP))
    planned, outcome = read_ledger(ledger)
    export = load_export([write(tmp_path, "t.json", doc(span(T1, M1, 1, "chat")))])
    (row,) = join([outcome], export)
    assert row.capsule_id == outcome["capsule_id"]


def test_duplicate_spans_across_files_count_once(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ))
    t = 100 * SEC
    d = doc(span(T1, M1, t - 5, "chat"), span(T1, GW_REQ, t))
    export = load_export([write(tmp_path, "a.json", d), write(tmp_path, "b.json", d)])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.earlier_model_calls) == ("matched", 1)


def test_json_lines_and_base64_ids(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ))
    t = 100 * SEC
    b64 = lambda h: base64.b64encode(bytes.fromhex(h)).decode()  # noqa: E731
    lines = "\n".join([
        json.dumps(doc(span(b64(T1), b64(M1), t - 5, "chat"))),
        "",
        json.dumps(doc(span(T1.upper(), GW_REQ, t))),
    ])
    export = load_export([write(tmp_path, "t.jsonl", lines)])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.basis) == ("matched", "span")


def test_clear_trace_ids_in_a_record_also_join(tmp_path):
    record = {
        "capsule_id": "c" * 64, "timestamp": "2026-01-01T00:00:00Z",
        "effect": {"type": "t", "status": "planned"},
        "model_attestation": {"compute_attestation": {
            "runtime": "agentgateway",
            "org.agentactioncapsule.otel": {"trace_id": T1, "span_id": GW_REQ},
        }},
    }
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, 1, "chat"), span(T1, GW_REQ, 2),
    ))])
    (row,) = join([record], export)
    assert (row.state, row.basis) == ("matched", "span")


def test_non_agentgateway_records_are_ignored(tmp_path):
    record = {"capsule_id": "c", "effect": {"status": "planned"},
              "model_attestation": {"compute_attestation": {"runtime": "langchain"}}}
    assert join([record], load_export([])) == []


@pytest.mark.parametrize("content,where", [
    ("{not json", "t.json:1"),
    ('{"resourceSpans": []}\n{oops', "t.json:2"),
    ({"spans": []}, "no resourceSpans"),
    ({"resourceSpans": {}}, "is not a list"),
    (doc(span("zz", M1, 1)), "traceId"),
    (doc(span(T1, base64.b64encode(b"\x01\x02").decode(), 1)), "spanId"),
    (doc({"traceId": T1, "spanId": M1}), "startTimeUnixNano"),
])
def test_malformed_export_is_an_error(tmp_path, content, where):
    with pytest.raises(InputError, match=where):
        load_export([write(tmp_path, "t.json", content)])


def test_cli_text_wording(svc, tmp_path, capsys):
    s, ledger = svc
    call(s, tool="none", req=tp(T3, GW_REQ))
    call(s, tool="missing", req=tp(T2, GW_REQ))
    call(s, tool="nocontext")
    traces = write(tmp_path, "t.json", doc(span(T3, GW_REQ, 5)))
    assert main(["--ledger", str(ledger), "--traces", str(traces)]) == 0
    out = capsys.readouterr().out
    assert out.startswith(NOTE)
    assert "not proof that a model call caused the effect" in out
    assert "the provided export holds no earlier model call in this trace" in out
    assert "the record's trace is not in the provided export (unsampled or not exported)" in out
    assert "the record carries no trace context" in out
    lowered = out.lower()
    for claim in ("no decision preceded", "caused by", "proves", "guarantee"):
        assert claim not in lowered


def test_cli_json(svc, tmp_path, capsys):
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ))
    traces = write(tmp_path, "t.json", doc(span(T1, M1, 1, "chat"), span(T1, GW_REQ, 2)))
    assert main(["--ledger", str(ledger), "--traces", str(traces), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["note"] == NOTE
    assert data["rows"][0]["state"] == "matched"
    assert data["summary"]["matched"] == 1


def test_cli_bad_inputs_exit_2(svc, tmp_path, capsys):
    s, ledger = svc
    call(s, tool="t")
    bad = write(tmp_path, "bad.json", "{nope")
    assert main(["--ledger", str(ledger), "--traces", str(bad)]) == 2
    assert "bad.json:1" in capsys.readouterr().err
    good = write(tmp_path, "good.json", doc())
    assert main(["--ledger", str(tmp_path / "absent"), "--traces", str(good)]) == 2
    assert main(["--ledger", str(ledger), "--traces", str(tmp_path / "absent.json")]) == 2


def test_runs_as_a_module():
    import subprocess
    import sys

    out = subprocess.run(
        [sys.executable, "-m", "capsule_emit.adapters.agentgateway_join", "--help"],
        capture_output=True, text=True, check=True, stdin=subprocess.DEVNULL, timeout=120,
    )
    assert "Not proof of causation" in out.stdout


@pytest.mark.parametrize("order", [0, 1])
def test_conflicting_duplicate_spans_are_an_error_in_either_order(tmp_path, order):
    a = write(tmp_path, "a.json", doc(span(T1, M1, 5, "chat")))
    b = write(tmp_path, "b.json", doc(span(T1, M1, 5)))
    files = [a, b] if order == 0 else [b, a]
    with pytest.raises(InputError, match="different start time or operation"):
        load_export(files)


@pytest.mark.parametrize("bad,where", [
    ({"attributes": [{"key": "gen_ai.operation.name", "value": "chat"}]}, "stringValue"),
    ({"attributes": [None]}, "key, value"),
    ({"startTimeUnixNano": "²"}, "startTimeUnixNano"),
    ({"startTimeUnixNano": -1}, "startTimeUnixNano"),
    ({"spanId": "0" * 16}, "all zeros"),
    ({"startTimeUnixNano": "9" * 4500}, "startTimeUnixNano"),
    ({"startTimeUnixNano": 2**64}, "startTimeUnixNano"),
    ({"attributes": [
        {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
        {"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
    ]}, "more than once"),
    ({"attributes": [
        {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}, None,
    ]}, "key, value"),
    ({"traceId": "0" * 32}, "all zeros"),
])
def test_malformed_span_fields_are_errors(tmp_path, bad, where, capsys, svc):
    s_ = span(T1, M1, 5, "chat")
    s_.update(bad)
    path = write(tmp_path, "t.json", doc(s_))
    with pytest.raises(InputError, match=where):
        load_export([path])
    _, ledger = svc
    assert main(["--ledger", str(ledger.parent), "--traces", str(path)]) == 2


def test_control_characters_in_a_tool_name_stay_on_one_line(svc, tmp_path, capsys):
    s, ledger = svc
    call(s, tool="evil\nmatched     fake  [confirmed]\x1b[2J\u2028matched x", req=tp(T1, GW_REQ))
    traces = write(tmp_path, "t.json", doc(span(T1, GW_REQ, 5)))
    assert main(["--ledger", str(ledger), "--traces", str(traces)]) == 0
    out = capsys.readouterr().out
    rows = [ln for ln in out.splitlines() if ln.startswith(("matched", "unmatched", "unresolved", "no trace"))]
    assert len(rows) == 1
    assert "\x1b" not in out
    assert out.splitlines() == out.rstrip("\n").split("\n")
    assert "\\u000a" in rows[0] and "\\u001b" in rows[0] and "\\u2028" in rows[0]


def test_unchained_outcome_with_copied_context_uses_the_request_span(tmp_path):
    record = {
        "capsule_id": "c" * 64, "timestamp": "2026-01-01T00:00:00Z",
        "effect": {"type": "t", "status": "confirmed"},
        "model_attestation": {"compute_attestation": {
            "runtime": "agentgateway",
            "org.agentactioncapsule.otel": {"trace_id": T1, "span_id": GW_REQ},
            "ext.agentgateway.trace_context": {"source": "planned_record"},
        }},
    }
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, 1, "chat"), span(T1, GW_REQ, 2),
    ))])
    (row,) = join([record], export)
    assert (row.state, row.basis) == ("matched", "span")
    other = load_export([write(tmp_path, "u.json", doc(span(T1, M1, 1, "chat")))])
    (row,) = join([record], other)
    assert row.basis == "response_record_time"


def test_join_imports_and_runs_without_grpc():
    import subprocess
    import sys

    code = (
        "import sys; sys.modules['grpc'] = None\n"
        "from capsule_emit.adapters import agentgateway_join as j\n"
        "sys.exit(j.main(['--help']))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True,
        stdin=subprocess.DEVNULL, timeout=120, env={"CAPSULE_PORT": "not-a-port", "PATH": ""},
    )
    assert out.returncode == 0, out.stderr


def test_outcome_naming_another_trace_is_not_folded(tmp_path):
    """A late response chained to the next call's plan (capsule-emit#542)."""
    def rec(cid, status, trace, span_id, parent=None):
        r = {
            "capsule_id": cid, "timestamp": "2026-01-01T00:00:00Z",
            "effect": {"type": cid, "status": status},
            "model_attestation": {"compute_attestation": {
                "runtime": "agentgateway",
                "org.agentactioncapsule.otel": {"trace_id": trace, "span_id": span_id},
            }},
        }
        if parent:
            r["chain"] = {"parent_capsule_id": parent, "relation": "confirms"}
        return r
    planned_b = rec("B", "planned", T2, GW_REQ)
    late_a = rec("A", "confirmed", T1, GW_RESP, parent="B")
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, 1, "chat"), span(T1, GW_RESP, 2), span(T2, GW_REQ, 2),
    ))])
    rows = join([planned_b, late_a], export)
    assert [(r.capsule_id, r.outcome) for r in rows] == [("B", None), ("A", "confirmed")]
    assert rows[1].state == "matched"


@pytest.mark.parametrize("jsonl", [False, True])
def test_huge_json_number_is_an_input_error(tmp_path, jsonl):
    text = json.dumps(doc(span(T1, M1, 5, "chat"))).replace('"5"', "9" * 4500)
    if jsonl:
        text = json.dumps(doc()) + "\n" + text
    # An interpreter without the integer-digit limit parses it and the
    # uint64 check refuses it instead; either way it is an input error.
    with pytest.raises(InputError, match="invalid JSON|startTimeUnixNano"):
        load_export([write(tmp_path, "t.json", text)])


def test_clear_and_digest_forms_of_one_trace_do_not_conflict(tmp_path):
    import hashlib

    def rec(cid, status, trace, parent=None):
        r = {
            "capsule_id": cid, "timestamp": "2026-01-01T00:00:00Z",
            "effect": {"type": "t", "status": status},
            "model_attestation": {"compute_attestation": {
                "runtime": "agentgateway",
                "org.agentactioncapsule.otel": {"trace_id": trace, "span_id": GW_REQ},
            }},
        }
        if parent:
            r["chain"] = {"parent_capsule_id": parent, "relation": "confirms"}
        return r
    digest = hashlib.sha256(T1.encode()).hexdigest()
    rows = join([rec("P", "planned", T1), rec("O", "confirmed", digest, parent="P")], load_export([]))
    assert [(r.capsule_id, r.outcome) for r in rows] == [("P", "confirmed")]


@pytest.mark.parametrize("first", [True, False])
def test_huge_number_in_json_lines_names_its_line(tmp_path, first):
    import sys

    if not hasattr(sys, "set_int_max_str_digits"):
        pytest.skip("this interpreter has no integer-digit limit")
    bad = json.dumps(doc(span(T1, M1, 5, "chat"))).replace('"5"', "9" * 4500)
    good = json.dumps(doc())
    text = "\n".join([bad, good] if first else [good, bad])
    with pytest.raises(InputError, match=f"t.json:{1 if first else 2}: invalid JSON"):
        load_export([write(tmp_path, "t.json", text)])


def test_huge_number_in_pretty_document_is_reported_for_the_file(tmp_path):
    import sys

    if not hasattr(sys, "set_int_max_str_digits"):
        pytest.skip("this interpreter has no integer-digit limit")
    text = json.dumps(doc(span(T1, M1, 5, "chat")), indent=2).replace('"5"', "9" * 4500)
    with pytest.raises(InputError, match=r"t.json: invalid JSON"):
        load_export([write(tmp_path, "t.json", text)])
