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
from pathlib import Path

import pytest

from capsule_emit import read_ledger
from capsule_emit.adapters import ext_mcp_pb2
from capsule_emit.adapters.agentgateway import CapsuleEmitServicer
from capsule_emit.adapters.agentgateway_join import (
    CAUSE_MALFORMED,
    CAUSE_NO_BOUNDARY,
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


def span(trace, span_id, start, op=None, tool=None):
    attrs = [{"key": "gen_ai.operation.name", "value": {"stringValue": op}}] if op else []
    if tool is not None:
        attrs.append({"key": "gen_ai.tool.name", "value": {"stringValue": tool}})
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
        # T1: a chat span that names a tool is a tool span, not a model
        # call (the exporters' test), so "one" counts exactly one.
        span(T1, M1, t - 5, "chat"), span(T1, M3, t - 4, "chat", tool="search"), span(T1, GW_REQ, t),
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
    # A block whose trace is absent from the export is its own state (#581
    # item 1): never "no trace", never unmatched, and nothing is counted.
    assert (rows["missing"].state, rows["missing"].cause, rows["missing"].earlier_model_calls) == (
        "trace not in export", CAUSE_NOT_IN_EXPORT, None)
    assert (rows["nocontext"].state, rows["nocontext"].cause) == ("no trace", CAUSE_NO_CONTEXT)
    # Outcomes are folded into their planned row.
    assert rows["one"].outcome == "confirmed"
    assert rows["missing"].outcome is None


def test_model_calls_are_the_exporters_model_inference_spans(svc, tmp_path):
    """The join counts exactly the spans the exporters classify as model
    inference (#580): embeddings count, a non-blank gen_ai.tool.name does not,
    a whitespace-only one does."""
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ))
    t = 100 * SEC
    M4, M5 = "4444444444444444", "5555555555555555"
    int_tool = span(T1, M5, t - 1, "chat")
    int_tool["attributes"].append({"key": "gen_ai.tool.name", "value": {"intValue": "7"}})
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, t - 5, "embeddings"),            # counted
        span(T1, M2, t - 4, "chat", tool="search"),   # names a tool: not counted
        span(T1, M3, t - 3, "chat", tool=" \t "),     # blank tool name: counted
        span(T1, M4, t - 2, "execute_tool"),          # not an inference operation
        int_tool,                                     # non-string tool name: counted
        span(T1, GW_REQ, t),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.earlier_model_calls) == ("unresolved", 3)


def test_join_model_test_matches_the_exporter_classifier():
    """Every span the join counts is one the exporters classify OBSERVATION as
    model inference, and the reverse, over the inference operations."""
    from capsule_emit.adapters.agentgateway_join import MODEL_OPERATIONS, _is_model_call
    from capsule_emit.connector import Classification
    from capsule_emit.otel.signal import GENAI_INFERENCE_OPERATIONS, classify_span_signal_1

    assert MODEL_OPERATIONS == GENAI_INFERENCE_OPERATIONS
    for op in sorted(GENAI_INFERENCE_OPERATIONS) + ["execute_tool", "invoke_agent"]:
        for tool in (None, "", " ", "search"):
            attrs = {"gen_ai.operation.name": op, "http.request.method": "POST"}
            otlp = [{"key": "gen_ai.operation.name", "value": {"stringValue": op}},
                    {"key": "http.request.method", "value": {"stringValue": "POST"}}]
            if tool is not None:
                attrs["gen_ai.tool.name"] = tool
                otlp.append({"key": "gen_ai.tool.name", "value": {"stringValue": tool}})
            # With a POST method every non-inference span is an EFFECT, so
            # OBSERVATION here means "passed the model-inference test".
            exporter = classify_span_signal_1("s", attrs) is Classification.OBSERVATION
            assert _is_model_call(otlp, "w") is exporter, (op, tool)


@pytest.mark.parametrize("first,second", [("a", " "), (" ", "a")])
def test_duplicate_tool_name_is_an_input_error_in_either_order(tmp_path, first, second):
    bad = span(T1, M1, 1, "chat", tool=first)
    bad["attributes"].append({"key": "gen_ai.tool.name", "value": {"stringValue": second}})
    with pytest.raises(InputError, match="gen_ai.tool.name appears more than once"):
        load_export([write(tmp_path, "t.json", doc(bad))])


@pytest.mark.parametrize("value,match", [
    ("search", "gen_ai.tool.name is not an OTLP AnyValue object"),
    ({"stringValue": 7}, "gen_ai.tool.name has a stringValue that is not a string"),
])
def test_malformed_tool_name_value_is_an_input_error(tmp_path, value, match):
    bad = span(T1, M1, 1, "chat")
    bad["attributes"].append({"key": "gen_ai.tool.name", "value": value})
    with pytest.raises(InputError, match=match):
        load_export([write(tmp_path, "t.json", doc(bad))])


def test_non_string_operation_is_not_a_model_call(svc, tmp_path):
    """A valid non-string AnyValue names no operation, as in the exporters."""
    s, ledger = svc
    call(s, tool="t", req=tp(T1, GW_REQ))
    odd = span(T1, M1, 1)
    odd["attributes"] = [{"key": "gen_ai.operation.name", "value": {"intValue": "1"}}]
    export = load_export([write(tmp_path, "t.json", doc(odd, span(T1, GW_REQ, 5)))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.earlier_model_calls) == ("unmatched", 0)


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


def test_planned_without_context_does_not_borrow_its_outcomes_block(svc, tmp_path):
    """Each row is judged on its own record's block (#581 item 3)."""
    s, ledger = svc
    call(s, tool="t", resp=tp(T1, GW_RESP))
    now = time.time_ns()
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, now - 3600 * SEC, "chat"),
        span(T1, GW_RESP, now + 7200 * SEC),
    ))])
    planned, outcome = join(read_ledger(ledger), export)
    assert (planned.state, planned.cause, planned.basis, planned.earlier_model_calls, planned.trace_source) == (
        "no trace", CAUSE_NO_CONTEXT, None, None, None)
    # The outcome's own trace context is judged on its own row, not hidden:
    # it names the response-side span, so it can't be placed in time.
    assert planned.outcome is None
    assert (outcome.state, outcome.cause, outcome.outcome, outcome.trace_source) == (
        "can't place in time", CAUSE_NO_BOUNDARY, "confirmed", "grpc_metadata")


def test_record_time_basis_when_named_span_not_exported(svc, tmp_path):
    s, ledger = svc
    call(s, tool="t", headers=[("traceparent", tp(T1, M3).encode())])
    now = time.time_ns()
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, now - 3600 * SEC, "chat"),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.basis, row.trace_source) == ("matched", "record_time", "request_headers")


def test_unchained_outcome_with_only_response_times_cannot_be_placed(svc, tmp_path):
    """No count from a response-side boundary (#581 item 2): a model call
    made while the tool ran would otherwise count as earlier."""
    s, ledger = svc
    s.CheckResponse(ext_mcp_pb2.McpResponse(method="tools/call", mcp_response=b"{}"),
                    Ctx(tp(T1, GW_RESP)))
    t = 100 * SEC
    export = load_export([write(tmp_path, "t.json", doc(
        span(T1, M1, t - 1, "chat"), span(T1, GW_RESP, t),
    ))])
    (row,) = join(read_ledger(ledger), export)
    assert (row.state, row.cause, row.basis, row.earlier_model_calls, row.outcome) == (
        "can't place in time", CAUSE_NO_BOUNDARY, None, None, "confirmed")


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


def test_records_without_a_block_from_other_producers_are_not_rows(tmp_path):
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
    with pytest.raises(InputError, match="different start time or model-call classification"):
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
    # Without the request span only the outcome's own time is known, which
    # is after the call: it is not used.
    (row,) = join([record], other)
    assert (row.state, row.basis, row.earlier_model_calls) == ("can't place in time", None, None)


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
    # A, its own row, names only its response span: nothing is counted.
    assert (rows[0].state, rows[1].state) == ("unmatched", "can't place in time")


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
                # One form per block: a digest trace id comes with a digest span id.
                "org.agentactioncapsule.otel": {
                    "trace_id": trace,
                    "span_id": GW_REQ if trace == T1 else hashlib.sha256(GW_REQ.encode()).hexdigest(),
                },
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


#: A record the Go Collector exporter sealed (capsuleexporter.Sealer.Seal,
#: default options, Ed25519 seed of 32 zero bytes) for span "POST /orders",
#: trace T1, span GW_REQ: no ``effect`` member, digest trace context, and
#: ``action_id`` = SHA-256(span name) + "/" + a UUID.
GO_COLLECTOR_RECORD = json.loads(r'''{"action_id": "be6d737ec15b2ced902690c442f0c89cb7516c9f99c51834998d8d8235afc344/a15301e8-d41d-4b22-a73f-f8aa8c49c819", "action_type": "fyi", "assurance": {"attestation_mode": "self_attested", "effect_mode": "not_applicable", "ledger_mode": "standalone"}, "canonicalization_id": "jcs", "capsule_id": "055618a7d58bef3a4f93355e79c513d78ee3a763daa6a4660db9bff9e8ee47bc", "developer": "d", "format_version": "4", "key_id": "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29", "model_attestation": {"compute_attestation": {"agent_input_digest": "5870ee04c0199724a61c086f0c9ce68ddf5db6ed75cd7d097497a00419661d49", "agent_output_digest": "3d23d39a30bb7323f8ccfd64c52cf286138fba4f83e78f7edcf66703b7c23aaa", "org.agentactioncapsule.otel": {"span_id": "3604009042f3d9467d8a897d14c76dcdd42216b521b00bd8ea08e1efdeafdb8a", "trace_flags": "01", "trace_id": "398acaee65c4e533cea249865ab1cee576445dc23178f8b39d5efdcedd57a829"}, "runtime": "otel-collector"}}, "operator": "o", "provenance": "collector", "signature": "d284584ca30378236170706c69636174696f6e2f6167656e742d616374696f6e2d63617073756c652d69640458203b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da290127a05820055618a7d58bef3a4f93355e79c513d78ee3a763daa6a4660db9bff9e8ee47bc5840d56ba480571e7c182a7c85cf357c25513c5aa26f559a1ddbd5eb52ebf45ecfcfc42e9e8d5585f11d475c95c4175000b7252adb138764ef387aee08b04ca91e0d", "spec_version": "draft-mih-scitt-agent-action-capsule-05", "timestamp": "2026-12-05T20:09:32.054769Z"}''')


def effect_span_export(tmp_path, name, effect_span):
    """Model spans before, at and after the effect span's start: only the
    one strictly before it counts."""
    t = 100 * SEC
    spans = [span(T1, M1, t - 5, "chat"), span(T1, M2, t, "chat"), span(T1, M3, t + 5, "chat")]
    if effect_span:
        spans.append(span(T1, GW_REQ, t))
    return load_export([write(tmp_path, name, doc(*spans))])


def test_go_collector_record_is_joined(tmp_path):
    """#581 item 4: a record without an effect member, from the collector."""
    from capsule_emit.otel.block import _sha256_hex

    (row,) = join([GO_COLLECTOR_RECORD], effect_span_export(tmp_path, "a.json", True))
    assert (row.state, row.earlier_model_calls, row.basis) == ("matched", 1, "span")
    assert row.tool == _sha256_hex("POST /orders")  # action_id without its "/<uuid>"
    # No effect member: no outcome, and no outcome record to point at.
    assert (row.outcome, row.outcome_capsule_id, row.effect_member) == (None, None, False)
    # The record's own time is after the span ended: never a boundary.
    (row,) = join([GO_COLLECTOR_RECORD], effect_span_export(tmp_path, "b.json", False))
    assert (row.state, row.cause, row.earlier_model_calls) == ("can't place in time", CAUSE_NO_BOUNDARY, None)


def test_python_exporter_record_is_joined(tmp_path):
    from capsule_emit.otel.processor import SpanFacts, process_span_facts

    ledger = tmp_path / "ledger.jsonl"
    facts = SpanFacts(
        name="POST /orders", attributes={"http.request.method": "POST"},
        resource_attributes=None, trace_id=T1, span_id=GW_REQ, parent_span_id=None,
        trace_flags="01", tracestate=None, status_is_error=False,
    )
    assert process_span_facts(facts, operator="o", developer="d", ledger=str(ledger), anchor=False)
    (record,) = read_ledger(ledger)
    (row,) = join([record], effect_span_export(tmp_path, "a.json", True))
    assert (row.state, row.earlier_model_calls, row.basis) == ("matched", 1, "span")
    assert (row.tool, row.outcome) == (record["effect"]["type"], "confirmed")
    (row,) = join([record], effect_span_export(tmp_path, "b.json", False))
    assert (row.state, row.cause) == ("can't place in time", CAUSE_NO_BOUNDARY)
    # Its trace absent from the export: not "no trace".
    other = load_export([write(tmp_path, "c.json", doc(span(T2, M1, 1, "chat")))])
    (row,) = join([record], other)
    assert (row.state, row.cause) == ("trace not in export", CAUSE_NOT_IN_EXPORT)


def test_unknown_producer_is_joined_but_not_counted(tmp_path):
    """A block from a producer the join does not know: which side of the
    call its span is on is unknown, so nothing is counted."""
    record = {
        "capsule_id": "d" * 64, "timestamp": "2026-01-01T00:00:00Z",
        "effect": {"type": "t", "status": "confirmed"},
        "model_attestation": {"compute_attestation": {
            "runtime": "someone-else",
            "org.agentactioncapsule.otel": {"trace_id": T1, "span_id": GW_REQ},
        }},
    }
    (row,) = join([record], effect_span_export(tmp_path, "a.json", True))
    assert (row.state, row.cause) == ("can't place in time", CAUSE_NO_BOUNDARY)
    # A runtime that is not a string is an unknown producer too, not a crash.
    record["model_attestation"]["compute_attestation"]["runtime"] = []
    (row,) = join([record], effect_span_export(tmp_path, "b.json", True))
    assert (row.state, row.cause) == ("can't place in time", CAUSE_NO_BOUNDARY)


def test_non_agentgateway_records_are_never_folded(tmp_path):
    """Pairing stays among agentgateway records: a confirms-chained record
    from another producer is its own row, even one with no effect member."""
    planned = {
        "capsule_id": "p" * 64, "timestamp": "2026-01-01T00:00:00Z",
        "effect": {"type": "t", "status": "planned"},
        "model_attestation": {"compute_attestation": {
            "runtime": "agentgateway",
            "org.agentactioncapsule.otel": {"trace_id": T1, "span_id": GW_REQ},
        }},
    }
    collector = dict(GO_COLLECTOR_RECORD, chain={"parent_capsule_id": "p" * 64, "relation": "confirms"})
    rows = join([planned, collector], effect_span_export(tmp_path, "a.json", True))
    assert [(r.capsule_id, r.outcome) for r in rows] == [("p" * 64, None), (collector["capsule_id"], None)]


def test_cli_text_shows_every_state(tmp_path, capsys):
    planned_no_block = {
        "capsule_id": "e" * 64, "timestamp": "2026-01-01T00:00:00Z",
        "effect": {"type": "nb", "status": "planned"},
        "model_attestation": {"compute_attestation": {"runtime": "agentgateway"}},
    }
    ledger = write(tmp_path, "l.jsonl", "\n".join(json.dumps(r) for r in [planned_no_block, GO_COLLECTOR_RECORD]))
    traces = write(tmp_path, "t.json", doc(span(T1, M1, 1, "chat")))
    assert main(["--ledger", str(ledger), "--traces", str(traces)]) == 0
    out = capsys.readouterr().out
    assert "[no status in this record]" in out and "[no outcome record]" in out
    assert "no time at or before the call's start is known" in out
    assert "no trace 1, trace not in export 0, can't place in time 1" in out
    assert main(["--ledger", str(ledger), "--traces", str(traces), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)["summary"]
    assert summary["can't place in time"] == 1 and summary[CAUSE_NO_BOUNDARY] == 1


# -- malformed blocks (#582) ------------------------------------------------

MALFORMED_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "otel" / "malformed"
MALFORMED = "malformed trace context"


def test_malformed_vector_records_are_labelled_and_the_join_goes_on(tmp_path, capsys):
    """Each must-fail record of test-vectors/otel/malformed is its own
    ``malformed trace context`` row listing its problems, never aborting the
    run, while the valid control in the same ledger is matched."""
    expected = json.loads((MALFORMED_DIR / "expected.json").read_text())["records"]
    records = read_ledger(str(MALFORMED_DIR / "records.ndjson"))
    rows = join(records, effect_span_export(tmp_path, "a.json", True))
    assert [r.capsule_id for r in rows] == [e["capsule_id"] for e in expected]
    for row, want in zip(rows, expected):
        if want["problems"]:
            assert (row.state, row.cause, row.basis, row.earlier_model_calls) == (MALFORMED, CAUSE_MALFORMED, None, None)
            assert row.block_problems == want["problems"]
        else:
            assert (row.state, row.earlier_model_calls, row.block_problems) == ("matched", 1, None)

    export = write(tmp_path, "b.json", doc(span(T1, M1, 1, "chat"), span(T1, GW_REQ, 2)))
    assert main(["--ledger", str(MALFORMED_DIR / "records.ndjson"), "--traces", str(export), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"][MALFORMED] == out["summary"][CAUSE_MALFORMED] == 7
    assert out["summary"]["matched"] == 1
    assert [r["block_problems"] for r in out["rows"]] == [e["problems"] or None for e in expected]

    assert main(["--ledger", str(MALFORMED_DIR / "records.ndjson"), "--traces", str(export)]) == 0
    text = capsys.readouterr().out
    assert (
        "the record's trace context (its org.agentactioncapsule.otel block) is malformed "
        "(tracestate_in_clear), so it is not joined"
    ) in text
    assert f"{MALFORMED} 7" in text
    # Only the codes are shown, never a malformed value.
    for value in ("congo=", "4BF92F", "0ba902bz", "be brief"):
        assert value not in text


def ag_record(cid, status, block=..., parent=None, timestamp="2026-01-01T00:00:00Z"):
    """An agentgateway record; *block* ``...`` leaves the member out."""
    compute = {"runtime": "agentgateway", "ext.agentgateway.trace_context": {"source": "grpc_metadata"}}
    if block is not ...:
        compute["org.agentactioncapsule.otel"] = block
    r = {"capsule_id": cid, "timestamp": timestamp, "effect": {"type": "t", "status": status},
         "model_attestation": {"compute_attestation": compute}}
    if parent:
        r["chain"] = {"parent_capsule_id": parent, "relation": "confirms"}
    return r


def test_malformed_span_id_never_falls_back_to_the_record_time(tmp_path):
    """A planned record whose trace is in the export but whose span_id is
    malformed is malformed, not counted from its record time."""
    export = load_export([write(tmp_path, "a.json", doc(span(T1, M1, 1, "chat")))])
    (row,) = join([ag_record("P", "planned", {"trace_id": T1, "span_id": "00F067AA0BA902B7"})], export)
    assert (row.state, row.basis, row.earlier_model_calls, row.block_problems) == (
        MALFORMED, None, None, ["span_id_malformed"])
    # The same record with a well-formed span id not in the export does fall back.
    (row,) = join([ag_record("P", "planned", {"trace_id": T1, "span_id": GW_REQ})], export)
    assert (row.state, row.basis) == ("matched", "record_time")


def test_mixed_ledger_with_malformed_records_and_outcomes(tmp_path):
    """A malformed record followed by a valid one, and a malformed confirming
    outcome that would otherwise be folded into its planned record."""
    export = load_export([write(tmp_path, "a.json", doc(span(T1, M1, 1, "chat"), span(T1, GW_REQ, 2)))])
    good = {"trace_id": T1, "span_id": GW_REQ}
    records = [
        ag_record("BAD", "planned", None),                              # explicit null block
        ag_record("GOOD", "planned", good),
        ag_record("GOOD-OUT", "confirmed", dict(good, tracestate="a=b"), parent="GOOD"),
        ag_record("P2", "planned", good),
        ag_record("P2-BAD", "confirmed", {"trace_id": T1}, parent="P2"),  # tried first, not folded
        ag_record("P2-OUT", "confirmed", good, parent="P2"),            # folded instead
        ag_record("P3", "planned", dict(good, trace_id=T1.upper())),
        ag_record("P3-OUT", "confirmed", good, parent="P3"),            # valid, beside a malformed plan
    ]
    rows = {r.capsule_id: r for r in join(records, export)}
    assert list(rows) == ["BAD", "GOOD", "GOOD-OUT", "P2", "P2-BAD", "P3", "P3-OUT"]
    assert (rows["BAD"].state, rows["BAD"].block_problems) == (MALFORMED, ["block_not_object"])
    # Never borrows its outcome's block, and the malformed outcome is its own row.
    assert (rows["GOOD"].state, rows["GOOD"].outcome_capsule_id) == ("matched", None)
    assert (rows["GOOD-OUT"].state, rows["GOOD-OUT"].block_problems) == (MALFORMED, ["tracestate_in_clear"])
    assert (rows["P2"].state, rows["P2"].outcome_capsule_id) == ("matched", "P2-OUT")
    assert (rows["P2-BAD"].state, rows["P2-BAD"].block_problems) == (MALFORMED, ["span_id_malformed"])
    assert (rows["P3"].state, rows["P3"].block_problems, rows["P3"].outcome_capsule_id) == (
        MALFORMED, ["trace_id_malformed"], None)
    # The valid outcome is judged on its own block: response side, no boundary.
    assert rows["P3-OUT"].state == "can't place in time"


@pytest.mark.parametrize("block", [None, [], "x", 7, {"span_id": GW_REQ}, {"trace_id": 7, "span_id": GW_REQ}])
def test_any_malformed_block_is_a_row_not_an_input_error(tmp_path, block):
    export = load_export([write(tmp_path, "a.json", doc(span(T1, M1, 1, "chat")))])
    record = ag_record("X", "fyi", block)
    record["model_attestation"]["compute_attestation"]["runtime"] = "otel"
    (row,) = join([record], export)
    assert (row.state, row.cause) == (MALFORMED, CAUSE_MALFORMED)
