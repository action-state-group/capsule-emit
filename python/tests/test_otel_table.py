# SPDX-License-Identifier: Apache-2.0
"""The Python port reads the Go reference's OTel table (``capsule_emit.otel._table``,
generated from ``go/otelcollector/capsuleexporter/table.go``; Go's TestPythonTable
fails when it drifts). These tests walk every entry through the Python
classifier and allow-list, mirroring the Go table_test.go; test-vectors/otel
checks that both ports give the same results on the shared fixture.
"""
from __future__ import annotations

import pytest

from capsule_emit.connector import Classification
from capsule_emit.otel import _table, signal
from capsule_emit.otel.allowlist import (
    DEFAULT_SEMCONV_SOURCE,
    NEVER_ENTERS_SEMCONV,
    NEVER_ENTERS_SEMCONV_PREFIXES,
    RESOURCE_ATTRS,
    SEMCONV_ATTRS,
    Tier,
)
from capsule_emit.otel.signal import GENAI_INFERENCE_OPERATIONS, classify_span_signal_1

EFFECT, OBSERVATION = Classification.EFFECT, Classification.OBSERVATION
OP = _table.OPERATION_NAME_ATTRIBUTE
TOOL = _table.TOOL_NAME_ATTRIBUTE
HTTP = _table.HTTP_METHOD_ATTRIBUTE
DB = _table.DB_OPERATION_ATTRIBUTE
MSG = _table.MESSAGING_OPERATION_ATTRIBUTE
RPC = _table.RPC_METHOD_ATTRIBUTE


def classify(attributes: dict) -> Classification:
    return classify_span_signal_1("span", attributes)


def test_every_entry_decides_over_a_lower_priority_opposite():
    """Each value is paired with a lower-priority attribute that decides the
    other way, so an entry missing from its set changes the result instead
    of falling to the fail-safe default."""
    for op in _table.INFERENCE_OPERATIONS:
        assert classify({OP: op, HTTP: "POST"}) is OBSERVATION, op
    for op in _table.WRITE_DB_OPERATIONS:
        assert classify({DB: op, MSG: "receive"}) is EFFECT, op
    for op in _table.READ_DB_OPERATIONS:
        assert classify({DB: op, MSG: "send"}) is OBSERVATION, op
    for op in _table.WRITE_MESSAGING_OPERATIONS:
        assert classify({MSG: op, RPC: "GetOrder"}) is EFFECT, op
    for op in _table.READ_MESSAGING_OPERATIONS:
        assert classify({MSG: op, RPC: "CreateOrder"}) is OBSERVATION, op
    # rpc.method is the last rule, so its entries are checked at the rule.
    for prefix in _table.MUTATING_RPC_PREFIXES:
        assert signal._rpc_method_signal(prefix + "Thing") is True, prefix
    for prefix in _table.QUERY_RPC_PREFIXES:
        assert signal._rpc_method_signal(prefix + "Thing") is False, prefix


@pytest.mark.parametrize("sep", ["\x1c", "\x1d", "\x1e", "\x1f"])
def test_separators_go_does_not_trim_are_not_trimmed(sep):
    # str.strip() would remove these; Go's strings.TrimSpace keeps them, so
    # the value is unrecognized and the span keeps the fail-safe default.
    assert classify({DB: sep + "SELECT"}) is EFFECT
    assert classify({DB: "SELECT" + sep}) is EFFECT
    assert classify({MSG: sep + "receive"}) is EFFECT
    assert classify({MSG: "receive" + sep}) is EFFECT
    # A write they pad is skipped: the lower-priority read decides.
    assert classify({DB: sep + "INSERT", MSG: "receive"}) is OBSERVATION


def test_whitespace_go_trims_is_trimmed():
    assert classify({DB: "\t\u0085 select　 "}) is OBSERVATION
    assert classify({MSG: " receive "}) is OBSERVATION


def test_case_follows_go_not_python():
    # str.lower() maps U+0130 to "i" plus a combining dot; Go maps it to "i".
    assert "receİve".lower() != "receive"
    assert classify({MSG: "receİve"}) is OBSERVATION
    assert classify({DB: "ſelect"}) is OBSERVATION  # long s
    assert classify({DB: "ınsert", MSG: "receive"}) is EFFECT  # dotless i


def test_tool_name_blank_rule_keeps_python_whitespace():
    # The gen_ai.tool.name rule is str.strip() in both ports (Go isPythonSpace).
    assert classify({OP: "chat", TOOL: "\x1c\x1f"}) is OBSERVATION
    assert classify({OP: "chat", TOOL: " x "}) is EFFECT


def test_allowlist_is_the_generated_table():
    assert GENAI_INFERENCE_OPERATIONS == _table.INFERENCE_OPERATIONS
    assert DEFAULT_SEMCONV_SOURCE == _table.DEFAULT_SEMCONV_SOURCE
    assert {k: t.value for k, t in RESOURCE_ATTRS.items()} == _table.RESOURCE_ATTRIBUTES
    assert {k: t.value for k, t in SEMCONV_ATTRS.items()} == _table.SEMCONV_ATTRIBUTES
    assert all(isinstance(t, Tier) for t in (*RESOURCE_ATTRS.values(), *SEMCONV_ATTRS.values()))
    assert NEVER_ENTERS_SEMCONV == _table.NEVER_ENTERS
    assert NEVER_ENTERS_SEMCONV_PREFIXES == _table.NEVER_ENTERS_PREFIXES


def test_http_methods_are_not_duplicated():
    # capsule_emit.connector owns the HTTP method rule; the shared vectors
    # check that it agrees with the Go reference.
    assert not [name for name in vars(_table) if "HTTP" in name and name != "HTTP_METHOD_ATTRIBUTE"]
