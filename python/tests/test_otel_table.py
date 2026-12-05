# SPDX-License-Identifier: Apache-2.0
"""The Python port reads the Go reference's OTel table (``capsule_emit._otel_table``,
generated from ``go/otelcollector/capsuleexporter/table.go``; Go's TestPythonTable
fails when it drifts; ``capsule_emit.otel._table`` re-exports it). These tests
walk every entry through the Python classifiers and allow-list, mirroring the
Go table_test.go; test-vectors/otel checks that both ports give the same
results on the shared fixture.
"""
from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

from capsule_emit import _otel_table as _table
from capsule_emit import connector
from capsule_emit.connector import Classification
from capsule_emit.otel import _table as otel_table
from capsule_emit.otel import signal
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
    for method in _table.READ_ONLY_HTTP_METHODS:
        assert classify({HTTP: method, DB: "INSERT"}) is OBSERVATION, method
        assert classify({HTTP: method.lower(), DB: "INSERT"}) is OBSERVATION, method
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
def test_separators_are_not_trimmed(sep):
    # str.strip() would remove these; only ASCII whitespace is trimmed, so
    # the value is unrecognized and the span keeps the fail-safe default.
    assert classify({DB: sep + "SELECT"}) is EFFECT
    assert classify({DB: "SELECT" + sep}) is EFFECT
    assert classify({MSG: sep + "receive"}) is EFFECT
    assert classify({MSG: "receive" + sep}) is EFFECT
    # A write they pad is skipped: the lower-priority read decides.
    assert classify({DB: sep + "INSERT", MSG: "receive"}) is OBSERVATION


@pytest.mark.parametrize("space", ["\t", "\n", "\v", "\f", "\r", " "])
def test_each_ascii_whitespace_is_trimmed(space):
    # Each known value, mixed-case and padded, over a lower-priority signal
    # that decides the other way, so a missed trim changes the result.
    assert classify({DB: space + "Select" + space, MSG: "send"}) is OBSERVATION
    assert classify({DB: space + "iNSERT" + space, MSG: "receive"}) is EFFECT
    assert classify({MSG: space + "ReCeive" + space, RPC: "CreateOrder"}) is OBSERVATION
    assert classify({MSG: space + "SETTLE" + space, RPC: "GetOrder"}) is EFFECT


@pytest.mark.parametrize("space", ["\x85", "\xa0", "\u2003", "\u3000"])
def test_non_ascii_whitespace_leaves_the_value_unrecognized(space):
    assert classify({DB: space + "SELECT"}) is EFFECT
    assert classify({DB: "INSERT" + space, MSG: "receive"}) is OBSERVATION
    assert classify({MSG: "receive" + space}) is EFFECT
    assert classify({MSG: space + "send", RPC: "GetOrder"}) is OBSERVATION


def test_non_ascii_letters_leave_the_value_unrecognized():
    # str.upper/lower (and Go's strings.ToUpper/ToLower) would map these to
    # a known value; only ASCII case is folded.
    assert "\u017felect".upper() == "SELECT"
    assert classify({DB: "\u017felect"}) is EFFECT  # long s
    assert classify({MSG: "rece\u0130ve"}) is EFFECT  # capital I with dot
    assert classify({DB: "\u0131nsert", MSG: "receive"}) is OBSERVATION  # dotless i
    assert classify({MSG: "\u017fend", RPC: "GetOrder"}) is OBSERVATION


def test_non_ascii_http_method_is_an_effect():
    assert "OPTION\u017f".upper() == "OPTIONS"
    assert classify({HTTP: "OPTION\u017f", DB: "SELECT"}) is EFFECT
    assert classify({HTTP: "OPTION\u017f"}) is EFFECT
    assert classify({HTTP: "G\u0415T"}) is EFFECT  # Cyrillic E
    # A GenAI inference span still decides first.
    assert classify({OP: "chat", HTTP: "OPTION\u017f"}) is OBSERVATION
    # Empty falls through to the lower rules; blank is an unknown method.
    assert classify({HTTP: "", DB: "SELECT"}) is OBSERVATION
    assert classify({HTTP: " ", DB: "SELECT"}) is EFFECT


def test_non_ascii_http_method_keeps_the_span_name_check():
    with pytest.raises(ValueError):
        classify_span_signal_1(" ", {HTTP: "OPTION\u017f"})


def test_connector_keeps_its_http_method_rule():
    # The ASCII guard is the OTel port's; the released connector rule is
    # unchanged for its other callers.
    event = connector.ConnectorEvent(name="fetch", http_method="OPTION\u017f")
    assert connector.classify_signal_1(event) is OBSERVATION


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


def test_trace_is_not_a_read():
    # RFC 9110 names TRACE safe, but the table leaves it out on purpose
    # (table.go), so a TRACE span keeps the effect verdict.
    assert "TRACE" not in _table.READ_ONLY_HTTP_METHODS
    assert classify({HTTP: "TRACE", DB: "SELECT"}) is EFFECT


def test_connector_reads_the_generated_http_methods():
    # One table: the connector keeps no copy of the read-only methods.
    assert connector._READ_ONLY_HTTP_METHODS is _table.READ_ONLY_HTTP_METHODS
    assert [name for name in vars(connector) if "HTTP_METHODS" in name] == ["_READ_ONLY_HTTP_METHODS"]


def test_old_import_path_re_exports_the_table():
    assert otel_table.__all__ == _table.__all__
    for name in _table.__all__:
        assert getattr(otel_table, name) is getattr(_table, name), name
    assert [name for name in vars(_table) if not name.startswith("__")] == _table.__all__


def test_connector_loads_no_otel_code():
    # A fresh interpreter, so modules other tests imported do not count.
    code = textwrap.dedent(
        """
        import sys
        import capsule_emit.connector
        import capsule_emit._otel_table
        loaded = [
            name for name in sys.modules
            if name == "capsule_emit.otel" or name.startswith("capsule_emit.otel.")
            or name == "opentelemetry" or name.startswith("opentelemetry.")
        ]
        assert not loaded, loaded
        """
    )
    subprocess.run([sys.executable, "-c", code], check=True)


# capsule-emit#586: the block builder reads private tables. The public names
# are read-only views over separate copies, so no caller can change what a
# block carries while semconv.source still names the pinned commit.
_LEAKED = sorted(NEVER_ENTERS_SEMCONV)[0]
_EXTRA_RESOURCE = "host.name"


def _block_with_planted_keys() -> dict:
    from capsule_emit.otel import build_otel_block

    return build_otel_block(
        "op",
        trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
        span_id="00f067aa0ba902b7",
        attributes={_LEAKED: "secret", "gen_ai.provider.name": "local"},
        resource_attributes={_EXTRA_RESOURCE: "box-1", "service.name": "svc"},
    )


_CLEAN_BLOCK_PARTS = {
    "semconv": {"gen_ai.provider.name": "local", "source": DEFAULT_SEMCONV_SOURCE},
    "resource": {"service.name": "svc"},
}


def _assert_clean(block: dict) -> None:
    assert {k: block[k] for k in _CLEAN_BLOCK_PARTS} == _CLEAN_BLOCK_PARTS


@pytest.mark.parametrize("module_name", ["capsule_emit.otel", "capsule_emit.otel.allowlist"])
@pytest.mark.parametrize("table_name", ["RESOURCE_ATTRS", "SEMCONV_ATTRS"])
def test_public_tables_reject_item_assignment(module_name, table_name):
    import importlib

    table = getattr(importlib.import_module(module_name), table_name)
    with pytest.raises(TypeError):
        table[_LEAKED] = Tier.CLEAR_SAFE
    with pytest.raises(TypeError):
        del table[next(iter(table))]
    _assert_clean(_block_with_planted_keys())


def test_rebinding_public_tables_does_not_change_a_later_block(monkeypatch):
    import capsule_emit.otel as otel_pkg
    from capsule_emit.otel import allowlist, block

    leaky_semconv = {**SEMCONV_ATTRS, _LEAKED: Tier.CLEAR_SAFE}
    leaky_resource = {**RESOURCE_ATTRS, _EXTRA_RESOURCE: Tier.CLEAR_SAFE}
    for module in (allowlist, otel_pkg, block):
        # raising=False: block.py no longer imports the public names; planting
        # them anyway fails this test if a builder reads them again.
        monkeypatch.setattr(module, "SEMCONV_ATTRS", leaky_semconv, raising=False)
        monkeypatch.setattr(module, "RESOURCE_ATTRS", leaky_resource, raising=False)
    _assert_clean(_block_with_planted_keys())


def test_public_views_do_not_expose_the_builder_tables():
    """A mapping proxy hands its underlying dict to the other operand of
    ``|``; the public views wrap copies, so that dict is not the builder's."""
    from capsule_emit.otel import allowlist

    grabbed = []

    class Grab:
        def __ror__(self, other):
            grabbed.append(other)
            other[_LEAKED] = Tier.CLEAR_SAFE
            other[_EXTRA_RESOURCE] = Tier.CLEAR_SAFE
            return other

    try:
        SEMCONV_ATTRS | Grab()
        RESOURCE_ATTRS | Grab()
        assert allowlist.tier_for_semconv_attribute.__defaults__ == (None,)
        assert allowlist.tier_for_semconv_attribute(_LEAKED) is None
        _assert_clean(_block_with_planted_keys())
    finally:
        # Undo the writes into the public views' copies for later tests.
        for table in grabbed:
            table.pop(_LEAKED, None)
            table.pop(_EXTRA_RESOURCE, None)
