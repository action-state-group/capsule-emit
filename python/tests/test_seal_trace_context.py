# SPDX-License-Identifier: Apache-2.0
"""``seal(..., trace_context="current")``: the native path for OpenTelemetry
users (capsule-emit#518)."""
from __future__ import annotations

import sys

import pytest

import capsule_emit.surface as surface_module
from capsule_emit import can, did, read_ledger, received, seal
from capsule_emit.otel import CapsuleOTelSpanExporter, process_span_facts, stamp_capsule_reference
from capsule_emit.otel.block import OTEL_BLOCK_KEY
from capsule_emit.otel.processor import _facts_from_readable_span


def _block(capsule):
    return capsule.capsule["model_attestation"].get("compute_attestation", {}).get(OTEL_BLOCK_KEY)


def test_no_active_span_seals_without_a_block(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    capsule = seal({"a": 1}, trace_context="current", anchor=False)
    assert _block(capsule) is None


def test_without_opentelemetry_installed_seals_without_a_block(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setitem(sys.modules, "opentelemetry", None)  # makes `import opentelemetry` raise ImportError
    capsule = seal({"a": 1}, trace_context="current", anchor=False)
    assert _block(capsule) is None


def test_unknown_trace_context_value_is_refused(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="trace_context"):
        seal({"a": 1}, trace_context="parent", anchor=False)


def test_option_on_an_already_received_capsule_keeps_the_refusal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    carried = received(b'{"iss": "acme-mandates"}', type="machine-mandate", anchor=False)
    with pytest.raises(TypeError, match="trace_context"):
        seal(carried, trace_context="current")


@pytest.fixture(autouse=False)
def otel_sdk():
    return pytest.importorskip("opentelemetry.sdk.trace")


def _provider(*exporters):
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    provider = TracerProvider(resource=Resource.create({"service.name": "travel-agent"}))
    for exporter in exporters:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    return provider


def _tool_span(tracer, parent=None):
    """An execute_tool span: an EFFECT the exporter seals unless told otherwise."""
    span = tracer.start_span("execute_tool book_flight", context=parent)
    span.set_attribute("gen_ai.operation.name", "execute_tool")
    span.set_attribute("gen_ai.tool.name", "book_flight")
    return span


def test_block_digests_equal_the_exporters_for_the_same_span(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    monkeypatch.chdir(tmp_path)
    memory = InMemorySpanExporter()
    provider = _provider(memory)
    tracer = provider.get_tracer("t")
    with tracer.start_as_current_span("invoke_agent travel"):
        span = _tool_span(tracer)
        with trace.use_span(span, end_on_exit=True):
            capsule = seal({"flight": "UA1"}, trace_context="current", anchor=False)
    provider.shutdown()

    ended = next(s for s in memory.get_finished_spans() if s.name == "execute_tool book_flight")
    exporter_result = process_span_facts(
        _facts_from_readable_span(ended), operator="acme", developer="agent@v1", ledger=str(tmp_path / "x")
    )
    exporter_block = exporter_result.capsule["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
    sealed_block = _block(capsule)
    for field in ("trace_id", "span_id", "parent_span_id", "trace_flags"):
        assert sealed_block[field] == exporter_block[field], field
    assert sealed_block == exporter_block


def test_exporter_skips_a_span_sealed_this_way(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    exporter_ledger = tmp_path / "exporter.jsonl"
    provider = _provider(CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(exporter_ledger)))
    tracer = provider.get_tracer("t")
    span = _tool_span(tracer)
    with trace.use_span(span, end_on_exit=True):
        capsule = seal({"flight": "UA1"}, trace_context="current", anchor=False)
    provider.shutdown()

    assert _block(capsule) is not None
    assert not exporter_ledger.exists() or list(read_ledger(exporter_ledger)) == []


def test_a_failed_seal_leaves_the_span_to_the_exporter(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    exporter_ledger = tmp_path / "exporter.jsonl"
    provider = _provider(CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(exporter_ledger)))
    tracer = provider.get_tracer("t")

    def _fail(*args, **kwargs):
        raise RuntimeError("ledger unavailable")

    monkeypatch.setattr(surface_module, "_emit_capsule", _fail)
    span = _tool_span(tracer)
    with trace.use_span(span, end_on_exit=True):
        with pytest.raises(RuntimeError, match="ledger unavailable"):
            seal({"flight": "UA1"}, trace_context="current", anchor=False)
    provider.shutdown()

    assert len(list(read_ledger(exporter_ledger))) == 1


def test_a_plain_reference_stamp_never_makes_the_exporter_skip_a_tool_span(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    exporter_ledger = tmp_path / "exporter.jsonl"
    provider = _provider(CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(exporter_ledger)))
    tracer = provider.get_tracer("t")
    span = _tool_span(tracer)
    with trace.use_span(span, end_on_exit=True):
        decision = seal({"verdict": "ALLOW"}, anchor=False)  # no trace_context: not marked
        stamp_capsule_reference(span, decision.capsule_id, action_verb="book_flight", decision="ALLOW")
    provider.shutdown()

    entries = list(read_ledger(exporter_ledger))
    assert len(entries) == 1


def test_slot_composition_carries_the_block_on_the_composition_only(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    provider = _provider()
    tracer = provider.get_tracer("t")
    span = _tool_span(tracer)
    members = []
    real_emit = surface_module._emit_capsule

    def _recording_emit(action, **kwargs):
        result = real_emit(action, **kwargs)
        members.append(result)
        return result

    monkeypatch.setattr(surface_module, "_emit_capsule", _recording_emit)
    with trace.use_span(span, end_on_exit=True):
        composition = seal(can({"mandate": "m-1"}), did({"flight": "UA1"}), trace_context="current", anchor=False)
    provider.shutdown()

    assert _block(composition) is not None
    minted_members = [m for m in members if m.capsule_id != composition.capsule_id]
    assert len(minted_members) == 2
    assert all(_block(m) is None for m in minted_members)


def test_extra_compute_that_already_holds_the_block_is_refused(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    span = _tool_span(_provider().get_tracer("t"))
    with trace.use_span(span, end_on_exit=True):
        with pytest.raises(ValueError, match=OTEL_BLOCK_KEY):
            seal({"a": 1}, trace_context="current", extra_compute={OTEL_BLOCK_KEY: {}}, anchor=False)


def test_remote_parent_context_gives_an_ids_only_block(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    monkeypatch.chdir(tmp_path)
    ctx = SpanContext(
        trace_id=0x4BF92F3577B34DA6A3CE929D0E0E4736,
        span_id=0x00F067AA0BA902B7,
        is_remote=True,
        trace_flags=TraceFlags(1),
    )
    with trace.use_span(NonRecordingSpan(ctx)):
        capsule = seal({"a": 1}, trace_context="current", anchor=False)
    block = _block(capsule)
    assert set(block) == {"trace_id", "span_id", "trace_flags"}


def test_two_exporters_on_one_provider_both_skip_a_span_sealed_this_way(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    ledgers = [tmp_path / "first.jsonl", tmp_path / "second.jsonl"]
    provider = _provider(
        *(CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(ledger)) for ledger in ledgers)
    )
    span = _tool_span(provider.get_tracer("t"))
    with trace.use_span(span, end_on_exit=True):
        seal({"flight": "UA1"}, trace_context="current", anchor=False)
    provider.shutdown()

    for ledger in ledgers:
        assert not ledger.exists() or list(read_ledger(ledger)) == []


def test_model_metadata_that_holds_the_block_key_is_refused(tmp_path, monkeypatch, otel_sdk):
    from opentelemetry import trace

    monkeypatch.chdir(tmp_path)
    span = _tool_span(_provider().get_tracer("t"))
    with trace.use_span(span, end_on_exit=True):
        with pytest.raises(ValueError, match="model"):
            seal({"a": 1}, trace_context="current", model={OTEL_BLOCK_KEY: "custom"}, anchor=False)
    assert not (tmp_path / "capsule-ledger").exists() or not list(read_ledger(tmp_path / "capsule-ledger"))


def _whitespace_state():
    from opentelemetry.trace import TraceState

    return TraceState.from_header(["a=1 , b=2"])


def test_recording_span_tracestate_is_the_sdk_serialization(tmp_path, monkeypatch, otel_sdk):
    """The SDK keeps no raw header, so the block digests to_header() ("a=1,b=2")."""
    import hashlib

    from opentelemetry import trace
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    monkeypatch.chdir(tmp_path)
    parent = NonRecordingSpan(
        SpanContext(0x4BF92F3577B34DA6A3CE929D0E0E4736, 0x0102030405060708, is_remote=True,
                    trace_flags=TraceFlags(1), trace_state=_whitespace_state())
    )
    span = _provider().get_tracer("t").start_span("", context=trace.set_span_in_context(parent))
    with trace.use_span(span, end_on_exit=True):
        capsule = seal({"a": 1}, trace_context="current", anchor=False)
    block = _block(capsule)
    assert block["tracestate_digest"] == hashlib.sha256(b"a=1,b=2").hexdigest()
    assert "span_name" not in block


def test_bare_context_tracestate_is_the_sdk_serialization(tmp_path, monkeypatch, otel_sdk):
    import hashlib

    from opentelemetry import trace
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags

    monkeypatch.chdir(tmp_path)
    ctx = SpanContext(0x4BF92F3577B34DA6A3CE929D0E0E4736, 0x00F067AA0BA902B7, is_remote=True,
                      trace_flags=TraceFlags(1), trace_state=_whitespace_state())
    with trace.use_span(NonRecordingSpan(ctx)):
        capsule = seal({"a": 1}, trace_context="current", anchor=False)
    block = _block(capsule)
    assert block["tracestate_digest"] == hashlib.sha256(b"a=1,b=2").hexdigest()
    assert "span_name" not in block
