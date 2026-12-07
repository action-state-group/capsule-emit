# SPDX-License-Identifier: Apache-2.0
"""Tests for capsule_emit.otel -- the OTel processor v0.

Covers, in order: the allow-list tables and their leak-mutant ("a mutant that
leaks one attribute goes red"), Signal 1 read off a
span (the taxonomy reference implementation this package adds), the
``org.agentactioncapsule.otel`` block builder, outcome-context tagging (unit
level, hand-built facts), the ``process_span_facts`` pipeline,
and -- gated on ``opentelemetry.sdk.trace`` being
installed -- real OpenTelemetry SDK round-trips through
``CapsuleOTelSpanExporter``: sealing, observation-skip, the literal
"zero content bytes" ledger scan (both prompt AND
completion, through a real ``TracerProvider``), and outcome-context tagging
sourced from real ``opentelemetry.baggage`` rather than a hand-built
``SpanFacts``.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from capsule_emit import read_ledger
from capsule_emit.connector import Classification
from capsule_emit.otel.allowlist import (
    DEFAULT_SEMCONV_SOURCE,
    NEVER_ENTERS_SEMCONV,
    RESOURCE_ATTRS,
    SEMCONV_ATTRS,
    SPAN_ID_RE,
    TRACE_ID_RE,
    Tier,
)
from capsule_emit.otel.block import (
    OTEL_BLOCK_KEY,
    OUTCOME_CONTEXT_KEY,
    _build_otel_block,
    build_otel_block,
    build_outcome_context_block,
)
from capsule_emit.otel.processor import (
    CapsuleOTelSpanExporter,
    SpanFacts,
    process_span_facts,
)
from capsule_emit.otel.signal import GENAI_INFERENCE_OPERATIONS, classify_span_signal_1
from capsule_emit.verification import verify_capsule

TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
SPAN_ID = "00f067aa0ba902b7"
PARENT_SPAN_ID = "0102030405060708"

# ---------------------------------------------------------------------------
# allowlist
# ---------------------------------------------------------------------------


def test_trace_id_regex_accepts_the_draft_example():
    assert TRACE_ID_RE.match(TRACE_ID)


def test_span_id_regex_rejects_wrong_length():
    assert not SPAN_ID_RE.match("00f0")


def test_never_enters_semconv_keys_are_absent_from_the_allowlist():
    """The allow-list and the never-enters set must never overlap -- if
    they did, tier_for_semconv_attribute would return a real tier for a
    forbidden key and the whole default-deny posture would be silently
    broken."""
    assert SEMCONV_ATTRS.keys().isdisjoint(NEVER_ENTERS_SEMCONV)


def test_never_enters_semconv_prefix_family_has_no_matching_allowlist_key():
    """The exact-key disjointness test above says nothing about the PREFIX
    family (gen_ai.prompt.variable.*/enduser.*/user.*, allowlist.py's
    NEVER_ENTERS_SEMCONV_PREFIXES) -- a future SEMCONV_ATTRS entry like
    "user.email" would pass the exact-set check above while still being a
    never-enters row under its prefix form. This test closes that gap."""
    from capsule_emit.otel.allowlist import NEVER_ENTERS_SEMCONV_PREFIXES

    for key in SEMCONV_ATTRS:
        assert not key.startswith(NEVER_ENTERS_SEMCONV_PREFIXES), (
            f"{key!r} is allow-listed but matches a never-enters prefix"
        )


def test_resource_attrs_never_include_the_drafts_should_omit_identifiers():
    for identifier in ("service.instance.id", "host.name", "host.id", "container.id"):
        assert identifier not in RESOURCE_ATTRS


# ---------------------------------------------------------------------------
# signal.classify_span_signal_1 -- docs/whats-consequential.md worked examples
# ---------------------------------------------------------------------------


def test_db_select_is_observation():
    """Worked example 3."""
    event = classify_span_signal_1("query", {"db.operation.name": "SELECT"})
    assert event is Classification.OBSERVATION


def test_db_insert_is_effect_regardless_of_any_ancestor_span():
    """Worked example 4's point, exercised at the unit level:
    ``classify_span_signal_1`` takes one span's own name+attributes and
    nothing else -- no parent parameter exists on this function -- so an
    INSERT span classifies EFFECT purely from its own attributes. This test
    does not construct an actual parent/child span pair (nothing here could
    -- the function has no way to see one); it documents that the isolation
    worked example 4 relies on is structural, not merely behavioral."""
    child = classify_span_signal_1("insert_row", {"db.operation.name": "INSERT"})
    assert child is Classification.EFFECT


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_http_request_method_safe_verbs_are_observation(method):
    assert classify_span_signal_1("h", {"http.request.method": method}) is Classification.OBSERVATION


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_http_request_method_unsafe_verbs_are_effect(method):
    assert classify_span_signal_1("h", {"http.request.method": method}) is Classification.EFFECT


def test_http_request_method_takes_priority_over_db_operation():
    attrs = {"http.request.method": "GET", "db.operation.name": "INSERT"}
    assert classify_span_signal_1("h", attrs) is Classification.OBSERVATION


@pytest.mark.parametrize("op", ["create", "send", "settle"])
def test_messaging_write_ops_are_effect(op):
    assert classify_span_signal_1("m", {"messaging.operation.type": op}) is Classification.EFFECT


@pytest.mark.parametrize("op", ["receive", "process"])
def test_messaging_read_ops_are_observation(op):
    assert classify_span_signal_1("m", {"messaging.operation.type": op}) is Classification.OBSERVATION


def test_rpc_method_unambiguous_verbs():
    assert classify_span_signal_1("r", {"rpc.method": "CreateOrder"}) is Classification.EFFECT
    assert classify_span_signal_1("r", {"rpc.method": "GetOrder"}) is Classification.OBSERVATION


def test_rpc_method_ambiguous_name_falls_to_fail_safe():
    assert classify_span_signal_1("r", {"rpc.method": "Frobnicate"}) is Classification.EFFECT


def test_genai_chat_span_is_observation():
    """capsule-emit#516, Steven's option B: the issue's own example."""
    assert classify_span_signal_1("chat gpt-4o", {"gen_ai.operation.name": "chat"}) is Classification.OBSERVATION


@pytest.mark.parametrize("operation", ["chat", "generate_content", "text_completion", "embeddings"])
def test_each_genai_inference_operation_is_observation(operation):
    assert classify_span_signal_1(operation, {"gen_ai.operation.name": operation}) is Classification.OBSERVATION


def test_inference_operation_set_is_exactly_the_four_model_calls():
    assert frozenset({"chat", "generate_content", "text_completion", "embeddings"}) == GENAI_INFERENCE_OPERATIONS


def test_inference_wins_over_the_http_post_that_carries_it():
    attrs = {"gen_ai.operation.name": "chat", "http.request.method": "POST"}
    assert classify_span_signal_1("chat gpt-4o", attrs) is Classification.OBSERVATION


def test_execute_tool_span_keeps_the_fail_safe_effect():
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "book_flight"}
    assert classify_span_signal_1("execute_tool book_flight", attrs) is Classification.EFFECT


def test_inference_span_that_names_a_tool_keeps_todays_rules():
    attrs = {"gen_ai.operation.name": "chat", "gen_ai.tool.name": "book_flight"}
    assert classify_span_signal_1("chat", attrs) is Classification.EFFECT


@pytest.mark.parametrize(
    "operation", ["fetch_response", "retrieval", "invoke_agent", "create_agent", "plan", "create_memory"]
)
def test_non_inference_genai_operations_keep_todays_rules(operation):
    assert classify_span_signal_1(operation, {"gen_ai.operation.name": operation}) is Classification.EFFECT


@pytest.mark.parametrize("tool", ["", "  ", 7])
def test_an_empty_or_non_string_tool_name_does_not_exempt_an_inference_span(tool):
    attrs = {"gen_ai.operation.name": "chat", "gen_ai.tool.name": tool}
    assert classify_span_signal_1("chat", attrs) is Classification.OBSERVATION


def test_a_non_string_operation_name_is_not_an_inference_span():
    assert classify_span_signal_1("chat", {"gen_ai.operation.name": ["chat"]}) is Classification.EFFECT


def test_no_recognized_attribute_present_is_fail_safe_effect():
    """The taxonomy doc's "span kind CLIENT alone, no attribute above
    present" row -- ``classify_span_signal_1`` does not read span kind at
    all (it has no parameter for it); an empty attributes dict is the
    closest this function's own inputs get to that row, and is the actual
    case this test exercises. The mutant this guards is a future change
    that treats a bare/unrecognized span as evidence of a read. Flip
    commit_step_present's caller to default False instead of None and this
    test goes red."""
    assert classify_span_signal_1("mystery", {}) is Classification.EFFECT


# ---------------------------------------------------------------------------
# block.build_otel_block
# ---------------------------------------------------------------------------


def test_trace_and_span_ids_default_to_digest_only():
    block = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID)
    assert block["trace_id"] != TRACE_ID
    assert block["trace_id"] == hashlib.sha256(TRACE_ID.encode()).hexdigest()
    assert block["span_id"] == hashlib.sha256(SPAN_ID.encode()).hexdigest()


def test_clear_trace_context_opt_in_emits_literal_ids():
    block = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, clear_trace_context=True)
    assert block["trace_id"] == TRACE_ID
    assert block["span_id"] == SPAN_ID


def test_malformed_trace_id_raises():
    with pytest.raises(ValueError):
        build_otel_block("op", trace_id="not-hex", span_id=SPAN_ID)


def test_tracestate_is_always_digested_even_with_clear_trace_context():
    block = build_otel_block(
        "op", trace_id=TRACE_ID, span_id=SPAN_ID, tracestate="vendor=opaque-value", clear_trace_context=True
    )
    assert "tracestate" not in block
    assert block["tracestate_digest"] == hashlib.sha256(b"vendor=opaque-value").hexdigest()


def test_parent_span_id_present_only_when_given():
    block = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID)
    assert "parent_span_id" not in block
    block2 = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, parent_span_id=PARENT_SPAN_ID)
    assert block2["parent_span_id"] == hashlib.sha256(PARENT_SPAN_ID.encode()).hexdigest()


def test_resource_subset_drops_unlisted_keys():
    block = build_otel_block(
        "op",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        resource_attributes={"service.name": "support-agent", "host.name": "box-42.internal"},
    )
    assert block["resource"] == {"service.name": "support-agent"}


def test_semconv_clear_safe_passes_through_and_digest_only_is_hashed():
    block = build_otel_block(
        "op",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        attributes={
            "gen_ai.provider.name": "local",
            "gen_ai.response.id": "resp-abc123",
            "gen_ai.usage.input_tokens": 412,
        },
    )
    assert block["semconv"]["gen_ai.provider.name"] == "local"
    assert block["semconv"]["gen_ai.usage.input_tokens"] == 412
    assert block["semconv"]["gen_ai.response.id"] == hashlib.sha256(b"resp-abc123").hexdigest()


def test_semconv_unlisted_attribute_is_dropped_default_deny():
    block = build_otel_block(
        "op", trace_id=TRACE_ID, span_id=SPAN_ID, attributes={"some.custom.unlisted.attr": "value"}
    )
    assert "some.custom.unlisted.attr" not in json.dumps(block)


def test_semconv_never_enters_key_is_dropped_by_the_real_allowlist():
    block = build_otel_block(
        "op",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        attributes={"gen_ai.input.messages": [{"role": "user", "content": "the secret prompt"}]},
    )
    assert "gen_ai.input.messages" not in json.dumps(block)
    assert "secret prompt" not in json.dumps(block)


def test_LEAK_MUTANT_never_enters_key_promoted_to_clear_safe_leaks_through_real_builder():
    """Requirement: 'a mutant that leaks one attribute goes red'.
    This constructs the mutant allow-list (one of the
    draft's own never-enters rows, remapped to CLEAR_SAFE) and runs it
    through the REAL, unmodified build_otel_block -- proving the allow-list
    lookup is actually load-bearing, not a check that could never fail.

    Restore-and-reverify: test_semconv_never_enters_key_is_dropped_by_the_real_allowlist
    (above) is the green twin -- same input, the real (unbroken) table,
    asserting no leak."""
    leaky_table = dict(SEMCONV_ATTRS)
    poisoned_key = next(iter(NEVER_ENTERS_SEMCONV))
    leaky_table[poisoned_key] = Tier.CLEAR_SAFE

    block = _build_otel_block(
        "op",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        parent_span_id=None,
        trace_flags=None,
        tracestate=None,
        attributes={poisoned_key: "THIS-MUST-NEVER-SURVIVE-A-CORRECT-ALLOWLIST"},
        resource_attributes=None,
        clear_trace_context=False,
        admit_conditional=frozenset(),
        table=leaky_table,
    )
    # Red under the mutant table: the forbidden key's value is right there.
    assert block["semconv"][poisoned_key] == "THIS-MUST-NEVER-SURVIVE-A-CORRECT-ALLOWLIST"

    # Green under the real table: the public builder, which takes no table.
    clean_block = build_otel_block(
        "op", trace_id=TRACE_ID, span_id=SPAN_ID, attributes={poisoned_key: "THIS-MUST-NEVER-SURVIVE-A-CORRECT-ALLOWLIST"}
    )
    assert "THIS-MUST-NEVER-SURVIVE-A-CORRECT-ALLOWLIST" not in json.dumps(clean_block)


# ---------------------------------------------------------------------------
# block.build_outcome_context_block -- baggage-derived, allow-list empty by default
# ---------------------------------------------------------------------------


def test_outcome_context_empty_allowlist_tags_nothing():
    """v0's shipped default: no design note names the real baggage keys yet,
    so the allow-list a deployment has not configured is empty and this
    returns None regardless of baggage content -- 'do not invent keys' means
    literally nothing is read."""
    result = build_outcome_context_block({"anything": "value"}, allowed_keys=frozenset())
    assert result is None


def test_outcome_context_only_tags_allowlisted_keys_and_always_digests():
    result = build_outcome_context_block(
        {"exchange.state": "MATCHED", "other.baggage": "ignored"},
        allowed_keys=frozenset({"exchange.state"}),
    )
    assert result == {"exchange.state": hashlib.sha256(b"MATCHED").hexdigest()}
    assert "other.baggage" not in result
    assert "ignored" not in json.dumps(result)


def test_outcome_context_key_shape_is_structurally_separate_from_the_block():
    """build_otel_block has no baggage parameter at all -- it cannot receive
    baggage content even by caller error -- so the key-name assertions here
    are a structural sanity check, not proof of non-contamination on the
    real merge path. See
    test_outcome_context_never_appears_inside_the_real_otel_block below for
    that proof, exercised through process_span_facts (the actual place the
    two blocks are merged into one compute_attestation dict)."""
    otel_block = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID)
    assert "outcome_context" not in otel_block
    assert OUTCOME_CONTEXT_KEY != OTEL_BLOCK_KEY
    assert not OUTCOME_CONTEXT_KEY.startswith(OTEL_BLOCK_KEY)


def test_outcome_context_never_appears_inside_the_real_otel_block(tmp_path):
    """The draft's own privacy rule, proven on the REAL merge path
    (process_span_facts assembling extra_compute from both
    build_otel_block and build_outcome_context_block): a baggage value
    tagged into ext.otel.outcome_context must never also show up inside
    org.agentactioncapsule.otel, the block the draft forbids baggage from
    entering at all."""
    ledger = tmp_path / "l.jsonl"
    baggage_value = "MARKER-VALUE-THAT-MUST-STAY-OUT-OF-THE-OTEL-BLOCK"
    facts = _facts(baggage={"exchange.state": baggage_value})
    result = process_span_facts(
        facts,
        operator="acme",
        developer="agent@v1",
        ledger=str(ledger),
        outcome_context_baggage_keys=frozenset({"exchange.state"}),
    )
    compute_attestation = result.capsule["model_attestation"]["compute_attestation"]
    # Proves the fixture is actually populated (not a vacuous pass on an
    # empty structure): the tagged digest DOES appear, in the sibling key.
    assert compute_attestation[OUTCOME_CONTEXT_KEY] == {
        "exchange.state": hashlib.sha256(baggage_value.encode()).hexdigest()
    }
    otel_block_json = json.dumps(compute_attestation[OTEL_BLOCK_KEY])
    assert "outcome_context" not in otel_block_json
    assert baggage_value not in otel_block_json
    assert hashlib.sha256(baggage_value.encode()).hexdigest() not in otel_block_json


# ---------------------------------------------------------------------------
# processor.process_span_facts
# ---------------------------------------------------------------------------


def _facts(**overrides):
    base = dict(
        name="write_order",
        attributes={"http.request.method": "POST"},
        resource_attributes={"service.name": "checkout"},
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        parent_span_id=None,
        trace_flags="01",
        tracestate=None,
        status_is_error=False,
        baggage=None,
    )
    base.update(overrides)
    return SpanFacts(**base)


def test_observation_span_is_not_sealed(tmp_path):
    ledger = tmp_path / "l.jsonl"
    facts = _facts(name="read_order", attributes={"http.request.method": "GET"})
    result = process_span_facts(facts, operator="acme", developer="agent@v1", ledger=str(ledger))
    assert result is None
    assert not ledger.exists() or list(read_ledger(ledger)) == []


def _output_digest(capsule):
    return capsule["model_attestation"]["compute_attestation"]["agent_output_digest"]


def _assert_telemetry_record(capsule):
    """#545: a span end and status are not an observed response, so the record
    claims no effect (-05 5.3, the confirmed-effect invariant) and says it came
    from telemetry."""
    assert "effect" not in capsule
    assert capsule["provenance"] == "collector"
    assert capsule["model_attestation"]["compute_attestation"]["runtime"] == "otel"


def test_effect_span_is_sealed_with_the_otel_block(tmp_path):
    ledger = tmp_path / "l.jsonl"
    facts = _facts()
    result = process_span_facts(facts, operator="acme", developer="agent@v1", ledger=str(ledger))
    assert result is not None
    otel_block = result.capsule["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
    assert otel_block["trace_id"] == hashlib.sha256(TRACE_ID.encode()).hexdigest()
    _assert_telemetry_record(result.capsule)
    assert verify_capsule(result.capsule).ok


def test_REGRESSION_span_name_never_reaches_action_id_or_effect_type_in_clear(tmp_path):
    """Regression: an earlier version passed the raw span name
    straight through as action_id/effect.type -- both plain, undigested
    fields -- regardless of clear_trace_context, while the identical name
    was correctly gated inside otel_block["span_name"]. This is exactly the
    draft's "clear-safe, conditional ... never user-derived" span-name
    warning: real OTel instrumentations do put dynamic data in span names
    (e.g. an unrendered HTTP route). Fixed in processor.py's action_label;
    this pins the fix."""
    ledger = tmp_path / "l.jsonl"
    sensitive_name = "process_order_for_jane.doe@example.com"
    facts = _facts(name=sensitive_name)
    result = process_span_facts(facts, operator="acme", developer="agent@v1", ledger=str(ledger))
    assert "jane.doe" not in result.capsule["action_id"]
    assert "jane.doe" not in ledger.read_bytes().decode()

    digested = hashlib.sha256(sensitive_name.encode()).hexdigest()
    assert result.capsule["action_id"].startswith(digested + "/")

    # Opt-in: clear_trace_context=True is the explicit escape hatch, and the
    # name legitimately appears there -- proves this isn't just "the name
    # never appears," it's "the name is gated by the same flag everywhere."
    ledger2 = tmp_path / "l2.jsonl"
    facts2 = _facts(name=sensitive_name)
    result2 = process_span_facts(
        facts2, operator="acme", developer="agent@v1", ledger=str(ledger2), clear_trace_context=True
    )
    assert sensitive_name in result2.capsule["action_id"]


def test_error_status_span_seals_no_effect_and_commits_the_status(tmp_path):
    ledger = tmp_path / "l.jsonl"
    ok = process_span_facts(_facts(), operator="acme", developer="agent@v1", ledger=str(ledger)).capsule
    err = process_span_facts(
        _facts(status_is_error=True), operator="acme", developer="agent@v1", ledger=str(ledger)
    ).capsule
    _assert_telemetry_record(err)
    # The span status is committed only in agent_output_digest.
    assert _output_digest(err) == hashlib.sha256(b'{"status":"ERROR"}').hexdigest()
    assert _output_digest(ok) == hashlib.sha256(b'{"status":"OK"}').hexdigest()


def test_malformed_span_ids_warn_and_return_none_never_raise(tmp_path):
    ledger = tmp_path / "l.jsonl"
    facts = _facts(trace_id="not-valid-hex")
    with pytest.warns(RuntimeWarning):
        result = process_span_facts(facts, operator="acme", developer="agent@v1", ledger=str(ledger))
    assert result is None


def test_outcome_context_baggage_key_round_trips_through_a_sealed_capsule(tmp_path):
    ledger = tmp_path / "l.jsonl"
    facts = _facts(baggage={"exchange.state": "MATCHED"})
    result = process_span_facts(
        facts,
        operator="acme",
        developer="agent@v1",
        ledger=str(ledger),
        outcome_context_baggage_keys=frozenset({"exchange.state"}),
    )
    tagged = result.capsule["model_attestation"]["compute_attestation"][OUTCOME_CONTEXT_KEY]
    assert tagged == {"exchange.state": hashlib.sha256(b"MATCHED").hexdigest()}


# ---------------------------------------------------------------------------
# CapsuleOTelSpanExporter -- real OpenTelemetry SDK round-trip
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# semconv.source names the table used (capsule-emit#577); an empty span name
# is never written (capsule-emit#576)
# ---------------------------------------------------------------------------


def test_semconv_source_is_the_pinned_table_source_or_semconv_is_omitted():
    admitted = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, attributes={"gen_ai.provider.name": "local"})
    assert admitted["semconv"] == {"gen_ai.provider.name": "local", "source": DEFAULT_SEMCONV_SOURCE}
    nothing = build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, attributes={"some.unlisted": "x"})
    assert "semconv" not in nothing


def test_an_attribute_named_source_cannot_replace_the_table_source():
    block = _build_otel_block(
        "op",
        trace_id=TRACE_ID,
        span_id=SPAN_ID,
        parent_span_id=None,
        trace_flags=None,
        tracestate=None,
        attributes={"source": "x@1", "gen_ai.provider.name": "local"},
        resource_attributes=None,
        clear_trace_context=False,
        admit_conditional=frozenset(),
        table={**SEMCONV_ATTRS, "source": Tier.CLEAR_SAFE},
    )
    assert block["semconv"] == {"gen_ai.provider.name": "local", "source": DEFAULT_SEMCONV_SOURCE}


@pytest.mark.parametrize("value", ["", "x@1", DEFAULT_SEMCONV_SOURCE])
def test_a_semconv_source_override_cannot_be_given(tmp_path, value):
    from capsule_emit.otel import seal_otlp_file

    with pytest.raises(TypeError, match="semconv_source"):
        CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", semconv_source=value)
    with pytest.raises(TypeError, match="semconv_source"):
        seal_otlp_file(tmp_path / "none.json", operator="acme", developer="agent@v1", semconv_source=value)
    with pytest.raises(TypeError, match="semconv_source"):
        process_span_facts(_facts(), operator="acme", developer="agent@v1", semconv_source=value)
    with pytest.raises(TypeError, match="semconv_source"):
        build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, semconv_source=value)
    with pytest.raises(TypeError, match="semconv_table"):
        build_otel_block("op", trace_id=TRACE_ID, span_id=SPAN_ID, semconv_table=SEMCONV_ATTRS)


@pytest.mark.parametrize("clear", [False, True])
def test_an_empty_span_name_seals_without_span_name(tmp_path, clear):
    ledger = tmp_path / "l.jsonl"
    result = process_span_facts(
        _facts(name="", tracestate="a=1,b=2"),
        operator="acme",
        developer="agent@v1",
        ledger=str(ledger),
        clear_trace_context=clear,
    )
    assert result is not None
    block = result.capsule["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
    assert "span_name" not in block
    assert block["tracestate_digest"] == hashlib.sha256(b"a=1,b=2").hexdigest()


def test_a_named_span_keeps_span_name_under_clear_trace_context(tmp_path):
    result = process_span_facts(
        _facts(), operator="acme", developer="agent@v1", ledger=str(tmp_path / "l.jsonl"), clear_trace_context=True
    )
    assert result.capsule["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]["span_name"] == "write_order"


otel_sdk = pytest.importorskip("opentelemetry.sdk.trace")


def test_exporter_seals_a_real_readable_span(tmp_path):
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.trace import Status, StatusCode

    ledger = tmp_path / "l.jsonl"
    exporter = CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(ledger))
    provider = TracerProvider(resource=Resource.create({"service.name": "otel-dogfood-test"}))
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("capsule-emit-otel-test")

    with tracer.start_as_current_span("write_record") as span:
        span.set_attribute("http.request.method", "POST")
        span.set_attribute("gen_ai.provider.name", "local")
        span.set_attribute("gen_ai.input.messages", "must never appear in the ledger")
        span.set_status(Status(StatusCode.OK))

    provider.shutdown()

    entries = list(read_ledger(ledger))
    assert len(entries) == 1
    otel_block = entries[0]["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
    assert otel_block["semconv"]["gen_ai.provider.name"] == "local"
    assert b"must never appear in the ledger" not in ledger.read_bytes()
    _assert_telemetry_record(entries[0])


def test_exporter_does_not_seal_a_read_only_real_span(tmp_path):
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    ledger = tmp_path / "l.jsonl"
    exporter = CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(ledger))
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("capsule-emit-otel-test")

    with tracer.start_as_current_span("read_record") as span:
        span.set_attribute("http.request.method", "GET")

    provider.shutdown()

    assert not ledger.exists() or list(read_ledger(ledger)) == []


def test_ZERO_CONTENT_prompt_and_completion_content_never_reach_the_ledger_bytes(tmp_path):
    """Requirement: 'a real trace with prompt/completion
    content in span attributes yields records with zero content bytes
    (asserted by scanning the ledger for any 12-char substring of the
    prompt)'. Run through a REAL TracerProvider/SimpleSpanProcessor/
    CapsuleOTelSpanExporter round-trip -- not hand-built SpanFacts -- so the
    scan proves something about the actual export path, and covers BOTH
    ends of the exchange (gen_ai.input.messages AND gen_ai.output.messages),
    not just the prompt."""
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    prompt = (
        "The quarterly revenue figures for the northeast region were significantly "
        "higher than projected, driven primarily by the enterprise software renewals."
    )
    completion = (
        "Based on those figures, the northeast region outperformed its forecast thanks "
        "to a late surge in enterprise software renewals during the final quarter."
    )
    ledger = tmp_path / "l.jsonl"
    exporter = CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(ledger))
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("capsule-emit-otel-test")

    with tracer.start_as_current_span("chat_completion") as span:
        span.set_attribute("http.request.method", "POST")
        span.set_attribute("gen_ai.provider.name", "local")  # clear-safe control: SHOULD survive
        span.set_attribute("gen_ai.input.messages", json.dumps([{"role": "user", "content": prompt}]))
        span.set_attribute(
            "gen_ai.output.messages", json.dumps([{"role": "assistant", "content": completion}])
        )
        span.set_attribute("gen_ai.system_instructions", "You are a helpful financial analyst assistant.")
        span.set_attribute("gen_ai.tool.call.arguments", json.dumps({"query": prompt}))

    provider.shutdown()

    entries = list(read_ledger(ledger))
    assert len(entries) == 1
    raw_ledger_bytes = ledger.read_bytes()

    for content in (prompt, completion):
        # Step 1, not a stride: a strided scan can skip the LAST possible
        # 12-char window (e.g. range(0, len-12, 4) need not land on
        # len-12), silently declaring victory without ever checking the
        # tail of the string. This checks every window, including it.
        for start in range(0, len(content) - 11):
            substring = content[start : start + 12]
            assert substring.encode() not in raw_ledger_bytes, f"leaked content substring: {substring!r}"
    assert b"financial analyst" not in raw_ledger_bytes

    # The control clear-safe field DID survive -- proves the scan above is
    # actually exercising a populated ledger, not silently passing on an
    # empty/failed write.
    assert b"local" in raw_ledger_bytes


def test_REGRESSION_exporter_fills_outcome_context_from_real_baggage(tmp_path):
    """Regression: process_span_facts.outcome-context tagging was
    provably inert on the real export path -- _facts_from_readable_span
    never populated SpanFacts.baggage, so no deployment could ever have
    triggered it no matter how outcome_context_baggage_keys was configured.
    This exercises the actual fix: real `opentelemetry.baggage` attached to
    a real Context, exported through the real exporter, with no hand-built
    SpanFacts anywhere in the chain."""
    from opentelemetry.baggage import set_baggage
    from opentelemetry.context import attach, detach
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor

    ledger = tmp_path / "l.jsonl"
    exporter = CapsuleOTelSpanExporter(
        operator="acme",
        developer="agent@v1",
        ledger=str(ledger),
        outcome_context_baggage_keys=frozenset({"exchange.state"}),
    )
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("capsule-emit-otel-test")

    ctx = set_baggage("exchange.state", "MATCHED")
    token = attach(ctx)
    try:
        with tracer.start_as_current_span("write_record") as span:
            span.set_attribute("http.request.method", "POST")
    finally:
        detach(token)

    provider.shutdown()

    entries = list(read_ledger(ledger))
    assert len(entries) == 1
    tagged = entries[0]["model_attestation"]["compute_attestation"][OUTCOME_CONTEXT_KEY]
    assert tagged == {"exchange.state": hashlib.sha256(b"MATCHED").hexdigest()}


# ---------------------------------------------------------------------------
# Parity with the Go reference (capsule-emit#519): numbers, flags, digest rows
# ---------------------------------------------------------------------------


def _semconv(attributes):
    return build_otel_block("s", trace_id=TRACE_ID, span_id=SPAN_ID, attributes=attributes).get("semconv", {})


def test_float_attribute_is_carried_as_its_rfc8785_decimal_string():
    assert _semconv({"gen_ai.request.temperature": 0.7})["gen_ai.request.temperature"] == "0.7"
    assert _semconv({"gen_ai.request.temperature": 1.0})["gen_ai.request.temperature"] == "1"


def test_floats_inside_an_array_attribute_become_decimal_strings():
    assert _semconv({"gen_ai.request.stop_sequences": [0.5, 2.0]})["gen_ai.request.stop_sequences"] == ["0.5", "2"]


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), -float("inf"), 2**53, -(2**53), [1.5, float("nan")], [1, 2**60], [[2**53]]],
)
def test_a_value_with_no_canonical_form_omits_the_attribute(value):
    assert "gen_ai.request.temperature" not in _semconv({"gen_ai.request.temperature": value})


def test_integers_inside_the_safe_range_stay_integers():
    semconv = _semconv({"gen_ai.usage.input_tokens": 2**53 - 1, "gen_ai.request.max_tokens": 256})
    assert semconv["gen_ai.usage.input_tokens"] == 2**53 - 1
    assert semconv["gen_ai.request.max_tokens"] == 256


def test_a_span_with_a_float_attribute_still_seals(tmp_path):
    facts = _facts(attributes={"http.request.method": "POST", "gen_ai.request.temperature": 0.7})
    result = process_span_facts(facts, operator="acme", developer="agent@v1", ledger=str(tmp_path / "l"))
    assert result is not None
    semconv = result.capsule["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]["semconv"]
    assert semconv["gen_ai.request.temperature"] == "0.7"


def test_zero_trace_flags_are_carried_as_absent():
    assert "trace_flags" not in build_otel_block("s", trace_id=TRACE_ID, span_id=SPAN_ID, trace_flags="00")
    assert build_otel_block("s", trace_id=TRACE_ID, span_id=SPAN_ID, trace_flags="01")["trace_flags"] == "01"


def test_digest_only_rows_digest_strings_and_omit_other_values():
    digest_rows = [k for k, tier in SEMCONV_ATTRS.items() if tier is Tier.DIGEST_ONLY]
    assert "gen_ai.response.id" in digest_rows
    semconv = _semconv({"gen_ai.response.id": "resp_123"})
    assert semconv["gen_ai.response.id"] == hashlib.sha256(b"resp_123").hexdigest()
    for value in (123, 1.5, True, ["resp_123"]):
        assert "gen_ai.response.id" not in _semconv({"gen_ai.response.id": value})


@pytest.mark.parametrize("header", ["a=1,b=2", "a=1 , b=2"])
def test_exporter_digests_the_sdk_serialization_of_tracestate(tmp_path, header):
    """The SDK keeps no raw tracestate bytes: the exporter digests
    ``TraceState.to_header()`` (``a=1,b=2`` for both headers here), which
    equals the Go reference's raw-value digest only for the first."""
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.trace import NonRecordingSpan, SpanContext, TraceFlags, TraceState

    ledger = tmp_path / "l.jsonl"
    provider = TracerProvider()
    provider.add_span_processor(
        SimpleSpanProcessor(CapsuleOTelSpanExporter(operator="acme", developer="agent@v1", ledger=str(ledger)))
    )
    parent = NonRecordingSpan(
        SpanContext(
            int(TRACE_ID, 16),
            int(PARENT_SPAN_ID, 16),
            is_remote=True,
            trace_flags=TraceFlags(1),
            trace_state=TraceState.from_header([header]),
        )
    )
    with provider.get_tracer("t").start_as_current_span("", context=trace.set_span_in_context(parent)) as span:
        span.set_attribute("http.request.method", "POST")
    provider.shutdown()

    (entry,) = list(read_ledger(ledger))
    block = entry["model_attestation"]["compute_attestation"][OTEL_BLOCK_KEY]
    assert block["tracestate_digest"] == hashlib.sha256(b"a=1,b=2").hexdigest()
    assert "span_name" not in block
