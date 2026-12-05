# SPDX-License-Identifier: Apache-2.0
"""``stamp_capsule_reference``: the span-to-capsule reference in the AAC
telemetry-binding profile's field names (capsule-emit#517)."""
from __future__ import annotations

import re

import pytest

from capsule_emit.holds import Action, HoldEngine
from capsule_emit.otel import (
    ACTION_VERB_ATTRIBUTE,
    DECISION_ATTRIBUTE,
    PROFILE_DECISIONS,
    RECEIPT_DIGEST_ATTRIBUTE,
    stamp_capsule_reference,
)

CAPSULE_ID = "ab" * 32

# The profile's attribute table: the only names a reference may carry, and the
# copy fields it must never carry (telemetry-binding-profile.md, "The rule this
# profile exists to state" and Conformance 2).
_PROFILE_NAMES = {"receipt.digest", "action.verb", "decision"}
_NEVER_COPIED = {"constraints", "disposition", "signature", "asg_signature", "asg_payload"}


class _LiveSpan:
    def __init__(self):
        self.attributes: dict[str, str] = {}

    def set_attribute(self, key, value):
        self.attributes[key] = value


def _assert_profile_conformant(attributes):
    assert set(attributes) <= _PROFILE_NAMES
    assert not set(attributes) & _NEVER_COPIED
    assert re.fullmatch(r"[0-9a-f]{64}", attributes["receipt.digest"])
    assert attributes["action.verb"]
    assert attributes["decision"] in {"ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER"}
    assert all(value not in (None, "") for value in attributes.values())


@pytest.mark.parametrize("cap, expected", [(1_000_000, "ALLOW"), (1, "DENY")])
def test_reference_from_a_real_hold_engine_verdict_conforms_to_the_profile(tmp_path, cap, expected):
    engine = HoldEngine(ledger_path=tmp_path / "ledger", cap_minor={"money.transfer": cap})
    action = Action(
        verb="transfer_funds",
        operator="acme-co",
        developer="po-agent@v1",
        action_class="money.transfer",
        amount_minor=500,
        currency="USD",
    )
    verdict = engine.evaluate_and_reserve(action)
    assert verdict.capsule is not None
    # HoldEngine speaks "allow"/"deny"; the profile's vocabulary is upper case.
    profile_decision = {"allow": "ALLOW", "deny": "DENY"}[verdict.outcome]
    span = _LiveSpan()

    stamped = stamp_capsule_reference(
        span, verdict.capsule["capsule_id"], action_verb=action.verb, decision=profile_decision
    )

    assert stamped == span.attributes
    _assert_profile_conformant(span.attributes)
    assert span.attributes["receipt.digest"] == verdict.capsule["capsule_id"]
    assert span.attributes["action.verb"] == "transfer_funds"
    assert span.attributes["decision"] == expected


def test_missing_decision_is_absent_not_null():  # a partial reference, see below
    span = _LiveSpan()
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight")
    assert span.attributes == {"receipt.digest": CAPSULE_ID, "action.verb": "book_flight"}
    assert "decision" not in span.attributes


@pytest.mark.parametrize("verb", ["", "  ", None])
def test_a_missing_verb_is_refused_and_nothing_is_stamped(verb):
    span = _LiveSpan()
    with pytest.raises(ValueError, match="action.verb"):
        stamp_capsule_reference(span, CAPSULE_ID, action_verb=verb, decision="ALLOW")
    assert span.attributes == {}


def test_a_reference_without_decision_is_partial_not_conformant():
    """The profile lists decision as MUST; #517 lets the caller omit it when
    it has none. Such a span is a partial reference: it fails the profile check."""
    span = _LiveSpan()
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight")
    with pytest.raises(KeyError):
        _assert_profile_conformant(span.attributes)


@pytest.mark.parametrize("capsule_id", [None, ""])
def test_no_capsule_sealed_stamps_nothing(capsule_id):
    span = _LiveSpan()
    assert stamp_capsule_reference(span, capsule_id, action_verb="book_flight", decision="DENY") == {}
    assert span.attributes == {}


@pytest.mark.parametrize(
    "capsule_id", ["AB" * 32, "ab" * 31, "sha256:" + "ab" * 32, "zz" * 32, "ab" * 32 + "\n", 12345, 0]
)
def test_malformed_capsule_id_is_refused_and_nothing_is_stamped(capsule_id):
    span = _LiveSpan()
    with pytest.raises(ValueError, match="receipt.digest"):
        stamp_capsule_reference(span, capsule_id, action_verb="book_flight")
    assert span.attributes == {}


@pytest.mark.parametrize("decision", ["allow", "ESCALATE", "approve"])
def test_decision_outside_the_profile_vocabulary_is_refused(decision):
    span = _LiveSpan()
    with pytest.raises(ValueError, match="decision"):
        stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight", decision=decision)
    assert span.attributes == {}


def test_attribute_names_and_decisions_are_the_profiles():
    assert (RECEIPT_DIGEST_ATTRIBUTE, ACTION_VERB_ATTRIBUTE, DECISION_ATTRIBUTE) == (
        "receipt.digest",
        "action.verb",
        "decision",
    )
    assert frozenset({"ALLOW", "DENY", "MODIFY", "STEP_UP", "DEFER"}) == PROFILE_DECISIONS


def test_the_aac_capsule_id_placeholder_writer_is_gone():
    """capsule-emit#579: no code writes the old placeholder attribute; the
    profile's receipt.digest replaces it."""
    import capsule_emit.otel as otel
    import capsule_emit.otel.processor as processor

    for name in ("stamp_reverse_join", "REVERSE_JOIN_ATTRIBUTE"):
        assert not hasattr(otel, name) and name not in otel.__all__
        assert not hasattr(processor, name) and name not in processor.__all__
    span = _LiveSpan()
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="refund")
    assert "aac.capsule_id" not in span.attributes


def test_restamping_another_capsule_is_refused_and_changes_nothing():
    span = _LiveSpan()
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight", decision="ALLOW")
    with pytest.raises(ValueError, match="one capsule reference"):
        stamp_capsule_reference(span, "cd" * 32, action_verb="cancel_flight")
    assert span.attributes == {"receipt.digest": CAPSULE_ID, "action.verb": "book_flight", "decision": "ALLOW"}


def test_restamping_the_same_capsule_adds_the_decision():
    span = _LiveSpan()
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight")
    stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight", decision="DENY")
    assert span.attributes == {"receipt.digest": CAPSULE_ID, "action.verb": "book_flight", "decision": "DENY"}


@pytest.mark.parametrize("stray", [{"decision": "ALLOW"}, {"action.verb": "cancel_flight"}])
def test_stray_profile_fields_without_this_receipt_are_refused(stray):
    span = _LiveSpan()
    span.attributes.update(stray)
    with pytest.raises(ValueError, match="one capsule reference"):
        stamp_capsule_reference(span, CAPSULE_ID, action_verb="book_flight")
    assert span.attributes == stray
