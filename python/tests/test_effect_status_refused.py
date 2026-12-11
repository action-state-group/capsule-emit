# SPDX-License-Identifier: Apache-2.0
"""An ``effect.status`` outside the effect statuses is refused when sealing
(#740). It used to be written and then verify INVALID."""
from __future__ import annotations

import dataclasses
import itertools

import pytest
from agent_action_capsule.contracts import EFFECT_STATUSES, Disposition, EffectRecord, derive_effect_mode
from agent_action_capsule.verify import verify

import capsule_emit.produce as p
from capsule_emit import cli, seal
from capsule_emit.builder import build_capsule
from capsule_emit.canonicalization import compute_capsule_id

ALLOWED = "confirmed, dispatched, failed, planned, reverted"


@pytest.fixture(autouse=True)
def _witness_off(monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")


def _seal(ledger, status):
    return seal(
        {"claim": 1},
        action="claim_decision",
        effect={"type": "claim", "status": status},
        agent_output={"answer": 1},
        ledger=ledger,
    )


@pytest.mark.parametrize("status", ["approved", "Confirmed"])
def test_unknown_status_is_refused_and_no_ledger_is_made(tmp_path, status):
    ledger = tmp_path / "ledger.jsonl"
    with pytest.raises(ValueError, match=ALLOWED):
        _seal(ledger, status)
    assert not ledger.exists()


@pytest.mark.parametrize("status", ["", None, 3, []])
def test_a_status_that_is_no_text_is_refused_too(tmp_path, status):
    ledger = tmp_path / "ledger.jsonl"
    with pytest.raises(ValueError, match="effect.status"):
        _seal(ledger, status)
    assert not ledger.exists()


def test_unknown_status_leaves_an_existing_ledger_unchanged(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    _seal(ledger, "dispatched")
    before = ledger.read_bytes()
    with pytest.raises(ValueError, match=ALLOWED):
        _seal(ledger, "approved")
    assert ledger.read_bytes() == before


@pytest.mark.parametrize("status", ALLOWED.split(", "))
def test_each_effect_status_seals_and_verifies(tmp_path, status):
    ledger = tmp_path / "ledger.jsonl"
    assert _seal(ledger, status).capsule["effect"]["status"] == status
    assert cli.main(["verify", "--store", str(ledger)]) == 0


@pytest.mark.parametrize("status", ["approved", []])
def test_produce_build_refuses_an_unknown_status(status):
    effect = p.Effect(type="claim", status=status, irreversibility_class="reversible")
    value = p.Input(
        action_id="claim/1",
        action_type=p.ActionType.FYI,
        operator="acme",
        developer="agent@1",
        timestamp="2026-01-01T00:00:00Z",
        effect=effect,
    )
    with pytest.raises(ValueError, match="unsupported effect status"):
        p.build(value)


H = "a" * 64


def _constructible():
    """Every status x attestation x digests that EffectRecord itself accepts."""
    statuses = [*sorted(EFFECT_STATUSES), "approved", "Confirmed"]
    attestations = [None, "runtime_claimed", "gateway_observed", "counterparty_attested", "my_own", ""]
    digests = [{}, {"request_digest": H}, {"response_digest": H}, {"request_digest": H, "response_digest": H}]
    for status, attestation, extra in itertools.product(statuses, attestations, digests):
        try:
            yield EffectRecord(type="claim", status=status, effect_attestation=attestation, **extra)
        except ValueError:
            pass


@pytest.mark.parametrize(
    "effect", _constructible(), ids=lambda e: f"{e.status}-{e.effect_attestation}-{bool(e.request_digest)}"
)
def test_build_capsule_refuses_exactly_what_would_fail_verification(effect):
    base = build_capsule(action_type="decide", operator="o", developer="d")
    try:
        built = build_capsule(action_type="decide", operator="o", developer="d", effect=effect)
    except ValueError:
        # The record that would have been written, made without the builder.
        listed = effect.status in ("dispatched", "confirmed", "failed", "reverted")
        fields = {k: v for k, v in dataclasses.asdict(effect).items() if v is not None}
        if listed:
            fields.setdefault("effect_attestation", "runtime_claimed")
        would_be = {**base, "effect": fields}
        would_be["assurance"] = {**base["assurance"], "effect_mode": derive_effect_mode(fields)}
        would_be["capsule_id"] = compute_capsule_id(would_be)
        codes = {f.code for f in verify(would_be).findings if f.severity == "error"}
        assert codes & {"effect_attestation_missing", "effect_attestation_present"}, codes
    else:
        report = verify(built)
        assert report.ok, report.findings


@pytest.mark.parametrize("action_type", ["fyi", "decide"])
@pytest.mark.parametrize(
    "attestation,verdict_class",
    [("runtime_claimed", "denied"), ("runtime_claimed", "blocked"), (0, None)],
)
def test_an_unlisted_status_that_would_fail_for_another_reason_is_refused(action_type, attestation, verdict_class):
    disposition = None
    if verdict_class:
        disposition = Disposition(
            decision="reject", approver="policy", human_disposed=False, verdict_class=verdict_class
        )
    with pytest.raises(ValueError, match=ALLOWED):
        build_capsule(
            action_type=action_type,
            operator="o",
            developer="d",
            effect=EffectRecord(type="claim", status="approved", effect_attestation=attestation),
            disposition=disposition,
        )

