# SPDX-License-Identifier: Apache-2.0
"""An ``effect.status`` outside the effect statuses is refused when sealing
(#740). It used to be written and then verify INVALID."""
from __future__ import annotations

import pytest
from agent_action_capsule.contracts import EffectRecord
from agent_action_capsule.verify import verify

import capsule_emit.produce as p
from capsule_emit import cli, seal
from capsule_emit.builder import build_capsule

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


def test_an_unlisted_status_with_its_own_attestation_still_builds_and_verifies():
    """The status set is extensible: such a record verified before this check."""
    effect = EffectRecord(type="claim", status="approved", effect_attestation="runtime_claimed")
    capsule = build_capsule(action_type="decide", operator="o", developer="d", effect=effect)
    report = verify(capsule)
    assert report.ok, report.findings


def test_an_unlisted_status_without_an_attestation_is_refused_by_build_capsule():
    with pytest.raises(ValueError, match=ALLOWED):
        build_capsule(action_type="decide", operator="o", developer="d", effect=EffectRecord("claim", "approved"))

