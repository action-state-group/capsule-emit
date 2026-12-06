# SPDX-License-Identifier: Apache-2.0
"""``seal_approval`` and ``list_pending`` follow the deferral binding rule.

agent-action-capsule spec -06 section 5.4.4: a ``supersedes`` over a blocked,
deferred, escalated or expired parent carries the parent's full ``action_id``,
and an executed closure carries the ``effect.type`` and ``request_digest`` of
the farthest Effect Record on the bound path (Class 1 check 6). Every ledger
here is a full ledger of real records, and every sealed closure is checked
with agent-action-capsule's own checker over that ledger.

The binding assertions need a checker that has check 6 (agent-action-capsule
main); against the released 0.16.0 floor they are skipped, and the runtime
assertions (what ``seal_approval`` writes, what ``list_pending`` closes) still
run, which is what ``python -m pytest`` shows there.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import agent_action_capsule  # noqa: F401  (loads agent_action_capsule.verify)
import pytest
from agent_action_capsule.contracts import InvariantError

from capsule_emit.approval import list_pending, seal_approval
from capsule_emit.core import _emit_capsule
from capsule_emit.ledger import read_ledger
from capsule_emit.verification import verify_capsule

HAS_CHECK6 = hasattr(sys.modules["agent_action_capsule.verify"], "_deferral_binding_findings")
needs_check6 = pytest.mark.skipif(not HAS_CHECK6, reason="agent-action-capsule has no deferral binding check")

DIGEST = "ab" * 32
OTHER_DIGEST = "cd" * 32


def _ledger(tmp_path: Path) -> Path:
    return tmp_path / "ledger.jsonl"


def _emit(tmp_path: Path, **kw):
    kw.setdefault("operator", "test-org")
    kw.setdefault("developer", "agent@v1")
    return _emit_capsule(anchor=False, ledger=_ledger(tmp_path), **kw).capsule


def _blocked(tmp_path: Path, effect_type="write_po", digest: str | None = DIGEST) -> dict:
    """A blocked capsule whose planned effect commits to ``digest``.

    The 0.16.0 floor refuses a planned Effect Record that carries
    ``request_digest`` (see the fallback below).
    """
    effect = {"type": effect_type, "status": "planned"}
    if digest is None:
        return _emit(tmp_path, action="write_po", verdict="blocked", effect=effect)
    try:
        return _emit(tmp_path, action="write_po", verdict="blocked", effect={**effect, "request_digest": digest})
    except InvariantError:
        if HAS_CHECK6:
            raise  # main writes a planned effect with a digest; a refusal here is a regression
        # Only the 0.16.0 floor lands here. It cannot write a planned effect that carries a
        # digest, which agent-action-capsule main writes (and a stored row cannot be edited:
        # the ledger indexes records by capsule_id). So the record is written once with the
        # floor's construction check lifted, to give the runtime tests the parent they need.
        from capsule_emit import core

        class _Lax(core.EffectRecord):
            def __post_init__(self) -> None:  # the floor's planned/digest check
                pass

        saved = core.EffectRecord
        core.EffectRecord = _Lax
        try:
            return _emit(tmp_path, action="write_po", verdict="blocked", effect={**effect, "request_digest": digest})
        finally:
            core.EffectRecord = saved


def _write(tmp_path: Path, rows: list[dict]) -> None:
    _ledger(tmp_path).write_text("".join(json.dumps(r) + "\n" for r in rows))


def _supersede(tmp_path: Path, parent: dict, verdict="escalated", effect=None, action_id="parent", **kw) -> dict:
    """A capsule chained ``supersedes`` to ``parent`` (the escalation or expiry in between)."""
    return _emit(
        tmp_path,
        action="escalate",
        verdict=verdict,
        effect=effect,
        confirms=parent["capsule_id"],
        relation="supersedes",
        action_id=parent["action_id"] if action_id == "parent" else action_id,
        **kw,
    )


def _seal(tmp_path: Path, parent: dict, decision="approve", **kw):
    return seal_approval(
        parent["capsule_id"], "alice@org.example", decision, "abc123",
        ledger=_ledger(tmp_path), anchor=False, operator="test-org", developer="approver@v1", **kw,
    )


def _check(tmp_path: Path, capsule: dict) -> None:
    """Class 1 check over the whole ledger; a binding failure or an unevaluated binding fails.

    On the 0.16.0 floor, which has no check 6, this still shows the sealed record verifies there.
    """
    result = verify_capsule(capsule, store=read_ledger(_ledger(tmp_path)))
    codes = [f.code for f in result.findings]
    assert "deferral_binding_not_evaluated" not in codes, codes
    assert not [f for f in result.findings if f.check == 6 and f.severity == "error"], codes
    assert result.ok, result.findings


def _pending_ids(tmp_path: Path) -> list[str]:
    return [c["capsule_id"] for c in list_pending(_ledger(tmp_path))]


def _rows(tmp_path: Path) -> list[dict]:
    return read_ledger(_ledger(tmp_path))


# ---- approve: action_id, effect type and request_digest ---------------------


def test_approve_carries_parent_action_id_effect_type_and_digest(tmp_path):
    blocked = _blocked(tmp_path)
    cap = _seal(tmp_path, blocked).capsule
    assert cap["action_id"] == blocked["action_id"]
    assert cap["effect"]["type"] == "write_po"
    assert cap["effect"]["status"] == "dispatched"
    assert cap["effect"]["request_digest"] == DIGEST
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []


def test_approve_without_a_request_digest_carries_none(tmp_path):
    blocked = _blocked(tmp_path, digest=None)
    cap = _seal(tmp_path, blocked).capsule
    assert "request_digest" not in cap["effect"]
    assert cap["effect"]["type"] == "write_po"
    _check(tmp_path, cap)


def test_two_hop_digest_inheritance(tmp_path):
    """blocked(planned + digest) -> escalated(no effect) -> approve: the digest comes from the far end."""
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    assert _pending_ids(tmp_path) == [escalated["capsule_id"]]  # the blocked item is closed; the escalation is open
    cap = _seal(tmp_path, escalated).capsule
    assert cap["action_id"] == blocked["action_id"]
    assert cap["effect"]["type"] == "write_po"
    assert cap["effect"]["request_digest"] == DIGEST
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []


def test_an_intermediate_effect_is_never_the_anchor(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked, effect={"type": "other_effect", "status": "planned"})
    cap = _seal(tmp_path, escalated).capsule
    assert cap["effect"]["type"] == "write_po"
    assert cap["effect"]["request_digest"] == DIGEST
    _check(tmp_path, cap)


def test_an_expired_intermediate_stays_on_the_bound_path(tmp_path):
    blocked = _blocked(tmp_path)
    expired = _supersede(tmp_path, blocked, verdict="expired")
    cap = _seal(tmp_path, expired).capsule
    assert cap["effect"]["type"] == "write_po"
    assert cap["effect"]["request_digest"] == DIGEST
    _check(tmp_path, cap)


def test_the_walk_stops_at_a_non_supersedes_link(tmp_path):
    """A far record reached only through ``follows`` is not on the bound path."""
    far = _blocked(tmp_path, effect_type="far_effect", digest=OTHER_DIGEST)
    near = _emit(
        tmp_path, action="escalate", verdict="escalated", effect={"type": "write_po", "status": "planned"},
        confirms=far["capsule_id"], relation="follows",
    )
    cap = _seal(tmp_path, near).capsule
    assert cap["action_id"] == near["action_id"]
    assert cap["effect"]["type"] == "write_po"
    assert "request_digest" not in cap["effect"]
    _check(tmp_path, cap)


def test_the_walk_stops_at_a_parent_that_is_not_bound(tmp_path):
    """An executed ancestor is not a bound parent: its effect is no anchor."""
    done = _emit(tmp_path, action="done", verdict="executed", effect={"type": "far_effect", "status": "dispatched"})
    near = _supersede(tmp_path, done, action_id=None)
    cap = _seal(tmp_path, near).capsule
    assert cap["effect"]["type"] == "review_action"  # no anchor: today's default
    _check(tmp_path, cap)


def test_a_conflicting_effect_type_override_raises_before_anything_is_written(tmp_path):
    blocked = _blocked(tmp_path)
    before = _rows(tmp_path)
    with pytest.raises(ValueError, match="effect_type"):
        _seal(tmp_path, blocked, effect_type="something_else")
    assert _rows(tmp_path) == before
    assert _seal(tmp_path, blocked, effect_type="write_po").capsule["effect"]["type"] == "write_po"


# ---- refusals: nothing sealed -----------------------------------------------


def test_a_missing_ancestor_refuses_an_approval(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    _write(tmp_path, [escalated])  # the blocked record is gone from the ledger
    with pytest.raises(ValueError, match="supersedes path"):
        _seal(tmp_path, escalated)
    assert _rows(tmp_path) == [escalated]
    assert _pending_ids(tmp_path) == [escalated["capsule_id"]]


def test_an_ancestor_that_does_not_recompute_refuses_an_approval(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    rows = _rows(tmp_path)
    rows[0]["effect"]["type"] = "tampered"  # same carried capsule_id, different contents
    _write(tmp_path, rows)
    with pytest.raises(ValueError, match="supersedes path"):
        _seal(tmp_path, escalated)
    assert len(_rows(tmp_path)) == 2


@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_a_parent_that_does_not_recompute_seals_nothing_and_stays_pending(tmp_path, decision):
    blocked = _blocked(tmp_path)
    rows = _rows(tmp_path)
    rows[0]["effect"]["type"] = "tampered"
    _write(tmp_path, rows)
    with pytest.raises(ValueError, match="recomputes"):
        _seal(tmp_path, blocked, decision)
    assert len(_rows(tmp_path)) == 1
    assert _pending_ids(tmp_path) == [blocked["capsule_id"]]


def test_a_parent_missing_from_the_ledger_seals_nothing(tmp_path):
    blocked = _blocked(tmp_path)
    _ledger(tmp_path).write_text("")
    with pytest.raises(ValueError, match="not in the ledger"):
        _seal(tmp_path, blocked)
    assert _rows(tmp_path) == []


def test_an_uncomputable_copy_does_not_stop_the_scan(tmp_path):
    """A row that carries the id but cannot be recomputed is skipped; a later valid copy is used."""
    from capsule_emit.approval import _Store

    blocked = _blocked(tmp_path)
    bad = json.loads(json.dumps(blocked))
    bad["effect"]["request_digest"] = 1.5  # a float cannot be canonicalized (the file reader would drop the line)
    assert _Store([bad, blocked]).resolve(blocked["capsule_id"]) == blocked
    assert _Store([bad]).resolve(blocked["capsule_id"]) is None


# ---- denial -----------------------------------------------------------------


def test_a_denial_carries_the_action_id_and_no_effect(tmp_path):
    blocked = _blocked(tmp_path)
    cap = _seal(tmp_path, blocked, "deny").capsule
    assert cap["action_id"] == blocked["action_id"]
    assert cap["disposition"]["verdict_class"] == "denied"
    assert cap.get("effect") is None
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []


def test_a_denial_needs_only_the_direct_parent(tmp_path):
    """A denial has no effect, so no ancestor is read (the checker returns after the action_id check)."""
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    _write(tmp_path, [escalated])
    cap = _seal(tmp_path, escalated, "deny").capsule
    assert cap["action_id"] == blocked["action_id"]
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []


def test_a_hold_recheck_failure_denies_with_the_bound_action_id(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    cap = _seal(tmp_path, escalated, resume_ok=False, resume_reason="hold expired").capsule
    assert cap["disposition"]["decision"] == "deny"
    assert cap["action_id"] == blocked["action_id"]
    assert cap.get("effect") is None
    assert cap["model_attestation"]["compute_attestation"]["resume_check"] == {"ok": False, "reason": "hold expired"}
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []


def test_a_parent_with_no_bound_class_keeps_today_s_record(tmp_path):
    """A hold reserve has no open-item verdict class: fresh action id, ``effect_type or action``."""
    reserve = _emit(tmp_path, action="hold", verdict="assessed", action_id="hold.reserve/abc",
                    effect={"type": "hold", "status": "planned"})
    cap = _seal(tmp_path, reserve, resume_ok=True, effect_type="release").capsule
    assert cap["action_id"] != reserve["action_id"]
    assert cap["effect"]["type"] == "release"
    assert _pending_ids(tmp_path) == []


# ---- list_pending ------------------------------------------------------------


def test_an_escalated_capsule_with_no_effect_is_pending(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    assert _pending_ids(tmp_path) == [escalated["capsule_id"]]


def _binding_codes(tmp_path: Path, capsule: dict) -> set[str]:
    """The check-6 error codes agent-action-capsule reports for ``capsule`` over the ledger."""
    result = verify_capsule(capsule, store=read_ledger(_ledger(tmp_path)))
    return {f.code for f in result.findings if f.check == 6 and f.severity == "error"}


@needs_check6
@pytest.mark.parametrize(
    ("kw", "code"),
    [
        ({"verdict": "denied", "action_id": "review_action/fresh"}, "supersedes_action_mismatch"),
        (
            {"verdict": "executed", "effect": {"type": "wrong_type", "status": "dispatched", "request_digest": DIGEST}},
            "supersedes_effect_type_mismatch",
        ),
        (
            {"verdict": "executed", "effect": {"type": "write_po", "status": "dispatched"}},
            "supersedes_request_digest_mismatch",
        ),
        (
            {"verdict": "executed",
             "effect": {"type": "write_po", "status": "dispatched", "request_digest": OTHER_DIGEST}},
            "supersedes_request_digest_mismatch",
        ),
        (
            {"verdict": "denied", "effect": {"type": "wrong_type", "status": "planned"}},
            "supersedes_effect_type_mismatch",
        ),
    ],
    ids=["action-id", "wrong-type", "missing-digest", "wrong-digest", "non-executed-wrong-effect"],
)
def test_what_list_pending_refuses_the_checker_rejects_with_a_binding_code(tmp_path, kw, code):
    """Each effect comparison alone, against the checker: the same closure fails check 6 and does not close."""
    blocked = _blocked(tmp_path)
    bad = _supersede(tmp_path, blocked, **kw)
    assert code in _binding_codes(tmp_path, bad)
    assert blocked["capsule_id"] in _pending_ids(tmp_path)


@pytest.mark.parametrize(
    "kw",
    [
        {"verdict": "denied", "action_id": "review_action/fresh"},
        {"verdict": "executed", "effect": {"type": "wrong_type", "status": "dispatched", "request_digest": DIGEST}},
        {"verdict": "executed", "effect": {"type": "write_po", "status": "dispatched"}},
        {"verdict": "executed", "effect": {"type": "write_po", "status": "dispatched", "request_digest": OTHER_DIGEST}},
        {"verdict": "denied", "effect": {"type": "wrong_type", "status": "planned"}},
    ],
    ids=["action-id", "wrong-type", "missing-digest", "wrong-digest", "non-executed-wrong-effect"],
)
def test_each_effect_comparison_alone_keeps_the_item_pending(tmp_path, kw):
    """Runs on the floor too (no checker needed): the closure fails one comparison and does not close."""
    blocked = _blocked(tmp_path)
    _supersede(tmp_path, blocked, **kw)
    assert blocked["capsule_id"] in _pending_ids(tmp_path)


def test_a_closure_whose_row_changed_under_its_id_closes_nothing(tmp_path):
    """A bad closure whose action_id is edited to match, keeping its old id, fails check 2 and must not close."""
    blocked = _blocked(tmp_path)
    bad = _supersede(tmp_path, blocked, verdict="denied", action_id="review_action/fresh")
    rows = _rows(tmp_path)
    rows[-1]["action_id"] = blocked["action_id"]
    _write(tmp_path, rows)
    assert bad["capsule_id"] == rows[-1]["capsule_id"]
    assert _pending_ids(tmp_path) == [blocked["capsule_id"]]


@pytest.mark.parametrize("anchor", [True, False])
@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_the_callers_anchor_choice_reaches_the_emitter(tmp_path, monkeypatch, anchor, decision):
    """``anchor`` is the caller's network switch; the effect walk must not shadow it."""
    from capsule_emit import approval

    blocked = _blocked(tmp_path)
    seen: dict = {}
    real = approval._emit_capsule

    def spy(**kw):
        seen.update(kw)
        return real(**{**kw, "anchor": False})

    monkeypatch.setattr(approval, "_emit_capsule", spy)
    seal_approval(
        blocked["capsule_id"], "alice@org.example", decision, "abc123",
        ledger=_ledger(tmp_path), anchor=anchor, operator="test-org", developer="approver@v1",
    )
    assert seen["anchor"] is anchor


def test_a_non_executed_closure_carrying_a_wrong_effect_does_not_close(tmp_path):
    blocked = _blocked(tmp_path)
    bad = _supersede(tmp_path, blocked, verdict="denied", effect={"type": "wrong_type", "status": "planned"})
    assert blocked["capsule_id"] in _pending_ids(tmp_path)
    assert bad["capsule_id"] in _pending_ids(tmp_path)  # its own planned effect keeps it listed too


def test_a_matching_hand_written_closure_closes(tmp_path):
    blocked = _blocked(tmp_path)
    _supersede(
        tmp_path, blocked, verdict="executed",
        effect={"type": "write_po", "status": "dispatched", "request_digest": DIGEST},
    )
    assert _pending_ids(tmp_path) == []


def test_an_unresolved_ancestor_keeps_an_executed_closure_from_closing(tmp_path):
    blocked = _blocked(tmp_path)
    escalated = _supersede(tmp_path, blocked)
    done = _supersede(
        tmp_path, escalated, verdict="executed",
        effect={"type": "write_po", "status": "dispatched", "request_digest": DIGEST},
    )
    _write(tmp_path, [escalated, done])  # the blocked record is gone
    assert _pending_ids(tmp_path) == [escalated["capsule_id"]]


def test_a_parent_row_changed_under_its_id_is_not_closed(tmp_path):
    blocked = _blocked(tmp_path)
    _seal(tmp_path, blocked)
    assert _pending_ids(tmp_path) == []
    rows = _rows(tmp_path)
    rows[0]["effect"]["type"] = "tampered"
    _write(tmp_path, rows)
    assert _pending_ids(tmp_path) == [blocked["capsule_id"]]


def test_a_legacy_resolves_closure_still_closes_without_a_binding(tmp_path):
    blocked = _blocked(tmp_path)
    cap = _emit(tmp_path, action="old", verdict="executed", effect={"type": "x", "status": "dispatched"},
                confirms=blocked["capsule_id"], relation="supersedes")
    rows = _rows(tmp_path)
    row = next(r for r in rows if r["capsule_id"] == cap["capsule_id"])
    row["chain"]["relation"] = "resolves"
    _write(tmp_path, rows)
    assert _pending_ids(tmp_path) == []


# ---- core passes request_digest through --------------------------------------


def test_core_writes_request_digest_on_a_dispatched_effect_and_leaves_old_records_alone(tmp_path):
    with_digest = _emit(tmp_path, action="a", verdict="executed",
                        effect={"type": "a", "status": "dispatched", "request_digest": DIGEST})
    assert with_digest["effect"]["request_digest"] == DIGEST
    without = _emit(tmp_path, action="a", verdict="executed", effect={"type": "a", "status": "dispatched"})
    assert "request_digest" not in without["effect"]


@pytest.mark.parametrize("chain", [{"relation": "supersedes", "parent_capsule_id": ["x"]},
                                   {"relation": "resolves", "parent_capsule_id": {"a": 1}},
                                   ["not", "a", "dict"]])
def test_a_malformed_chain_link_closes_nothing_and_never_raises(tmp_path, chain):
    blocked = _blocked(tmp_path)
    bad = _emit(tmp_path, action="x", verdict="executed", effect={"type": "x", "status": "dispatched"})
    rows = _rows(tmp_path)
    next(r for r in rows if r["capsule_id"] == bad["capsule_id"])["chain"] = chain
    _write(tmp_path, rows)
    assert _pending_ids(tmp_path) == [blocked["capsule_id"]]


def test_an_item_an_old_release_closed_unbound_is_listed_and_can_be_resealed(tmp_path):
    """The upgrade path: a fresh-action_id closure no longer closes; sealing again with seal_approval does."""
    blocked = _blocked(tmp_path)
    _supersede(tmp_path, blocked, verdict="denied", action_id="review_action/fresh")
    assert _pending_ids(tmp_path) == [blocked["capsule_id"]]
    cap = _seal(tmp_path, blocked).capsule
    _check(tmp_path, cap)
    assert _pending_ids(tmp_path) == []
