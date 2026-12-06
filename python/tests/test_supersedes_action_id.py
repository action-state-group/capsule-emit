# SPDX-License-Identifier: Apache-2.0
"""``emit_capsule(action_id=...)`` and the goose demo's escalation chain.

agent-action-capsule's deferral binding rule (spec -06, human-in-the-loop
section; agent-action-capsule#660) requires a capsule that supersedes a
blocked (or other open or expired) parent to carry the parent's full
``action_id``. Without a way to carry it, every such capsule got a fresh
``<action>/<uuid4>`` and failed Class 1 check 6 on agent-action-capsule main
(capsule-emit#602).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from capsule_emit.adapters.mcp import MCPCapsuleEmitter
from capsule_emit.core import _emit_capsule
from capsule_emit.signing import verify_store_signed

#: verdict classes that leave an item open (spec -06, open-items predicate)
_OPEN = {"deferred", "needs_decision", "hitl_dispatched", "escalated", "blocked"}


def _emitter(tmp_path: Path) -> MCPCapsuleEmitter:
    return MCPCapsuleEmitter(
        operator="acme-co",
        developer="goose-agent@v1",
        ledger=tmp_path / "ledger",
        anchor=False,
    )


def test_action_id_default_is_fresh(tmp_path):
    e = _emitter(tmp_path)
    a = e.emit_capsule("write_po", {"n": 1}, {"ok": True})
    b = e.emit_capsule("write_po", {"n": 1}, {"ok": True})
    assert a.capsule["action_id"].startswith("write_po/")
    assert b.capsule["action_id"].startswith("write_po/")
    assert a.capsule["action_id"] != b.capsule["action_id"]


def test_action_id_explicit_is_carried_verbatim(tmp_path):
    e = _emitter(tmp_path)
    r = e.emit_capsule("write_po", {"n": 1}, {"ok": True}, action_id="write_po/fixed-id")
    assert r.capsule["action_id"] == "write_po/fixed-id"


def test_core_emit_carries_action_id(tmp_path):
    r = _emit_capsule(
        action="write_po",
        operator="o",
        developer="d",
        anchor=False,
        ledger=tmp_path / "ledger.jsonl",
        action_id="write_po/from-core",
    )
    assert r.capsule["action_id"] == "write_po/from-core"


def _blocked_then_escalated(tmp_path: Path, *, carry_action_id: bool):
    """The goose demo's step 3 and 4: a blocked decision, superseded by an escalation."""
    e = _emitter(tmp_path)
    blocked = e.emit_capsule(
        "approve_large_order",
        {"po": "PO-1"},
        {"reason": "over the ceiling"},
        verdict="blocked",
        effect={"type": "approve_large_order", "status": "planned"},
        action_type="decide",
        human_disposed=True,
        approver="human",
        decision="reject",
        relation=None,
    )
    escalated = e.emit_capsule(
        "approve_large_order",
        {"po": "PO-1"},
        {"escalated_to": "manager"},
        verdict="escalated",
        action_type="fyi",
        prior_capsule_id=blocked.capsule_id,
        relation="supersedes",
        action_id=blocked.capsule["action_id"] if carry_action_id else None,
    )
    return blocked, escalated


def test_escalation_binds_to_the_blocked_order_and_stays_open(tmp_path):
    blocked, escalated = _blocked_then_escalated(tmp_path, carry_action_id=True)

    # Same action, chained as a supersedes over the blocked capsule.
    assert escalated.capsule["action_id"] == blocked.capsule["action_id"]
    assert escalated.capsule["chain"]["parent_capsule_id"] == blocked.capsule_id
    assert escalated.capsule["chain"]["relation"] == "supersedes"
    # The blocked order is superseded, and the escalation is itself an open
    # item (the order is still open, now with the manager), with no Effect
    # Record of its own.
    assert blocked.capsule["disposition"]["verdict_class"] in _OPEN
    assert escalated.capsule["disposition"]["verdict_class"] == "escalated"
    assert "effect" not in escalated.capsule

    # The store verifies under whichever agent-action-capsule is installed
    # (the rule is enforced from the release that carries #660).
    results = verify_store_signed([blocked.capsule, escalated.capsule])
    assert all(r.ok for r in results), [f.detail for r in results for f in r.findings]


def test_escalation_with_a_fresh_action_id_is_not_bound(tmp_path):
    """Without the argument the escalation is a different action: where the
    installed verifier enforces the rule it fails check 6."""
    blocked, escalated = _blocked_then_escalated(tmp_path, carry_action_id=False)
    assert escalated.capsule["action_id"] != blocked.capsule["action_id"]
    results = verify_store_signed([blocked.capsule, escalated.capsule])
    details = " ".join(f.detail for r in results for f in r.findings)
    if "deferral binding" not in details and all(r.ok for r in results):
        pytest.skip("the installed agent-action-capsule predates the deferral binding rule")
    assert not results[1].ok
    assert "deferral binding" in details
