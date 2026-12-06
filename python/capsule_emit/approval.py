# SPDX-License-Identifier: Apache-2.0
"""Approval record pattern — seal a human-approval capsule chained to a blocked one.

Two public helpers:

``seal_approval(blocked_capsule_id, approver_id, decision, action_digest, *, ledger, anchor)``
    Seals a capsule carrying:

    - ``compute_attestation.human_disposed = True``
    - ``compute_attestation.approver_id`` — string identity (e.g. ``"alice@org.example"``)
    - ``compute_attestation.action_digest`` — same digest that was in the blocked capsule
    - ``disposition.decision`` — ``"approve"`` | ``"deny"``
    - ``disposition.verdict_class`` — ``"executed"`` if approved, ``"denied"`` if denied
    - ``chain.parent_capsule_id`` — the blocked capsule's ID
    - ``action_id`` — the blocked capsule's full ``action_id`` (a blocked,
      deferred, escalated or expired parent binds its closure to its action;
      agent-action-capsule spec -06 section 5.4.4)
    - ``effect`` (approve only) — the ``type`` and ``request_digest`` (when it
      has one) of the farthest Effect Record up the blocked capsule's
      ``supersedes`` path; a denial carries no effect
    - ``chain.relation`` — ``"supersedes"`` (the registered terminal relation:
      an approval or a denial closes the blocked capsule's open state; every
      path through ``seal_approval`` does, so none uses ``"confirms"``)

``list_pending(ledger_path)``
    Returns every capsule in the ledger in an open-item verdict class
    (``blocked``, ``escalated``, ...) or with ``effect.status == "planned"``
    and for which no downstream capsule closes it: a ``"supersedes"`` that
    meets the deferral binding rule, or the deployed legacy alias
    ``"resolves"`` (see :data:`LEGACY_RESOLVES`).

    Fail-closed: absence of a chained approval capsule means the action is still
    pending.  Nothing is ever marked resolved unless an explicit resolving
    chain entry is found.

No engine imports.  This is pure format + ledger pattern — ``seal_approval``'s
``resume_ok``/``resume_reason`` params are a plain data seam a caller feeds
from its own engine (e.g. ``capsule_emit.holds.HoldEngine.hold_status()``),
not an import of one. This is what lets a resume-time approval re-check the
cumulative state a hold may be gating: an approval for a blocked action is
authentication (a human said yes), not by itself proof that dispatching now
is still within budget — the caller is responsible for asking.
"""
from __future__ import annotations

import os
from typing import Any

from .canonicalization import compute_capsule_id
from .core import EmitResult, _emit_capsule
from .ledger import read_ledger

__all__ = ["seal_approval", "list_pending", "RESOLVING_RELATIONS", "LEGACY_RESOLVES"]

#: The registered relation a resolution writes: a terminal transition over
#: the blocked capsule (agent-action-capsule REGISTRY.md section 6).
SUPERSEDES = "supersedes"

#: Deployed legacy alias. Releases before this one wrote ``"resolves"`` on
#: approval capsules; it is not a registered relation value. Records already
#: written with it are read as ``"supersedes"`` (they still close a pending
#: item); nothing writes it any more.
LEGACY_RESOLVES = "resolves"

#: Relations that close a blocked capsule's pending state.
RESOLVING_RELATIONS = frozenset({SUPERSEDES, LEGACY_RESOLVES})

#: The open-item verdict classes (agent-action-capsule spec -06 section 5.4.4,
#: the open-items predicate). A capsule in one of them is pending until a valid
#: closing capsule supersedes it.
_OPEN_ITEM_CLASSES = frozenset({"deferred", "needs_decision", "hitl_dispatched", "escalated", "blocked"})

#: Parent classes whose ``supersedes`` child is bound to the parent's action
#: (the deferral binding rule, section 5.4.4): the open-item classes plus
#: ``expired``. A parent with no verdict class (a ``hold.reserve``) is not bound.
_BOUND_PARENT_CLASSES = _OPEN_ITEM_CLASSES | {"expired"}


def _verdict_class(capsule: dict[str, Any]) -> str | None:
    disposition = capsule.get("disposition")
    value = disposition.get("verdict_class") if isinstance(disposition, dict) else None
    return value if isinstance(value, str) else None


def _recomputes(item: Any) -> bool:
    """Whether ``item`` is a format-4 record whose recomputed id equals its carried one."""
    if not isinstance(item, dict) or item.get("format_version") != "4":
        return False
    try:
        return compute_capsule_id(dict(item)) == item.get("capsule_id")
    except Exception:  # noqa: BLE001 -- an uncomputable record is not a resolvable one
        return False


class _Store:
    """A ledger's records, indexed by carried ``capsule_id`` and resolved by recomputing.

    A carried ``capsule_id`` alone never selects a record: a row whose contents
    changed under the same id, or that cannot be recomputed, is skipped and a
    later valid copy is used, as the verifier does (agent-action-capsule
    ``verify._store_capsule``). Each id is recomputed at most once per store.
    """

    def __init__(self, capsules: list[dict[str, Any]]) -> None:
        self._by_id: dict[str, list[dict[str, Any]]] = {}
        for item in capsules:
            if isinstance(item, dict) and isinstance(item.get("capsule_id"), str):
                self._by_id.setdefault(item["capsule_id"], []).append(item)
        self._resolved: dict[str, dict[str, Any] | None] = {}

    def resolve(self, capsule_id: str) -> dict[str, Any] | None:
        """The first record that recomputes to ``capsule_id``, or ``None``."""
        if capsule_id not in self._resolved:
            self._resolved[capsule_id] = next(
                (c for c in self._by_id.get(capsule_id, ()) if _recomputes(c)), None,
            )
        return self._resolved[capsule_id]


def _effect_anchor(
    parent: dict[str, Any], store: _Store,
) -> tuple[dict[str, Any] | None, bool]:
    """The Effect Record farthest up the bound path from ``parent``, and whether
    the walk reached the end of that path.

    The bound path starts at the parent and follows ``supersedes`` links upward
    while each record on it is in a bound parent class; the anchor is the last
    Effect Record met (the first commitment made in the chain). The walk is
    incomplete when an earlier record is absent or does not recompute. Mirrors
    agent-action-capsule ``verify._effect_anchor``.
    """
    seen: set[str] = set()
    anchor: dict[str, Any] | None = None
    node = parent
    while _verdict_class(node) in _BOUND_PARENT_CLASSES:
        effect = node.get("effect")
        if isinstance(effect, dict):
            anchor = effect
        chain = node.get("chain")
        if not isinstance(chain, dict) or chain.get("relation") != SUPERSEDES:
            break
        up = chain.get("parent_capsule_id")
        if not isinstance(up, str) or up in seen:
            break
        seen.add(up)
        upper = store.resolve(up)
        if upper is None:
            return anchor, False
        node = upper
    return anchor, True


def _binding_holds(
    child: dict[str, Any], parent: dict[str, Any], store: _Store,
) -> bool:
    """Whether a ``supersedes`` ``child`` over the resolved ``parent`` meets the
    deferral binding rule (agent-action-capsule spec -06 section 5.4.4, check 6).

    The child must carry the parent's ``action_id``; and when it is ``executed``
    or carries an Effect Record, its ``effect.type`` and ``effect.request_digest``
    (when the anchor has one) must equal the anchor's. An anchor that cannot be
    determined because an ancestor does not resolve fails closed.
    """
    if _verdict_class(parent) not in _BOUND_PARENT_CLASSES:
        return True
    parent_action = parent.get("action_id")
    if isinstance(parent_action, str) and child.get("action_id") != parent_action:
        return False
    effect = child.get("effect")
    child_effect = effect if isinstance(effect, dict) else None
    if _verdict_class(child) != "executed" and child_effect is None:
        return True
    anchor, complete = _effect_anchor(parent, store)
    if not complete:
        return False
    if anchor is None:
        return True
    child_effect = child_effect or {}
    anchor_type = anchor.get("type")
    if isinstance(anchor_type, str) and child_effect.get("type") != anchor_type:
        return False
    anchor_request = anchor.get("request_digest")
    if isinstance(anchor_request, str) and child_effect.get("request_digest") != anchor_request:
        return False
    return True


def seal_approval(
    blocked_capsule_id: str,
    approver_id: str,
    decision: str,
    action_digest: str,
    *,
    ledger: str | os.PathLike,
    anchor: bool = False,
    action: str = "review_action",
    operator: str = "",
    developer: str = "",
    effect_type: str | None = None,
    resume_ok: bool | None = None,
    resume_reason: str | None = None,
) -> EmitResult:
    """Seal a human-approval capsule chained to a blocked capsule.

    Args:
        blocked_capsule_id: The ``capsule_id`` of the blocked capsule being resolved.
        approver_id: String identity of the approver (e.g. ``"alice@org.example"``).
            No identity validation is performed here — this is a string label only.
        decision: ``"approve"`` (allow the action) or ``"deny"`` (reject it).
        action_digest: The digest of the action payload from the blocked capsule.
            Used to bind the approval to the exact action that was blocked.
        ledger: Path to the JSONL ledger file to append the approval capsule to.
        anchor: Whether to fire-and-forget anchor the capsule (default ``False``
            for offline/demo use — pass ``True`` in production).
        action: Stable action name for the approval capsule (default
            ``"review_action"``).
        operator: Tenant/org identifier.
        developer: Agent name + version.
        effect_type: Effect type for an approval with no Effect Record up the
            blocked capsule's path.  Defaults to *action*.  When one exists the
            closure must carry its type, so a different value raises.
        resume_ok: When an action that was blocked pending approval had a
            budget hold reserved for it, the caller re-checks the hold's
            *current* status (e.g. ``HoldEngine.hold_status()``) and reports
            the outcome here — ``True`` when no hold applies, or the hold is
            still active; ``False`` when it is not (expired, released, or
            otherwise no longer valid). ``resume_ok=False`` overrides
            ``decision="approve"`` to ``"deny"``: a late approval against a
            hold that is no longer active is authentication, not
            authorization — a hold's own exposure may have already been
            released and re-consumed elsewhere by the time this approval
            arrives, so dispatching on the strength of a stale decision
            would exceed the budget with every *integrity* check still
            passing. The correct path forward is a fresh evaluation (e.g.
            ``HoldEngine.evaluate_and_reserve()``), not resuming this one.
            Never overrides ``decision="deny"`` — a human denial is never
            silently reinterpreted as approval.

            Default is ``None``, meaning "no hold applies" -- resolved by
            looking ``blocked_capsule_id`` up in *ledger* and checking
            whether it is itself a ``hold.reserve`` record. When it is not
            (an ordinary blocked action with no hold in play), ``None``
            behaves as ``True``. When it IS a hold reserve, leaving
            ``resume_ok`` unset is refused loudly (:class:`ValueError`)
            instead of silently approving -- the old ``True`` default let a
            caller that forgot to wire the resume-time recheck silently
            dispatch over budget with every integrity check still passing.
        resume_reason: Human-readable reason for a ``resume_ok=False``
            override, recorded in ``compute_attestation.resume_check`` for
            the audit trail (e.g. the hold's own status string).

    Returns:
        :class:`~capsule_emit.core.EmitResult` with the sealed approval capsule.

    Raises:
        ValueError: When *decision* is not ``"approve"`` or ``"deny"``; when
            no record in *ledger* recomputes to *blocked_capsule_id*; when an
            approval's ``supersedes`` path reaches a capsule that is missing or
            does not recompute; when *effect_type* disagrees with the effect
            type to carry; or when ``resume_ok`` is left ``None`` for a blocked
            capsule that is itself a hold reserve. Nothing is written in any of
            these cases.
    """
    if decision not in ("approve", "deny"):
        raise ValueError(
            f"decision must be 'approve' or 'deny', got {decision!r}"
        )

    store = _Store(read_ledger(ledger))
    # The parent is the record that recomputes to the id, never a carried id alone
    # (spec -06 section 5.4.4); without it nothing is sealed and the item stays pending.
    blocked_record = store.resolve(blocked_capsule_id)
    if blocked_record is None:
        raise ValueError(
            f"blocked capsule {blocked_capsule_id[:16]}… is not in the ledger, or no record in it "
            "recomputes to that capsule_id; nothing is sealed"
        )

    if resume_ok is None:
        chains_from_reserve = (blocked_record.get("action_id") or "").startswith("hold.reserve/")
        if chains_from_reserve:
            raise ValueError(
                f"resume_ok must be explicitly True or False -- blocked capsule "
                f"{blocked_capsule_id[:16]}… is a hold reserve, so resuming it requires the caller's own "
                "resume-time recheck (e.g. HoldEngine.hold_status()); forgetting to wire it in must be loud, "
                "not a silent approve"
            )
        resume_ok = True  # no hold applies

    if decision == "approve" and not resume_ok:
        decision = "deny"

    verdict = "executed" if decision == "approve" else "denied"
    _effect_type = effect_type or action

    # Deferral binding rule (spec -06 section 5.4.4): a supersedes over a blocked,
    # deferred, escalated or expired parent carries the parent's full action_id, and
    # an executed closure carries the effect type and request_digest of the farthest
    # Effect Record on the bound path. A parent with no verdict class (a hold
    # reserve) is not bound and keeps a fresh action id.
    bound = _verdict_class(blocked_record) in _BOUND_PARENT_CLASSES
    parent_action_id = blocked_record.get("action_id")
    action_id = parent_action_id if bound and isinstance(parent_action_id, str) else None

    # Denied verdicts are in NEVER_DISPATCH_VERDICT_CLASSES (§5.4.2) — the spec
    # forbids pairing them with effect.status "dispatched" / "confirmed" / etc.
    # A denial means the action never runs, so there is no effect to record.
    # Approved resolutions carry status="dispatched" (the action is now cleared to run).
    _effect: dict[str, Any] | None = None
    if decision == "approve":
        _effect = {"type": _effect_type, "status": "dispatched"}
        if bound:
            effect_anchor, complete = _effect_anchor(blocked_record, store)
            if not complete:
                raise ValueError(
                    f"cannot seal an approval over {blocked_capsule_id[:16]}…: an earlier capsule on its "
                    "supersedes path is missing from the ledger or does not recompute, so the effect to "
                    "carry cannot be determined; nothing is sealed"
                )
            if effect_anchor is not None:
                anchor_type = effect_anchor.get("type")
                if isinstance(anchor_type, str):
                    if effect_type is not None and effect_type != anchor_type:
                        raise ValueError(
                            f"effect_type={effect_type!r} disagrees with {anchor_type!r}, the first Effect "
                            "Record up the supersedes path; a closure must carry the anchor's type"
                        )
                    _effect["type"] = anchor_type
                anchor_request = effect_anchor.get("request_digest")
                if isinstance(anchor_request, str):
                    _effect["request_digest"] = anchor_request

    extra_compute: dict[str, Any] = {
        "human_disposed": True,
        "approver_id": approver_id,
        "action_digest": action_digest,
    }
    if not resume_ok:
        extra_compute["resume_check"] = {"ok": False, "reason": resume_reason}

    return _emit_capsule(
        action=action,
        operator=operator,
        developer=developer,
        # Human disposition — requires approver="human" per capsule-emit invariant
        human_disposed=True,
        approver="human",
        decision=decision,
        verdict=verdict,
        # Chain: closes the blocked capsule's open state (approve and deny alike)
        confirms=blocked_capsule_id,
        relation=SUPERSEDES,
        # Effect (only for approvals; denied actions have no dispatched effect)
        effect=_effect,
        action_id=action_id,
        # Ledger + anchor
        ledger=ledger,
        anchor=anchor,
        # Approval record fields in compute_attestation
        extra_compute=extra_compute,
    )


def list_pending(ledger_path: str | os.PathLike) -> list[dict[str, Any]]:
    """Return all capsules that are blocked with no resolution chained to them.

    A capsule is *pending* when:

    1. Its ``disposition.verdict_class`` is an open-item class (``blocked``,
       ``escalated``, ``deferred``, ``needs_decision``, ``hitl_dispatched``) OR
       its ``effect.status == "planned"``
    2. No other capsule in the same ledger closes it: one with
       ``chain.relation == "supersedes"`` and ``chain.parent_capsule_id ==
       <this capsule's capsule_id>`` that meets the deferral binding rule
       (agent-action-capsule spec -06 section 5.4.4: it carries the parent's
       ``action_id``, and an executed closure carries the effect type and
       ``request_digest`` of the farthest Effect Record up the ``supersedes``
       path), with the parent and each ancestor resolved by recomputed
       ``capsule_id``; or one with the legacy ``"resolves"`` older releases
       wrote, which no binding applies to. A parent with no verdict class (a
       ``hold.reserve``) is closed by either, unbound.

    Fail-closed semantics: if the resolution capsule is absent (e.g. the
    process crashed before :func:`seal_approval` ran), the blocked capsule
    remains in the pending list on every subsequent call.  A blocked capsule
    is only removed from pending once an explicit resolving chain entry is
    present in the same ledger.

    Args:
        ledger_path: Path to the JSONL ledger file.  Returns ``[]`` when the
            file does not exist or is empty.

    Returns:
        List of capsule dicts that are blocked and unresolved, in ledger order.
    """
    capsules = read_ledger(ledger_path)
    if not capsules:
        return []
    store = _Store(capsules)

    # Collect the capsule_ids that have been validly closed. A "supersedes" closes
    # its parent only when the parent resolves by recomputed capsule_id and the
    # deferral binding rule holds (spec -06 section 5.4.4); one that fails does
    # not count. The legacy "resolves" alias is not a registered relation, so no
    # binding applies and it keeps closing the carried parent id.
    resolved_ids: set[str] = set()
    for cap in capsules:
        chain = cap.get("chain")
        if not isinstance(chain, dict):
            continue
        relation = chain.get("relation")
        parent_id = chain.get("parent_capsule_id")
        # A malformed link (a non-string parent id) closes nothing and never raises.
        if not isinstance(parent_id, str) or not parent_id or relation not in RESOLVING_RELATIONS:
            continue
        if relation == LEGACY_RESOLVES:
            resolved_ids.add(parent_id)
            continue
        # The closure itself must be the record its id says (a changed row fails
        # check 2 and closes nothing), and its parent must resolve.
        parent = store.resolve(parent_id)
        if parent is not None and _recomputes(cap) and _binding_holds(cap, parent, store):
            resolved_ids.add(parent_id)

    # Find all open-item or planned capsules that have not been closed
    pending: list[dict[str, Any]] = []
    for cap in capsules:
        eff = cap.get("effect") or {}
        is_open = (
            _verdict_class(cap) in _OPEN_ITEM_CLASSES
            or eff.get("status") == "planned"
        )
        if not is_open:
            continue
        cid = cap.get("capsule_id", "")
        if cid not in resolved_ids:
            pending.append(cap)

    return pending
