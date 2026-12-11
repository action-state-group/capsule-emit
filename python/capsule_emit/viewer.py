# SPDX-License-Identifier: Apache-2.0
"""Capsule-native ledger viewer — zero engine imports.

Ports the display semantics from the hermes demo's viewer_transform.py
as pure capsule-dict functions.  Works directly on JSONL ledger records.

The terminal table ``capsule-emit ledger view`` draws. The HTML page
(``render_html`` and ``ledger view --html``) moved to capsule-viewer, as
``python -m capsule_viewer.ledger``.

Public API
----------
render_table(capsules, *, verify_results=None, out=None, path="") -> None
"""
from __future__ import annotations

import sys
from typing import Any

from agent_action_capsule.contracts import derive_effect_mode

from ._record_class import Listed, apart_summary, mark_of

__all__ = ["render_table"]

# ---------------------------------------------------------------------------
# Vocabulary bridges
# ---------------------------------------------------------------------------

_EFFECT_MODE: dict[str, str] = {
    "effect_applied": "confirmed",
    "effect_dispatched": "dispatched_unconfirmed",
    "not_applicable": "not_applicable",
}

_STATUS: dict[str, str] = {
    "confirmed": "applied",
    # Sent, with no confirmation: the verifier's word for it, never "applied".
    "dispatched": "dispatched_unconfirmed",
    "planned": "pending",
    "failed": "rejected",
}

# ---------------------------------------------------------------------------
# Category + actor — capsule-native
# ---------------------------------------------------------------------------


def _category(effect_type: str, chain_relation: str | None, disp_decision: str) -> str:
    if effect_type == "memory_write" and chain_relation is None:
        return "rule_change"
    if chain_relation == "memory_delta":
        return "acknowledge_info_only"
    return "apply_candidate"


def _actor(
    cap: dict,
    effect_status: str | None,
    disp_decision: str,
    chain_relation: str | None,
    chain_parent: str | None,
) -> str:
    short = (chain_parent or "")[:8]
    if chain_parent is None and (cap.get("effect") or {}).get("type") == "memory_write":
        return f"{cap.get('operator', 'operator')} (authority-grant)"
    if effect_status == "planned" and disp_decision == "denied":
        return f"agent [↑ grant:{short}] — REFUSED (over-authority)"
    if chain_relation == "acted_under_authority":
        return f"agent [↑ grant:{short}]"
    if chain_relation == "confirms":
        # The link says which dispatch this follows; only the record's own
        # effect says whether it confirms it.
        confirmed = " (confirmed)" if effect_status == "confirmed" else ""
        return f"agent [↑ dispatched:{short}]{confirmed}"
    if chain_relation == "memory_delta":
        return "agent (memory-delta)"
    return cap.get("developer", "agent")


def _id_text(value: object) -> object:
    """An id as text a table can cut: a ledger line may hold anything there."""
    return value if value is None or isinstance(value, str) else repr(value)


def _row(cap: dict, verify_ok: bool | None = None) -> dict:
    """Flatten a capsule dict into display fields."""
    effect_d: dict = cap.get("effect") or {}
    disp_d: dict = cap.get("disposition") or {}
    chain_d: dict = cap.get("chain") or {}

    effect_status = effect_d.get("status")
    # "confirmed" with no response digest is not confirmed, as the verifier reads
    # it, and neither is a status that merely spells the label "applied".
    if effect_status in ("confirmed", "applied") and derive_effect_mode(effect_d) != "confirmed":
        effect_status = "dispatched"
    effect_type = effect_d.get("type", "")
    disp_decision = disp_d.get("decision", "")
    verdict = disp_d.get("verdict_class", "") or disp_d.get("decision", "")
    chain_relation = chain_d.get("relation")
    chain_parent = _id_text(chain_d.get("parent_capsule_id"))

    category = _category(effect_type or "unknown", chain_relation, disp_decision)
    actor = _actor(cap, effect_status, disp_decision, chain_relation, chain_parent)

    status_display = _STATUS.get(effect_status or "", effect_status or "")
    if disp_decision == "denied":
        status_display = "rejected"

    is_refusal = disp_decision == "denied" or verdict in ("blocked", "denied")

    action_id = cap.get("action_id", "?")
    action = action_id.split("/")[0] if "/" in action_id else action_id

    chain_label = ""
    if chain_parent:
        short_parent = chain_parent[:8]
        chain_label = f"{chain_relation}→{short_parent}…" if chain_relation else f"→{short_parent}…"

    gate_checks = []
    ca = (cap.get("model_attestation") or {}).get("compute_attestation") or {}
    if ca.get("gate_checks"):
        gate_checks = ca["gate_checks"]

    return {
        "capsule_id": _id_text(cap.get("capsule_id", "?")) or "?",
        "action": action,
        "action_id": action_id,
        "actor": actor,
        "category": category,
        "effect_type": effect_type,
        "effect_status": status_display,
        "verdict": verdict,
        "is_refusal": is_refusal,
        "chain_label": chain_label,
        "chain_parent": chain_parent or "",
        "chain_relation": chain_relation or "",
        "ts": cap.get("ts", cap.get("timestamp", "")),
        "operator": cap.get("operator", ""),
        "developer": cap.get("developer", ""),
        "gate_checks": gate_checks,
        "verify_ok": verify_ok,
    }


def _verify_map(capsules: list[dict], verify_results: list | None) -> dict[str, bool | None]:
    """Build capsule_id → verify_ok mapping from an ordered verify_results list."""
    vmap: dict[str, bool | None] = {}
    if not verify_results:
        return vmap
    for i, vr in enumerate(verify_results):
        cid = ""
        if hasattr(vr, "capsule_id") and vr.capsule_id:
            cid = vr.capsule_id
        elif hasattr(vr, "capsule") and vr.capsule:
            cid = (vr.capsule or {}).get("capsule_id", "")
        if not cid and i < len(capsules):
            cid = capsules[i].get("capsule_id", "")
        if cid:
            vmap[cid] = bool(vr.ok)
    return vmap


# ---------------------------------------------------------------------------
# CLI table renderer
# ---------------------------------------------------------------------------

_COL_ID = 14
_COL_ACTOR = 42
_COL_VERDICT = 12
_COL_EFFECT = 20


def _failure(result: Any) -> str:
    """Why a record failed, in the words that follow its ✗."""
    codes = {f.code for f in getattr(result, "findings", ())}
    return "changed after sealing" if "capsule_id_mismatch" in codes else "failed verification"


def render_table(
    capsules: list[dict],
    *,
    verify_results: list | None = None,
    out: Any = None,
    path: str = "",
    found: list[Listed] | None = None,
) -> None:
    """Render enhanced L1 table: actor lineage labels, refusal flags, verify
    status. With ``found`` (``ledger view`` passes it) the records, their check
    results and their classes come from it, and ``capsules`` is not read."""
    if out is None:
        out = sys.stdout

    label = path or "<ledger>"
    held = None
    if found is not None:
        records = [position for position in found if position.record is not None]
        capsules = [position.record for position in records]
        classes = [position.apart for position in records]
        held = apart_summary(found)
        counted = sum(1 for position in found if position.apart is None)
    else:
        classes = [None] * len(capsules)
        counted = len(capsules)

    if not capsules:
        if held:
            print(held, file=out)
        print(f"ledger: {label} — empty or not found", file=out)
        return

    if found is not None:
        # By position: two records may carry one capsule_id and differ in result.
        rows = [_row(position.record, position.ok) for position in records]
        for row, position in zip(rows, records):
            if not position.ok:
                row["failure"] = _failure(position.result)
    else:
        vmap = _verify_map(capsules, verify_results)
        rows = [_row(cap, vmap.get(cap.get("capsule_id", ""))) for cap in capsules]

    print(f"\ncapsule ledger: {label}  ({counted} record(s))", file=out)
    if held:
        print(held, file=out)
    print(file=out)

    effects = [":".join(part for part in (row["effect_type"], row["effect_status"]) if part) for row in rows]
    # Wide enough for every effect: a cut status could hide "unconfirmed".
    col_effect = max([_COL_EFFECT, *map(len, effects)])

    header = (
        f"  {'capsule_id':<{_COL_ID}}  "
        f"{'actor':<{_COL_ACTOR}}  "
        f"{'verdict':<{_COL_VERDICT}}  "
        f"{'effect':<{col_effect}}  "
        f"chain  "
        f"  verify"
    )
    sep = "-" * len(header)
    print(header, file=out)
    print(sep, file=out)

    for row, apart, effect_str in zip(rows, classes, effects):
        cid = row["capsule_id"][:_COL_ID]
        actor = row["actor"][:_COL_ACTOR]
        verdict = row["verdict"][:_COL_VERDICT]
        chain = row["chain_label"]
        vok = row["verify_ok"]
        v_str = "✓" if vok is True else ("✗" if vok is False else "—")
        if vok is False:
            v_str = f"✗ {row.get('failure', 'failed verification')}"
        if apart:
            v_str = f"{'checks_ok' if vok is True else v_str}  {mark_of(apart)}"
        marker = "⊛" if row["is_refusal"] else " "
        print(
            f"{marker} {cid:<{_COL_ID}}  "
            f"{actor:<{_COL_ACTOR}}  "
            f"{verdict:<{_COL_VERDICT}}  "
            f"{effect_str:<{col_effect}}  "
            f"{chain:<10}  "
            f"{v_str}",
            file=out,
        )
    print(file=out)
