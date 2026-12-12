# SPDX-License-Identifier: Apache-2.0
"""The Verification-stage comment, generated from a ledger.

Issues-first contribution workflows (goose's "Moving to issues as the new PRs",
2026-07-30, is the canonical statement) end at a **Verification** stage: a human
confirms the implementation works. Their PR rules ask the contributor to
"explain how the issue's verification plan was carried out" — but an
explanation is prose, and prose is exactly the thing the reviewer can no longer
afford to take on faith. This module generates the substrate for that stage: a
markdown comment built from the ledger the agent sealed while doing the work,
so the reviewer checks records, not claims.

Fail-closed by construction: every capsule is re-verified locally
(``capsule_emit.signing.verify_store_signed`` — ``agent_action_capsule.verify_store``'s
recompute + chain checks, plus the producer Ed25519 signature check that
verifier deliberately never performs, no network) at generation time, and no
comment is produced if any capsule fails. A contributor structurally cannot
hand a reviewer a verification comment whose records don't verify.

The viewer link carries an Evidence Bundle (``evidence-bundle/v2``): the one
the caller passes (``bundle=``, for example from ``capsule-emit bundle`` with
its log proof), which must not be INVALID under strict verification, or else
the capsules as agent-action-capsule's unproven bundle, and the comment says
that link carries no log proof.

A position held as ``unsigned_capsule`` or ``entry`` is not verified evidence:
it is listed with that mark, as ``ledger view`` marks it, and no count includes
it. It is still checked with the rest, so a failing one refuses the comment and
a capsule whose parent it is keeps its parent.

Honesty rules (spec §3.2 posture): the comment reports ``attestation_mode``
exactly as each capsule carries it and makes **no anchoring claim of its own**
— if the capsules were anchored, that evidence lives in the capsules; if not,
the comment doesn't imply otherwise.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Any

from ._record_class import apart_line, held_apart, mark_of
from .permalink import (
    PermalinkError,
    build_url,
    check_capsules,
    summarize,
)
from .signing import needs_public_key

__all__ = ["VerificationCommentError", "build_verification_comment"]


class VerificationCommentError(Exception):
    """Raised when a verification comment cannot honestly be produced."""


def _short(capsule_id: str) -> str:
    if not capsule_id:
        return "?"
    return (capsule_id if isinstance(capsule_id, str) else repr(capsule_id))[:8]


def _action_name(capsule: dict) -> str:
    """``submit_order/6f3a…`` → ``submit_order`` (the adapter's action_id idiom)."""
    action_id = capsule.get("action_id") or "?"
    return action_id.split("/", 1)[0]


def _row(index: int, capsule: dict, status: str | None = None) -> str:
    disposition = capsule.get("disposition") or {}
    effect = capsule.get("effect") or {}
    return (
        f"| {index} "
        f"| `{_action_name(capsule)}` "
        f"| {capsule.get('action_type') or '?'} "
        f"| {disposition.get('verdict_class') or disposition.get('decision') or '?'} "
        f"| {effect.get('status') or '—'} "
        f"| `{_short(capsule.get('capsule_id') or '')}` |"
        + ("" if status is None else f" {status} |")
    )


def _unproven(capsules: list[dict[str, Any]], root: str | None) -> dict[str, Any]:
    """The capsules as an Evidence Bundle with no log proof, rooted at
    ``root``, closure deep enough to reach every one it cites."""
    from agent_action_capsule.bundle import BundleBuildError, build_unproven_bundle

    try:
        return build_unproven_bundle(capsules, root=root, closure_depth=len(capsules))
    except BundleBuildError as exc:
        raise VerificationCommentError(str(exc)) from exc


def _proof_note(bundle: Any, capsules: list[dict[str, Any]]) -> str:
    """What a caller's bundle proves, for the link text. Refuses an INVALID
    bundle, and one that does not carry every capsule the comment lists."""
    from agent_action_capsule.bundle import verify_bundle

    if not isinstance(bundle, dict):
        raise VerificationCommentError("the bundle is not a JSON object")
    result = verify_bundle(bundle, strict=True)
    if result.verdict == "INVALID":
        raise VerificationCommentError(
            "the bundle is INVALID under strict verification — refusing to link it "
            "(run `capsule-emit verify --bundle` for the findings)"
        )
    records = bundle.get("records") if isinstance(bundle.get("records"), list) else []
    carried = {r.get("capsule_id") for r in records if isinstance(r, dict)}
    absent = [c.get("capsule_id") for c in capsules if c.get("capsule_id") not in carried]
    if absent:
        raise VerificationCommentError(
            f"the bundle does not carry {len(absent)} of the capsules this comment lists "
            f"(first: {str(absent[0])[:16]}…) — refusing to link it"
        )
    claims = dict(result.claims)
    proven = all(
        name in claims and claims[name].status == "pass" for name in ("checkpoint", "per_record_membership")
    )
    if not proven:
        return f"this link carries no log proof ({result.verdict} under strict verification)"
    return (
        "this link carries a log proof under the log's signed checkpoint "
        f"({result.verdict} under strict verification)"
    )


def _ml_dsa_signed(capsule: dict) -> bool:
    capsule_id, envelope = capsule.get("capsule_id"), capsule.get("signature")
    return isinstance(capsule_id, str) and isinstance(envelope, str) and needs_public_key(capsule_id, envelope)


def _ml_dsa_bundle(bundle: Any) -> bool:
    """Whether a bundle's checkpoint is signed with ML-DSA, or any record it
    carries is: the viewer cannot check either."""
    import base64

    from .checkpoint_keys import is_ml_dsa_statement

    if not isinstance(bundle, dict):
        return False
    try:
        encoded = bundle["checkpoint"]["cose"]
        if is_ml_dsa_statement(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))):
            return True
    except Exception:  # noqa: BLE001 -- no readable checkpoint says nothing here
        pass
    records = bundle.get("records")
    return isinstance(records, list) and any(
        isinstance(r, dict) and isinstance(r.get("capsule"), dict) and _ml_dsa_signed(r["capsule"]) for r in records
    )


def build_verification_comment(
    capsules: list[dict[str, Any]],
    *,
    bundle: dict[str, Any] | None = None,
    issue_url: str | None = None,
    title: str = "Verification evidence",
    base_url: str | None = None,
    viewer_link: bool = True,
    ledger_name: str = "capsule-ledger",
    keys: Iterable[bytes] = (),
    classes: Sequence[str | None] | None = None,
    unreadable: Sequence[str | None] = (),
) -> str:
    """Build the Verification-stage markdown comment from verified capsules.

    Args:
        capsules: Ledger-ordered capsule dicts (e.g. from ``read_ledger``).
        bundle: The finished Evidence Bundle the viewer link carries, as it
            is (e.g. one ``capsule-emit bundle`` wrote, with its log proof).
            Without it the link carries ``capsules`` as agent-action-capsule's
            unproven bundle, and the comment says it has no log proof.
        issue_url: The Ready issue this work implements; rendered as the
            ``Implements:`` line so the evidence is issue-linked the way
            issues-first policies require.
        title: Comment heading.
        base_url: Verify-surface base URL for the viewer permalink (there
            is no default; required when ``viewer_link`` is true).
        viewer_link: Include the viewer permalink (set ``False`` for venues
            where an external viewer link is unwanted; the offline verify
            commands remain either way).
        ledger_name: Ledger filename to show in the offline verify commands.
        keys: Raw public keys that resolve ML-DSA producer signatures.
        classes: One class per capsule, ``None`` for a signed capsule, else the
            class a ledger holds it as (``unsigned_capsule`` or ``entry``).
            Without it each capsule is classed from its own signature.
        unreadable: The ids of ``entry`` positions that carry no record.

    Raises:
        VerificationCommentError: if ``capsules`` and ``unreadable`` are both
            empty, ``classes`` does not name one class per capsule, any capsule
            fails local verification, or ``bundle`` is INVALID — a comment is
            never produced from records that don't verify.
    """
    if not capsules and not unreadable:
        raise VerificationCommentError("no capsules — an empty ledger has no evidence to show")
    keys = tuple(keys)  # classing and checking both walk them
    if classes is None:
        classes = [held_apart(c, keys) for c in capsules]
    elif len(classes) != len(capsules):
        raise VerificationCommentError("classes must name one class per capsule")

    # The viewer cannot check ML-DSA yet (capsule-viewer#1066), so the link is
    # left out and the comment says why, rather than failing a default run.
    no_link_for_ml_dsa = viewer_link and (any(_ml_dsa_signed(c) for c in capsules) or _ml_dsa_bundle(bundle))
    if no_link_for_ml_dsa:
        viewer_link = False
    results = check_capsules(capsules, keys=keys) if capsules else []
    failures = [(c, r) for c, r in zip(capsules, results) if not r.ok]
    if failures:
        details = "; ".join(
            f"{_short(c.get('capsule_id') or '')}: "
            + ("; ".join(f"{f.check}: {f.detail}" for f in r.errors) or "verification failed")
            for c, r in failures
        )
        raise VerificationCommentError(
            f"{len(failures)}/{len(capsules)} capsule(s) failed verify() — "
            f"refusing to build a verification comment ({details})"
        )

    counted = [c for c, apart in zip(capsules, classes) if apart is None]
    held = Counter(apart for apart in classes if apart)
    held.update("entry" for _ in unreadable)
    attestation_modes = sorted(
        {(c.get("assurance") or {}).get("attestation_mode") or "unstated" for c in counted}
    )

    lines: list[str] = [f"## {title}", ""]
    if issue_url:
        lines += [f"Implements: {issue_url}", ""]
    lines.append(summarize(counted) if counted else "No verified evidence.")
    if held:
        lines += ["", apart_line(held)]
    lines += [
        "",
        "| # | action | type | verdict | effect | capsule_id |" + (" status |" if held else ""),
        "|---|--------|------|---------|--------|------------|" + ("--------|" if held else ""),
    ]
    for i, (capsule, apart) in enumerate(zip(capsules, classes), start=1):
        status = None
        if held:
            status = f"checks_ok  {mark_of(apart)}" if apart else "—"
        lines.append(_row(i, capsule, status))
    lines += [
        f"| {i} | `?` | ? | ? | — | `{_short(capsule_id or '')}` | {mark_of('entry')} |"
        for i, capsule_id in enumerate(unreadable, start=len(capsules) + 1)
    ]
    if attestation_modes:
        lines += [
            "",
            f"Attestation mode: {', '.join(attestation_modes)} — as carried by each capsule; "
            "this comment adds no claims of its own.",
        ]
    lines += [
        "",
        "Verify offline (no network, no trust in this comment):",
        "",
        "```bash",
        f"agent-action-capsule verify --store {ledger_name}",
        f"capsule-emit verify --store {ledger_name}",
        "```",
    ]
    if no_link_for_ml_dsa:
        lines += ["", "No viewer link: the verify viewer cannot check ML-DSA signatures yet."]
    if viewer_link:
        if not base_url:
            raise VerificationCommentError(
                "a viewer link needs the verify surface's base URL (--base-url, or base_url=); "
                "there is no default -- or pass viewer_link=False"
            )
        linked = note = None
        if bundle is not None:
            linked, note = bundle, _proof_note(bundle, counted)
            if not counted:  # the bundle's verdict says nothing about what is listed
                note = "this link carries no verified evidence"
        else:
            # A held-apart record with no string id cannot be carried.
            carried = [c for c in capsules if isinstance(c.get("capsule_id"), str)]
            if carried:
                roots = [c for c in counted if isinstance(c.get("capsule_id"), str)] or carried
                linked, note = _unproven(carried, roots[-1]["capsule_id"]), "this link carries no log proof"
                held_carried = sum(
                    1 for c, apart in zip(capsules, classes) if apart and isinstance(c.get("capsule_id"), str)
                )
                if not counted:
                    note += " and no verified evidence"
                elif held_carried:
                    note += f"; {held_carried} record(s) in it are not verified evidence"
        if linked is not None:
            try:
                url = build_url(linked, base_url=base_url)
            except PermalinkError as exc:  # e.g. a ledger too large for an inline permalink
                raise VerificationCommentError(str(exc)) from exc
            lines += ["", f"[Open the Evidence Bundle in the verify viewer]({url}): {note}."]
    lines += [
        "",
        "<sub>Generated by `capsule-emit evidence`; every capsule re-verified "
        "locally at generation time (fail-closed).</sub>",
        "",
    ]
    return "\n".join(lines)
