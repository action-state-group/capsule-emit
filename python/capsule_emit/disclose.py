# SPDX-License-Identifier: Apache-2.0
"""``disclose()`` — the deliberate, recorded act of handing bundle + content
to an audience.

``disclose`` is ``record_proof`` (``capsule_emit.record_proof``) plus:
selected payload content (the existing single-capsule Disclosure Envelope,
``capsule_emit.disclosure.build_disclosure_envelope``, applied per record), a
**completeness statement** so a partial disclosure can never read as a full
one (the equivocation-honesty rule), an **audience-suppression profile**
(fields the caller explicitly withholds for this audience, recorded rather
than silently dropped), and its own **self-sealing disclosure record** —
signed with the same producer ``Signer`` ``seal()`` uses
(``capsule_emit.signing``), and appended to the SAME ledger as a new
``kind`` (``capsule_emit.ledger.DISCLOSURE_RECORD_KIND``) — so it becomes an
MMR leaf like any other entry: the act of showing evidence is itself
evidence ("disclosures are receipts too").

``bundle`` stays the always-safe verb (digests only); this module is its
conscious sibling — reached only when content is about to cross a boundary
to another party. Reading your own ledger (``ledger show``, ``status``)
mints no receipt; only a call into this module does.

**Record selection** — the positional ``<id|range>``, two neutral forms
(``verify_disclosure``/CLI ``disclose`` parse the same syntax):

- a single ``capsule_id`` (full, or an unambiguous >=8-char prefix) — always
  ``"contiguous"`` completeness (a range of one).
- ``id1..id2`` — a CONTIGUOUS range, inclusive, in ledger order — the honest
  ``"contiguous"`` completeness mode: nothing between the endpoints is
  omitted.
- ``id1,id2,...`` — an explicit, arbitrary list — always ``"producer-selected"``
  completeness, regardless of whether the ids happen to be contiguous,
  because the caller chose to enumerate rather than bound a range.

Both are brownfield-runnable, neutral primitives ("a
brownfield user without our compiler can produce every disclosure our
compiler can"). ``--claim``-driven selection (resolving a rollup's evidence
rule to exactly the records it cites) is plugin sugar layered OVER this
primitive, not part of it — out of scope here by the same boundary test.

**Payload completeness** (``payloads="all"|"selected"``): ``"all"`` requires
a supplied payload for every ``capsule_emit.disclosure.DISCLOSURE_ELIGIBLE_FIELDS``
member that has a committed digest on every selected record, UNLESS that
field is explicitly named in ``suppress`` — :func:`disclose` refuses
(raises :class:`DiscloseError`) rather than silently ship a disclosure that
claims completeness while quietly withholding a field. ``"selected"``
discloses exactly the payloads supplied, nothing implied either way. With a
``store``, "supplied" means ``reveal`` plus every original the store holds for
the selection: passing a store is the producer's choice to disclose its
originals, so the completeness statement is the same as for passing them
through ``reveal``.

**Where originals come from.** The capsule commits only to digests, so the
original content has to come from somewhere. Pass ``store``, an Artifact
Store (``capsule_emit.artifact.Store``) that keeps originals, and
:func:`disclose` reads each selected record's bound originals from it by
``capsule_id``. An application that keeps originals in its own database
passes them through ``reveal`` instead. Both may be given: a field ``reveal``
supplies wins over the store's copy of it. A field the store cannot supply
(its record or artifact is absent, or its original was purged or never
retained) is never dropped silently: ``payloads="all"`` refuses and names the
state, and ``payloads="selected"`` lists it under ``completeness["unavailable"]``.

``capsule_emit.legacy_ledger.LegacyLedger`` keeps no originals, so it is
refused as ``store``. An application on a legacy ``ledger.jsonl`` either pairs
it with a separate originals-capable store, or keeps passing ``reveal``.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shlex
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ._locator import display as _shown
from .numbers import CANONICALIZATION_ID

if TYPE_CHECKING:
    from .artifact import Store

__all__ = [
    "NOT_STORED",
    "UNDECLARED",
    "Disclosure",
    "DiscloseError",
    "disclose",
    "verify_disclosure",
    "verify_disclosure_detailed",
]

_PAYLOAD_MODES = ("all", "selected")

#: How ``cll`` says no checkpoint covers the record yet; only that refusal gets the hint.
_UNCOVERED = "is not yet covered by any checkpoint"
_COVER_IT_HINT = (
    ".\nTo cover it now, set CAPSULE_WITNESS_URL to a witness (and unset CAPSULE_WITNESS if it "
    "is off or stub), run this, then run disclose again:\n"
    "  {push}\n"
    "To try it with no witness, set CAPSULE_WITNESS=stub instead, on a ledger you can throw "
    "away: the disclosure is then self-attested, and adding a witness later does not by itself "
    "change that for this record.\n"
    "With a database URL, also set CAPSULE_SIGNING_KEY_PATH; a database ledger reaches a "
    "witness only if CAPSULE_WITNESS_DIRECTORY names a witnesses.json holding that witness's key."
)

#: Why a store could not supply an original, besides the store's own
#: ``purged`` and ``never_retained`` retention states.
NOT_STORED = "not_stored"  # the store holds no record for the capsule_id
UNDECLARED = "undeclared"  # the record declares no original bound to the field


_UNSET: Any = object()  # "payloads not given": policy mode refuses any value, the default mode reads it as "all"


class DiscloseError(RuntimeError):
    """A disclosure cannot be honestly built as requested — bad selector,
    an unbundle-able record, a payload/suppress contradiction, or an
    incomplete ``payloads="all"`` request."""


@dataclass(frozen=True)
class Disclosure:
    """A standalone, JSON-round-trippable disclosure — one or more
    :class:`~capsule_emit.record_proof.RecordProof` s, the payload content actually
    disclosed for each, the completeness statement, and the sealed
    disclosure record itself."""

    v: int
    audience: str
    record_ids: tuple[str, ...]  # capsule_ids disclosed, in ledger order
    bundles: dict[str, Any]  # capsule_id -> capsule_emit.record_proof.RecordProof
    envelopes: dict[str, dict]  # capsule_id -> {"capsule": ..., "disclosures": {...}}
    completeness: dict[str, Any]
    suppressed_fields: tuple[str, ...]
    disclosure_record: dict  # the sealed, persisted ledger entry

    def to_dict(self) -> dict:
        return {
            "v": self.v,
            "audience": self.audience,
            "record_ids": list(self.record_ids),
            "bundles": {cid: b.to_dict() for cid, b in self.bundles.items()},
            "envelopes": self.envelopes,
            "completeness": self.completeness,
            "suppressed_fields": list(self.suppressed_fields),
            "disclosure_record": self.disclosure_record,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Disclosure:
        from .record_proof import RecordProof

        return cls(
            v=int(d["v"]),
            audience=d["audience"],
            record_ids=tuple(d["record_ids"]),
            bundles={cid: RecordProof.from_dict(b) for cid, b in d["bundles"].items()},
            envelopes=d["envelopes"],
            completeness=d["completeness"],
            suppressed_fields=tuple(d.get("suppressed_fields", ())),
            disclosure_record=d["disclosure_record"],
        )


def _match_one(records: list[dict], token: str) -> tuple[int, dict]:
    token = token.strip()
    matches = [
        (i, r)
        for i, r in enumerate(records)
        if r.get("capsule_id") == token
        or (len(token) >= 8 and str(r.get("capsule_id", "")).startswith(token))
    ]
    if not matches:
        raise DiscloseError(f"no record matches capsule_id {token!r}")
    exact = [(i, r) for i, r in matches if r["capsule_id"] == token]
    if exact:
        return exact[0]
    if len(matches) > 1:
        raise DiscloseError(
            f"capsule_id prefix {token!r} matches {len(matches)} records — use more characters"
        )
    return matches[0]


def _resolve_selector(records: list[dict], selector: str) -> tuple[list[dict], str]:
    """Resolve the ``<id|range>`` positional to ``(ordered records, records_mode)``.

    ``records_mode`` is ``"contiguous"`` for a single id or an ``id1..id2``
    range, ``"producer-selected"`` for an explicit ``id1,id2,...`` list —
    see the module docstring.
    """
    if ".." in selector:
        left, _, right = selector.partition("..")
        i0, _ = _match_one(records, left)
        i1, _ = _match_one(records, right)
        if i0 > i1:
            raise DiscloseError(f"range {selector!r} is backwards in ledger order — swap the endpoints")
        return records[i0 : i1 + 1], "contiguous"

    if "," in selector:
        tokens = [t for t in selector.split(",") if t.strip()]
        picked: list[dict] = []
        seen: set[str] = set()
        for t in tokens:
            _, rec = _match_one(records, t)
            cid = rec["capsule_id"]
            if cid not in seen:
                seen.add(cid)
                picked.append(rec)
        order = {r["capsule_id"]: i for i, r in enumerate(records)}
        picked.sort(key=lambda r: order[r["capsule_id"]])
        return picked, "producer-selected"

    _, rec = _match_one(records, selector)
    return [rec], "contiguous"


def _missing_for_all(
    records: list[dict], reveal: dict[str, dict[str, Any]], suppress: frozenset[str]
) -> list[tuple[str, str]]:
    from .disclosure import DISCLOSURE_ELIGIBLE_FIELDS

    missing = []
    for r in records:
        cid = r["capsule_id"]
        ca = (r.get("model_attestation") or {}).get("compute_attestation") or {}
        supplied = reveal.get(cid, {})
        for field, digest_field in DISCLOSURE_ELIGIBLE_FIELDS.items():
            if field in suppress:
                continue
            if ca.get(digest_field) and field not in supplied:
                missing.append((cid, field))
    return missing


def _store_originals(
    store: Any, records: list[dict], reveal: dict[str, dict[str, Any]], suppress: frozenset[str]
) -> tuple[dict, dict]:
    """Reads from ``store`` every committed original of the selected records
    that ``reveal`` does not supply and ``suppress`` does not withhold; a
    record needing none is not read. Returns ``(originals, states)``:
    ``originals`` maps ``capsule_id -> {field: value}`` for every present
    original, and ``states`` maps ``capsule_id -> {field: state}`` for every
    needed field the store could not supply. A store
    error other than ``not_found`` (corrupt, untrusted signer, digest
    mismatch...) fails the disclosure rather than reading as absence."""
    from .artifact import AGENT_OUTPUT_DIGEST, PAYLOAD_DIGEST, PRESENT, ArtifactError, NotFoundError
    from .artifact.record import decode_strict_json
    from .disclosure import DISCLOSURE_ELIGIBLE_FIELDS
    from .legacy_ledger import LegacyLedger

    if isinstance(store, LegacyLedger):
        raise DiscloseError(
            "store: the legacy ledger keeps no originals; pair it with a separate "
            "originals-capable Artifact Store, or pass the originals through reveal"
        )
    bindings = {PAYLOAD_DIGEST: "agent_input", AGENT_OUTPUT_DIGEST: "agent_output"}

    originals: dict[str, dict[str, Any]] = {}
    states: dict[str, dict[str, str]] = {}
    for r in records:
        cid = r["capsule_id"]
        ca = (r.get("model_attestation") or {}).get("compute_attestation") or {}
        supplied = reveal.get(cid, {})
        committed = [
            f
            for f, digest_field in DISCLOSURE_ELIGIBLE_FIELDS.items()
            if ca.get(digest_field) and f not in supplied and f not in suppress
        ]
        if not committed:
            continue
        try:
            stored = store.get(cid)
        except NotFoundError:
            states[cid] = {f: NOT_STORED for f in committed}
            continue
        except ArtifactError as exc:
            raise DiscloseError(f"{cid}: artifact store: {exc.code}: {exc}") from exc
        # Names are unique but bindings need not be: a present original wins
        # over another artifact bound to the same digest, in any order.
        by_field: dict[str, Any] = {}
        for a in stored.artifacts:
            field = bindings.get(a.binding)
            if field is not None and (field not in by_field or a.state == PRESENT):
                by_field[field] = a
        for field in committed:
            a = by_field.get(field)
            if a is None:
                states.setdefault(cid, {})[field] = UNDECLARED
            elif a.state != PRESENT:
                states.setdefault(cid, {})[field] = a.state
            else:
                # The store verified this content against the committed digest.
                originals.setdefault(cid, {})[field] = decode_strict_json(a.content)
    return originals, states


def _completeness(
    records: list[dict],
    records_mode: str,
    payloads_mode: str,
    suppress: tuple[str, ...],
    unavailable: dict[str, dict[str, str]],
) -> dict:
    n = len(records)
    if records_mode == "contiguous":
        if n == 1:
            records_note = f"1 record ({records[0]['capsule_id'][:12]}…) — contiguous, nothing omitted"
        else:
            first, last = records[0]["capsule_id"], records[-1]["capsule_id"]
            records_note = f"{n} of {n} record(s), {first[:12]}…..{last[:12]}… — contiguous, nothing omitted"
    else:
        records_note = f"{n} producer-selected record(s), explicit list — not a bound range"

    payloads_note = (
        "every eligible payload field disclosed for every selected record"
        if payloads_mode == "all"
        else "producer-selected payload field(s) only"
    )
    if suppress:
        payloads_note += (
            f"; {len(suppress)} field(s) explicitly suppressed for this audience: {', '.join(suppress)}"
        )

    completeness: dict[str, Any] = {
        "records_mode": records_mode,
        "records_note": records_note,
        "payloads_mode": payloads_mode,
        "payloads_note": payloads_note,
    }
    if unavailable:
        n_fields = sum(len(v) for v in unavailable.values())
        completeness["payloads_note"] += (
            f"; {n_fields} committed field(s) not disclosed because the artifact store "
            "could not supply the original (see unavailable)"
        )
        completeness["unavailable"] = unavailable
    return completeness


def _push_command(path: Any) -> str:
    """The shell line that checkpoints the ledger at ``path``. A database URL
    can hold a password, so it is never echoed."""
    from ._locator import is_url

    ledger = "<your database URL>" if is_url(path) else os.fspath(path)
    code = f"import capsule_emit; capsule_emit.push({json.dumps(ledger, ensure_ascii=False)})"
    return f"python -c {shlex.quote(code)}"


def _stub_only_notice(stub_only: list[str], selected: int) -> str:
    """What to tell the caller about the records whose only stamp was the stub."""
    stub = "(CAPSULE_WITNESS=stub)"
    whole = "left out, so this disclosure is self-attested: no witness vouches for it."
    if selected == 1:
        return f"the only witness stamp on this record was a test stub {stub}. It was {whole}"
    if len(stub_only) == selected:
        return f"the only witness stamps on all {selected} records were test stubs {stub}. They were {whole}"
    if len(stub_only) == 1:
        return (
            f"the only witness stamp on 1 of the {selected} records was a test stub {stub}. It was left "
            f"out, so that record is self-attested here: {stub_only[0]}. No witness vouches for it."
        )
    return (
        f"the only witness stamps on {len(stub_only)} of the {selected} records were test stubs {stub}. "
        f"They were left out, so those records are self-attested here: {', '.join(stub_only)}. "
        "No witness vouches for them."
    )


def _without_test_stamps(proof: Any) -> tuple[Any, bool, bool]:
    """``proof`` without the ``CAPSULE_WITNESS=stub`` stamps on its checkpoints,
    whether any was left out, and whether those were the only stamps on the
    covering one. A stub stamp is no witness, and a verifier rejects it as a
    receipt that does not check. Every other stamp stays, including one that
    fails to verify."""
    from cll.checkpoint.emit import STUB_TS_URL

    def kept(checkpoint: Any) -> Any:
        if checkpoint is None:
            return None
        real = [w for w in checkpoint.witnesses if not (w.is_stub and w.ts_url == STUB_TS_URL)]
        return dataclasses.replace(checkpoint, witnesses=real)

    covering = kept(proof.checkpoint)
    stripped = dataclasses.replace(proof, checkpoint=covering, prior_checkpoint=kept(proof.prior_checkpoint))
    stub_only = bool(proof.checkpoint.witnesses) and not covering.witnesses
    return stripped, stripped != proof, stub_only


def disclose(
    path: Any,
    selector: str,
    *,
    audience: str | None = None,
    payloads: Any = _UNSET,
    reveal: dict[str, dict[str, Any]] | None = None,
    suppress: list[str] | tuple[str, ...] | None = None,
    signer: Any = None,
    signing_key_path: Any = None,
    store: Store | None = None,
    policy_text: str | None = None,
    recipient: str | None = None,
    _before_record: Callable[[str], None] | None = None,
) -> Disclosure:
    """Build and seal a :class:`Disclosure` for ``selector`` against the
    JSONL ledger at ``path``: bundle + selected payload content +
    completeness statement + audience-suppression profile, and append its
    own sealed disclosure record to the SAME ledger.

    ``reveal`` maps ``capsule_id -> {field: value}`` (``field`` one of
    ``capsule_emit.disclosure.DISCLOSURE_ELIGIBLE_FIELDS``) — the payload
    bytes actually being handed to ``audience`` for that record; a record
    with no entry (or an empty one) discloses no payload content, bundle
    only. Every key must belong to a record the selector resolved to.

    ``store`` is an optional Artifact Store (``capsule_emit.artifact.Store``)
    holding the selected records' originals; :func:`disclose` reads every
    eligible field's original from it, and a field also in ``reveal`` takes
    ``reveal``'s value. A committed field the store cannot supply is reported
    by state (``purged``, ``never_retained``, :data:`NOT_STORED`,
    :data:`UNDECLARED`): ``payloads="all"`` raises naming it unless it is
    suppressed, and ``payloads="selected"`` records it in
    ``completeness["unavailable"]`` (``capsule_id -> {field: state}``), a key
    present only when something is unavailable. Fields ``reveal`` supplies or
    ``suppress`` withholds are never reported unavailable.

    ``suppress`` names fields withheld from EVERY selected record for this
    audience, regardless of whether ``reveal`` supplied them — supplying a
    payload for a suppressed field is a contradiction and raises
    :class:`DiscloseError`.

    ``policy_text`` and ``recipient`` select **policy mode**: ``policy_text`` is
    a plain disclosure policy file (agent-action-capsule's
    ``disclosure-policy`` format) and each selected record's envelope is built
    by ``agent_action_capsule.build_disclosure_envelope_from_policy`` for the
    one ``recipient`` named, from the originals ``reveal`` and ``store``
    supply. The policy is the allowlist, so ``audience`` (the record's
    audience becomes the recipient id, a label the producer chose and not an
    identity), ``payloads`` and ``suppress`` must not be given, and the
    completeness statement is ``"selected"`` with the eligible fields the
    policy withholds recorded as ``suppressed_fields``. Any refusal (a
    ``policy_*`` or ``disclosure_*`` code, as agent-action-capsule states it)
    raises :class:`DiscloseError` with that message before anything is sealed
    or appended.

    A ``CAPSULE_WITNESS=stub`` stamp is never carried: it is a test stamp, not
    a witness. A line on stderr says one was left out and, where it was a
    record's only stamp, that the record is disclosed self-attested.

    Raises :class:`DiscloseError` if: ``payloads`` is not ``"all"``/``"selected"``;
    the selector doesn't resolve; ``store`` is a ``LegacyLedger`` (which keeps
    no originals) or fails a read other than ``not_found``;
    ``reveal``/``suppress`` name an unknown
    field, an unselected record, or contradict each other; any selected
    record isn't yet bundle-able (``capsule_emit.record_proof.RecordProofError`` is
    wrapped, not swallowed); a disclosed payload doesn't match its committed
    digest (``capsule_emit.disclosure.DisclosureError`` wrapped likewise);
    or ``payloads="all"`` is requested but a non-suppressed eligible field
    is missing a payload.
    """

    from agent_action_capsule.canonical import json_digest

    from .disclosure import DISCLOSURE_ELIGIBLE_FIELDS, DisclosureError
    from .disclosure import build_disclosure_envelope as _build_envelope
    from .ledger import DISCLOSURE_RECORD_KIND, append_to_ledger, read_ledger
    from .record_proof import RecordProofError
    from .record_proof import record_proof as _record_proof
    policy_mode = policy_text is not None or recipient is not None
    if policy_mode:
        if policy_text is None or recipient is None:
            raise DiscloseError("policy mode needs both policy_text and recipient")
        if audience is not None or payloads is not _UNSET or suppress:
            raise DiscloseError(
                "a policy file is the allowlist: do not pass audience (the recipient id is "
                "the audience), payloads or suppress with it"
            )
        build_policy_envelope = _policy_builder()
        audience = recipient
        payloads = "selected"
    else:
        if audience is None:
            raise DiscloseError("audience is required without a policy file")
        if payloads is _UNSET:
            payloads = "all"
    if payloads not in _PAYLOAD_MODES:
        raise DiscloseError(f"payloads must be one of {_PAYLOAD_MODES!r}, got {payloads!r}")

    records = read_ledger(path)
    if not records:
        raise DiscloseError(f"{_shown(path)}: empty or not found")

    selected, records_mode = _resolve_selector(records, selector)
    if not selected:
        # A disclosure of nothing is not one, and would still be recorded.
        raise DiscloseError(f"{selector!r} selects no record, so there is nothing to disclose")
    selected_ids = {r["capsule_id"] for r in selected}

    reveal = reveal or {}
    for cid in reveal:
        if cid not in selected_ids:
            raise DiscloseError(
                f"reveal supplied for capsule_id {cid!r}, which is not part of the {selector!r} selection"
            )
        for field in reveal[cid]:
            if field not in DISCLOSURE_ELIGIBLE_FIELDS:
                raise DiscloseError(
                    f"reveal: {cid} names field {field!r}, not one of {sorted(DISCLOSURE_ELIGIBLE_FIELDS)}"
                )

    suppress_set = frozenset(suppress or ())
    unknown_suppress = suppress_set - DISCLOSURE_ELIGIBLE_FIELDS.keys()
    if unknown_suppress:
        raise DiscloseError(
            f"suppress names unknown field(s) {sorted(unknown_suppress)}, not a subset of "
            f"{sorted(DISCLOSURE_ELIGIBLE_FIELDS)}"
        )
    for cid, fields in reveal.items():
        conflict = suppress_set & fields.keys()
        if conflict:
            raise DiscloseError(
                f"{cid}: reveal supplies {sorted(conflict)} but the same field(s) are in "
                "suppress — a field cannot be disclosed and suppressed in the same call"
            )

    unavailable: dict[str, dict[str, str]] = {}
    supplied: dict[str, dict[str, Any]] = {cid: dict(fields) for cid, fields in reveal.items()}
    if store is not None:
        originals, unavailable = _store_originals(store, selected, reveal, suppress_set)
        for cid, fields in originals.items():
            supplied.setdefault(cid, {}).update(fields)
        if policy_mode:
            # A field the policy withholds is withheld, not unavailable; a listed
            # field the store cannot supply refuses as policy_member_not_in_record.
            unavailable = {}

    if payloads == "all" and not policy_mode:
        missing = _missing_for_all(selected, supplied, suppress_set)
        if missing:
            detail = ", ".join(
                f"{cid[:12]}…:{field}" + (f" ({unavailable[cid][field]})" if field in unavailable.get(cid, {}) else "")
                for cid, field in missing
            )
            raise DiscloseError(
                f"payloads='all' but {len(missing)} eligible field(s) have no supplied "
                f"payload and are not suppressed: {detail} — supply a payload, add to "
                "suppress, or pass payloads='selected'"
            )

    envelopes: dict[str, dict] = {}
    bundles: dict[str, Any] = {}
    stub_only: list[str] = []
    left_out_a_stub = False
    if policy_mode:
        # Every envelope first, so a policy refusal is the error reported even for a
        # record that cannot be bundled yet, and nothing is sealed or appended.
        for r in selected:
            envelopes[r["capsule_id"]] = _policy_envelope(
                r, supplied.get(r["capsule_id"], {}), policy_text, recipient, build_policy_envelope
            )
    for r in selected:
        cid = r["capsule_id"]
        try:
            proof = _record_proof(path, cid)
        except RecordProofError as exc:
            hint = _COVER_IT_HINT.format(push=_push_command(path)) if _UNCOVERED in str(exc) else ""
            raise DiscloseError(f"{cid}: cannot bundle — {exc}{hint}") from exc
        bundles[cid], left_out, only_stub = _without_test_stamps(proof)
        left_out_a_stub = left_out_a_stub or left_out
        if only_stub:
            stub_only.append(cid)

        if policy_mode:
            continue

        fields = dict(supplied.get(cid, {}))
        for suppressed_field in suppress_set:
            fields.pop(suppressed_field, None)
        try:
            envelopes[cid] = _build_envelope(
                r,
                agent_input=fields.get("agent_input"),
                agent_output=fields.get("agent_output"),
                strict=True,
            )
        except DisclosureError as exc:
            raise DiscloseError(f"{cid}: {exc}") from exc
        # The envelope builder reads None as "withheld", so an original that
        # is JSON null is checked against its digest and added here.
        ca = (r.get("model_attestation") or {}).get("compute_attestation") or {}
        for field in DISCLOSURE_ELIGIBLE_FIELDS:
            if field in fields and fields[field] is None:
                if ca.get(DISCLOSURE_ELIGIBLE_FIELDS[field]) != json_digest(None):
                    raise DiscloseError(f"{cid}: {field} does not match the committed digest")
                envelopes[cid]["disclosures"][field] = None

    if policy_mode:
        # What the policy withholds, from the envelopes it built: the same set on
        # every record, since a listed member missing from any record refuses.
        released = set().union(*(env["disclosures"].keys() for env in envelopes.values()))
        suppress_set = frozenset(DISCLOSURE_ELIGIBLE_FIELDS) - released

    completeness = _completeness(selected, records_mode, payloads, tuple(sorted(suppress_set)), unavailable)

    record = {
        "kind": DISCLOSURE_RECORD_KIND,
        "v": 1,
        "canonicalization_id": CANONICALIZATION_ID,
        "audience": audience,
        "selector": selector,
        "disclosed_capsule_ids": [r["capsule_id"] for r in selected],
        "disclosed_fields": {cid: sorted(envelopes[cid]["disclosures"].keys()) for cid in envelopes},
        "suppressed_fields": sorted(suppress_set),
        "completeness": completeness,
        "timestamp": _now_iso(),
    }
    record, keys = _seal_record(record, os.fspath(path), signer=signer, signing_key_path=signing_key_path)
    if stub_only:
        print(f"capsule-emit: {_stub_only_notice(stub_only, len(selected))}", file=sys.stderr)
    elif left_out_a_stub:
        print(
            "capsule-emit: left a test stub witness stamp (CAPSULE_WITNESS=stub) out of this disclosure.",
            file=sys.stderr,
        )
    # Every check has passed. The CLI creates its output file here, so a
    # refused disclosure leaves none; if this raises, nothing is recorded.
    if _before_record is not None:
        _before_record(record["capsule_id"])
    append_to_ledger(record, path, keys=keys)

    return Disclosure(
        v=1,
        audience=audience,
        record_ids=tuple(r["capsule_id"] for r in selected),
        bundles=bundles,
        envelopes=envelopes,
        completeness=completeness,
        suppressed_fields=tuple(sorted(suppress_set)),
        disclosure_record=record,
    )


def _policy_builder() -> Any:
    """agent-action-capsule's ``build_disclosure_envelope_from_policy``, or a
    ``DiscloseError`` when the installed release does not have it (none through
    0.19.0 does). A feature check, not a version compare: it asks the package
    for the function, so the first release that ships it works unchanged."""
    import agent_action_capsule

    builder = getattr(agent_action_capsule, "build_disclosure_envelope_from_policy", None)
    if builder is None:
        try:
            from importlib.metadata import version

            installed = version("agent-action-capsule")
        except Exception:  # noqa: BLE001 - the version only decorates the message
            installed = "unknown"
        raise DiscloseError(
            "--policy needs agent-action-capsule's build_disclosure_envelope_from_policy, which the "
            f"installed agent-action-capsule {installed} does not provide; "
            "a later agent-action-capsule release is needed"
        )
    return builder


def _policy_envelope(
    capsule: dict, record: dict[str, Any], policy_text: str, recipient: str, builder: Any = None
) -> dict:
    """One record's envelope from the policy, by agent-action-capsule's entry
    point; its refusal (code before the first colon) is passed on verbatim."""
    if builder is None:
        builder = _policy_builder()
    try:
        return builder(capsule, record, policy_text, recipient)
    except ValueError as exc:
        raise DiscloseError(str(exc)) from exc


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _seal_record(
    record: dict, ledger_path: str, *, signer: Any = None, signing_key_path: Any = None
) -> tuple[dict, tuple[bytes, ...]]:
    """Sign ``record`` with the producer's own :class:`~capsule_emit.signing.Signer`
    (the same one ``seal()`` uses for this ledger) — the identical sequencing
    ``capsule_emit.core._emit_capsule`` uses for capsules, which is what lets
    ``capsule_emit.signing.verify_capsule_signature`` verify a disclosure
    record unmodified: it operates on any dict with
    ``signature``/``key_id``/``capsule_id``, not just capsules. ``capsule_id``
    is a pure content address (excludes only itself plus ``signature``/
    ``key_id`` — see ``capsule_emit.canonicalization``), so it is computed
    and set once, then signed; no fold-in, no recompute after signing.
    Returns the record and the public key(s) that verify it."""
    from . import signing as _signing
    from .canonicalization import compute_capsule_id

    record["capsule_id"] = compute_capsule_id(record)
    signer_obj = _signing.resolve_signer(ledger_path, signer=signer, key_path=signing_key_path)
    record["signature"], record["key_id"], keys = _signing.sign_producer_envelope_with_key(
        signer_obj, record["capsule_id"]
    )
    return record, keys


def _same_json(a: Any, b: Any) -> bool:
    """Equal as JSON, where ``1``, ``1.0`` and ``true`` differ."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def verify_disclosure(
    d: Disclosure, *, trust_anchor: dict[str, bytes | str] | None = None, keys: Iterable[bytes] = ()
) -> tuple[bool, list[str]]:
    """:func:`verify_disclosure_detailed` without its notices: ``(ok, errors)``.
    ``errors`` holds only what made the check fail, so it is empty iff ``ok``."""
    ok, errors, _ = verify_disclosure_detailed(d, trust_anchor=trust_anchor, keys=keys)
    return ok, errors


def verify_disclosure_detailed(
    d: Disclosure, *, trust_anchor: dict[str, bytes | str] | None = None, keys: Iterable[bytes] = ()
) -> tuple[bool, list[str], list[str]]:
    """Pure, offline, total verification of a standalone :class:`Disclosure`
    — no reader, no network, never raises. ``trust_anchor``
    is forwarded unchanged to every
    ``capsule_emit.record_proof.verify_record_proof`` call below — see that function's
    docstring for its three-state witness-stamp semantics.

    Checks: the disclosure record's own signature
    (``capsule_emit.signing.verify_capsule_signature``); that the record's
    ``audience``/``disclosed_capsule_ids`` agree with the ``Disclosure``
    object, including its ``disclosed_fields``; that the file holds no proof or
    envelope outside ``record_ids``; every bundle
    (``capsule_emit.record_proof.verify_record_proof``), that it is the proof of
    the id it is filed under and that the envelope's capsule copy is the proven
    one; and, for every disclosed payload field, that it recomputes to the digest
    committed on that record's receipt — a tampered payload names itself
    exactly the way a tampered bundle does.

    Returns ``(ok, errors, notices)``: ``errors`` holds only what made the
    check fail, so it is empty iff ``ok``; ``notices`` holds what each
    record's proof also reports, which fails nothing.
    """
    errors: list[str] = []
    notices: list[str] = []
    try:
        keys = tuple(keys)
        from agent_action_capsule.canonical import FloatInDigestError, json_digest

        from .disclosure import DISCLOSURE_ELIGIBLE_FIELDS
        from .record_proof import verify_record_proof_detailed
        from .signing import verify_capsule_signature

        if not verify_capsule_signature(d.disclosure_record, keys=keys):
            errors.append("disclosure record signature does not verify")

        if d.disclosure_record.get("audience") != d.audience:
            errors.append("disclosure_record.audience does not match Disclosure.audience")
        if list(d.disclosure_record.get("disclosed_capsule_ids", ())) != list(d.record_ids):
            errors.append("disclosure_record.disclosed_capsule_ids does not match Disclosure.record_ids")
        if d.completeness != d.disclosure_record.get("completeness"):
            errors.append("Disclosure.completeness does not match the signed disclosure_record.completeness")
        if list(d.suppressed_fields) != d.disclosure_record.get("suppressed_fields"):
            errors.append(
                "Disclosure.suppressed_fields does not match the signed disclosure_record.suppressed_fields"
            )
        # Nothing in the file goes unchecked: a reader would show it as part
        # of the disclosure.
        for name, held in (("bundles", d.bundles), ("envelopes", d.envelopes)):
            for extra in sorted(set(held) - set(d.record_ids)):
                errors.append(f"{extra}: in {name} but not in record_ids")
        disclosed = {
            cid: sorted((d.envelopes.get(cid) or {}).get("disclosures") or {}) for cid in d.record_ids
        }
        if d.disclosure_record.get("disclosed_fields") != disclosed:
            errors.append("disclosed payload fields do not match the signed disclosure_record.disclosed_fields")

        for cid in d.record_ids:
            b = d.bundles.get(cid)
            if b is None:
                errors.append(f"{cid}: missing bundle")
                continue
            _, berrors, bnotices = verify_record_proof_detailed(b, trust_anchor=trust_anchor, keys=keys)
            errors.extend(f"{cid}: {e}" for e in berrors)
            notices.extend(f"{cid}: {n}" for n in bnotices)

            if b.capsule_id != cid:
                errors.append(f"{cid}: the proof filed under this id is for {b.capsule_id}")
            envelope = d.envelopes.get(cid) or {}
            if not _same_json(envelope.get("capsule"), b.receipt):
                errors.append(f"{cid}: the envelope's capsule is not the capsule the proof verifies")
            disclosures = envelope.get("disclosures") or {}
            ca = (b.receipt.get("model_attestation") or {}).get("compute_attestation") or {}
            for field, value in disclosures.items():
                digest_field = DISCLOSURE_ELIGIBLE_FIELDS.get(field)
                stored = ca.get(digest_field) if digest_field else None
                if stored is None:
                    errors.append(f"{cid}: {field} disclosed but no committed digest exists")
                    continue
                try:
                    computed = json_digest(value)
                except (FloatInDigestError, TypeError, ValueError) as exc:
                    errors.append(f"{cid}: {field} cannot be canonicalized: {exc}")
                    continue
                if computed != stored:
                    errors.append(f"{cid}: {field} payload does not match its committed digest")
    except Exception as exc:  # noqa: BLE001 — pure verifier, never raises
        errors.append(f"unexpected error: {exc}")
        return False, errors, notices

    return not errors, errors, notices
