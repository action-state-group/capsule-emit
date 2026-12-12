# SPDX-License-Identifier: Apache-2.0
"""Check an evidence file: an AAC Evidence Bundle (``evidence-bundle/v2``,
draft-mih-zhang-agent-disclosure-bundle-00) saved by any producer.

Offline. Every check is agent-action-capsule's strict
``verify_bundle(bundle, strict=True, ...)``; this module reads the file,
calls it, and reports the result in plain sentences:

* every record's ``capsule_id`` recomputes, citation closure as declared,
  interval coverage under the checkpoint's range root, each record's
  inclusion proof, and each member of the ``disclosures`` overlay when the
  file carries one (a member that does not match the digest its record
  commits to fails the file, as ``disclosures``);
* the producer signature on every record.

The checkpoint is read only from its signed COSE form (``checkpoint.cose``):
its log, size, root, key and time are taken from the verified statement, and
a JSON copy that differs from it fails the file. A file with no checkpoint
signature proves nothing about the log: anyone can rebuild a log over any
subset of records, so its coverage and membership claims are reported as not
shown and the file is never a plain VALID.

It also states, without gating on it, whether every record names the signed
checkpoint's key: the log's own key vouching for records that the log's
owner signed. A key says who holds it, not who that is.

Witness receipts the checkpoint carries (``checkpoint.witnesses``) are
checked against the signed checkpoint under the keys of a witness directory
(a parsed ``witnesses.json``, see :mod:`capsule_emit.witness_directory`) the
verifier supplies; no witness is
trusted by default, so without one no receipt is checked. The result is
reported as ``witnesses``: ``pass`` when a receipt verifies under a key in
the directory, ``withheld`` when the file carries none or the directory has
no row or no key for its witness, ``fail`` when one does not verify. The draft defines no witness member, so
only a failing receipt changes the verdict (to INVALID); a file without one
is judged as before.

One refusal is decided here rather than by the verifier, until
checkpointed-local-log names it (checkpointed-local-log#299): a checkpoint
whose signature holds but whose claims map is not in deterministic CBOR order.
Its ``checkpoint`` check fails with :data:`CHECKPOINT_CLAIMS_ORDER`, and the
rest of the file is read as it would be with no signed checkpoint, so the
result is the same whichever library version is installed.

Public API
----------
check_evidence_file(bundle, *, require_signature=False, witness_directory=None, keys=()) -> EvidenceFileCheck
load_evidence_file(path) -> dict
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .checkpoint_keys import bundle_checkpoint_keys
from .keys import cose_keys

__all__ = [
    "CHECKPOINT_CLAIMS_ORDER",
    "CHECKPOINT_CLAIMS_ORDER_LINE",
    "Check",
    "EvidenceFileCheck",
    "RecordCheck",
    "check_evidence_file",
    "load_evidence_file",
]

#: The finding on a ``checkpoint`` check refused only for the order of its signed claims.
CHECKPOINT_CLAIMS_ORDER = "checkpoint_claims_not_deterministic"
_ORDER_REASON = (
    "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, "
    "as the format requires."
)
_ORDER_REASSURANCE = " Nothing here shows the content was changed after signing."
#: The line for claims in the order checkpointed-local-log (Rust) 0.2.0 and
#: earlier wrote. Any other order gets it without naming a writer.
CHECKPOINT_CLAIMS_ORDER_LINE = (
    _ORDER_REASON + " checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order." + _ORDER_REASSURANCE
)
_RUST_0_2_0_ORDER = ["kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at"]

# The signed checkpoint fields a Bundle's unsigned copy may repeat.
_SIGNED_COPIES = ("log_id", "mmr_size", "root", "key_id", "timestamp", "prev_size", "prev_root")

# One plain sentence per claim status; `verify --bundle` and capsule-viewer's
# evidence report both read these.
_PLAIN: dict[str, dict[str, str]] = {
    "checkpoint": {
        "pass": "The log's checkpoint is signed, and the file's copy of it matches what was signed.",
        "withheld": "The file carries no signed checkpoint, so nothing ties these records to a log anyone committed to.",
        "fail": "The log's checkpoint signature does not check, or the file's copy differs from what was signed.",
    },
    "records": {
        "pass": "Every record is intact: its id recomputes from its content.",
        "fail": "At least one record does not match its own id.",
    },
    "signatures": {
        "pass": "Every record is signed, and every signature checks.",
        "withheld": "Some records carry no signature; the rest check.",
        "fail": "At least one record's signature does not check.",
    },
    "graph_closure": {
        "pass": "Every record the file's records cite, to the stated depth, is in the file.",
        "withheld": "Some cited records are not in the file; the file says so and lists them.",
        "fail": "The file's citations do not add up.",
    },
    "interval_coverage": {
        "pass": "The records are one unbroken stretch of the log under the signed checkpoint.",
        "withheld": "Not proven that these records are one unbroken stretch of a committed log.",
        "fail": "The proof that these records are one unbroken stretch of the log does not check.",
    },
    "witnesses": {
        "pass": "A witness's receipt shows the checkpoint was registered with it, under a key this verifier knows.",
        "withheld": "No witness receipt is checked: the file carries none, or no key is known for its witness.",
        "fail": "A witness receipt in the file does not verify against the signed checkpoint.",
    },
    "disclosures": {
        "pass": "Every disclosed request or response matches the digest its record commits to.",
        "fail": "At least one disclosed request or response does not match what its record commits to.",
    },
    "per_record_membership": {
        "pass": "Each record is proven to be in the log at the position it claims.",
        "withheld": "Not proven that each record is in a committed log.",
        "fail": "At least one record's proof of being in the log does not check.",
    },
}


@dataclass(frozen=True)
class Check:
    name: str
    status: str  # pass | withheld | fail
    findings: tuple[str, ...] = ()
    #: A sentence that replaces the usual one for this status.
    said: str = ""

    @property
    def plain(self) -> str:
        if self.said:
            return self.said
        if "selection_not_checkable" in self.findings:
            return (
                "Producer-selected file; this verifier cannot check its selection. Each record's own "
                "place in the log is checked below."
            )
        if "interval_not_claimed" in self.findings:
            return (
                "Not claimed: the producer selected these records, so nothing is said about the "
                "records between them. Each record's own place in the log is checked below."
            )
        if self.status == "withheld" and any(f.startswith("producer_signature_unchecked") for f in self.findings):
            return "Some signatures were not checked; the rest check."
        return _PLAIN.get(self.name, {}).get(self.status, self.status)


@dataclass(frozen=True)
class RecordCheck:
    capsule_id: str
    identity_ok: bool
    signature: str  # authored | unclaimed | invalid
    key_id: str | None
    seq: int | None
    messages: tuple[str, ...] = ()


@dataclass
class EvidenceFileCheck:
    kind_ok: bool
    bundle_digest: str | None
    root: str | None
    checks: list[Check] = field(default_factory=list)
    records: list[RecordCheck] = field(default_factory=list)
    checkpoint: dict[str, Any] = field(default_factory=dict)
    """The signed checkpoint's own fields (log_id, mmr_size, root, key_id,
    timestamp, ...) when it verified; else empty. Never the unsigned JSON copy."""
    checkpoint_authenticated: bool = False
    signer_matches_checkpoint: bool | None = None
    missing: tuple[str, ...] = ()
    closure_depth: int | None = None
    countersignatures: int = 0
    extensions: tuple[str, ...] = ()
    witness: Check | None = None
    """The witness-receipt check. Outside ``checks``: only a failing receipt
    gates the verdict (see the module docstring)."""
    witness_receipts: list[dict[str, Any]] = field(default_factory=list)
    """One entry per receipt: ``ts_url``, ``binding``, ``status``, ``reason``,
    and AAC's checked ``registration_time`` (the ``iat`` the witness signed, in
    seconds since the epoch, or ``None``) with ``registration_time_reason``
    (why it is ``None``). Nothing here compares it with the checkpoint's
    ``timestamp`` or the current time."""
    #: Thumbprints of the supplied public keys that verified a record.
    supplied_key_ids: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """No check failed. ``withheld`` is not a failure: the file says what
        it does not prove, and the verifier's output says it too."""
        return (
            self.kind_ok
            and all(c.status != "fail" for c in self.checks)
            and (self.witness is None or self.witness.status != "fail")
        )

    @property
    def proven(self) -> bool:
        """Every check passed outright, nothing withheld."""
        return self.ok and all(c.status == "pass" for c in self.checks)

    @property
    def verdict(self) -> str:
        """``VALID`` (everything proven), ``INCOMPLETE`` (nothing failed, but
        something the file claims is not shown) or ``INVALID``."""
        return "VALID" if self.proven else "INCOMPLETE" if self.ok else "INVALID"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "ok": self.ok,
            "proven": self.proven,
            "bundle_kind_ok": self.kind_ok,
            "bundle_digest": self.bundle_digest,
            "root": self.root,
            "checks": [
                {"name": c.name, "status": c.status, "findings": list(c.findings), "plain": c.plain}
                for c in self.checks
            ],
            "records": [
                {
                    "capsule_id": r.capsule_id,
                    "identity_ok": r.identity_ok,
                    "signature": r.signature,
                    "key_id": r.key_id,
                    "seq": r.seq,
                    "messages": list(r.messages),
                }
                for r in self.records
            ],
            "supplied_key_ids": list(self.supplied_key_ids),
            "checkpoint_authenticated": self.checkpoint_authenticated,
            "signer_matches_checkpoint": self.signer_matches_checkpoint,
            "missing": list(self.missing),
            "closure_depth": self.closure_depth,
            "countersignatures_unverified": self.countersignatures,
            "extensions_uninterpreted": list(self.extensions),
            "witnesses": None
            if self.witness is None
            else {
                "status": self.witness.status,
                "findings": list(self.witness.findings),
                "plain": self.witness.plain,
                "receipts": list(self.witness_receipts),
            },
        }


def _named_by_records(candidates: list, records: Any) -> tuple[str, ...]:
    """The thumbprints of ``candidates`` that verified a record, matched to its
    ``key_id`` by value: the hex may be in either case."""
    if not candidates:
        return ()
    from agent_action_capsule import cosekey

    named = {r.key_id.lower() for r in records if r.signature == "authored" and r.key_id}
    found = (cosekey.thumbprint(key, alg).hex() for key in candidates for alg in ("sha256", "sha384"))
    return tuple(sorted(named.intersection(found)))


def _claims_order_line(bundle: Any) -> str | None:
    """The line to show when ``bundle``'s signed checkpoint is wrong in one way
    only, its claims map's keys not being in deterministic order; else
    ``None``. Never raises.

    The signature must hold under the checkpoint's own Ed25519 key. Whether
    anything else is wrong with the claims is checkpointed-local-log's to say:
    the same claims, only reordered, are signed with a throwaway key and the
    library verifies that statement. The throwaway signature proves nothing and
    never leaves this function. The unsigned copies must then agree with what
    the library read, by agent-action-capsule's strict rules."""
    try:
        from cll.cbor import check_structure, loads
        from cll.checkpoint import verify_checkpoint_cose_offline
        from cll.ed25519 import acceptable_signature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )
        from scitt_cose.cose_sign1 import sign_sign1, verify_sign1

        stated = bundle["checkpoint"]
        encoded = stated["cose"]
        # Unpadded base64url only, as agent-action-capsule reads it.
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
            return None
        statement = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        check_structure(statement, 18)
        parts = loads(statement).value
        protected = loads(parts[0])
        kid = protected[4]
        if protected[1] != -8 or len(kid) != 32:
            return None
        # Refuses small-order keys, which some backends verify anything under.
        if not acceptable_signature(kid, parts[3]):
            return None
        payload = verify_sign1(
            statement, cose_key={1: 1, -1: 6, -2: kid}, understood_labels=frozenset(protected)
        ).payload
        check_structure(payload)
        claims = loads(payload)
        # Re-encoding as given reproduces the bytes only with shortest forms
        # and no repeated key, so sorting is then the one thing left to differ.
        ordered = _encoded(claims, sort=True)
        if _encoded(claims, sort=False) != payload or ordered == payload:
            return None

        throwaway = Ed25519PrivateKey.generate()
        public = throwaway.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        reordered = sign_sign1(
            ordered,
            alg="EdDSA",
            private_key_pem=throwaway.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
            protected={**protected, 4: public},
            unprotected=parts[1],
        )
        read = verify_checkpoint_cose_offline(reordered)
        if not read.ok:
            return None

        values = {name: getattr(read.decoded, name) for name in _SIGNED_COPIES}
        values["key_id"] = kid.hex()
        if not all(name in stated for name in ("log_id", "mmr_size", "root")):
            return None
        # type() as well: 1, 1.0 and true are different JSON values.
        if any(
            name in stated and (type(stated[name]) is not type(value) or stated[name] != value)
            for name, value in values.items()
        ):
            return None
        certificate = bundle.get("completeness_certificate")
        if isinstance(certificate, dict) and "log_id" in certificate and certificate["log_id"] != values["log_id"]:
            return None
        return CHECKPOINT_CLAIMS_ORDER_LINE if list(claims) == _RUST_0_2_0_ORDER else _ORDER_REASON + _ORDER_REASSURANCE
    except Exception:  # noqa: BLE001 -- anything unreadable is left to the verifier
        return None


def _encoded(value: Any, *, sort: bool) -> bytes:
    """``value`` in shortest-form CBOR (floats too), each map's keys in the
    order given or, with ``sort``, in the order of their encodings."""
    import cbor2

    def head(major: int, count: int) -> bytes:
        encoded = cbor2.dumps(count)
        return bytes([encoded[0] | major << 5]) + encoded[1:]

    if isinstance(value, dict):
        pairs = [(cbor2.dumps(k, canonical=True), _encoded(v, sort=sort)) for k, v in value.items()]
        if sort:
            pairs.sort()
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(_encoded(item, sort=sort) for item in value)
    return cbor2.dumps(value, canonical=True)


def load_evidence_file(path: str | Path) -> Any:
    """Parse ``path`` as JSON. Raises ``ValueError`` for a file that is not."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f"{path}: not a readable JSON file ({err})") from err


def check_evidence_file(
    bundle: Any,
    *,
    require_signature: bool = False,
    witness_directory: Any = None,
    keys: tuple[bytes, ...] = (),
) -> EvidenceFileCheck:
    """Check ``bundle`` offline. Never raises; a malformed file is a failed
    check, not an exception. ``witness_directory`` is a parsed
    ``witnesses.json`` naming the witnesses and keys to accept; ``None``
    accepts none, so every receipt is ``withheld``. ``keys`` are the raw
    public keys of ML-DSA records; they resolve signatures only."""
    from agent_action_capsule.bundle import bundle_digest, verify_bundle

    if not isinstance(bundle, dict):
        return EvidenceFileCheck(
            kind_ok=False,
            bundle_digest=None,
            root=None,
            checks=[Check("records", "fail", ("not_an_evidence_bundle_v2",))],
        )
    candidates = cose_keys(keys)
    order_line = _claims_order_line(bundle)
    read = bundle
    if order_line:
        # No library version is asked to verify the statement: nothing is
        # credited to it, and every other failure keeps its own check.
        read = {**bundle, "checkpoint": {k: v for k, v in bundle["checkpoint"].items() if k != "cose"}}
    trusted = bundle_checkpoint_keys(read, keys)
    result = verify_bundle(
        read,
        strict=True,
        require_signature=require_signature,
        witness_directory=witness_directory,
        **({"candidate_keys": candidates} if candidates else {}),
        **({"checkpoint_keys": trusted} if trusted else {}),
    )
    digest = result.bundle_digest
    if order_line and digest is not None:
        digest = bundle_digest(bundle)  # the file's own, statement included
    checks = [Check(name, claim.status, tuple(claim.findings)) for name, claim in result.claims]
    if order_line:
        refused = Check("checkpoint", "fail", (CHECKPOINT_CLAIMS_ORDER,), order_line)
        checks = [refused if c.name == "checkpoint" else c for c in checks]
    if not result.kind_ok:
        return EvidenceFileCheck(kind_ok=False, bundle_digest=None, root=None, checks=checks)

    witness = Check("witnesses", result.witnesses.status, tuple(result.witnesses.findings))
    completeness = bundle.get("completeness") if isinstance(bundle.get("completeness"), dict) else {}
    missing = completeness.get("missing") if isinstance(completeness.get("missing"), list) else []
    depth = completeness.get("closure_depth", 2)
    extensions = bundle.get("extensions") if isinstance(bundle.get("extensions"), dict) else {}
    return EvidenceFileCheck(
        kind_ok=True,
        bundle_digest=digest,
        root=bundle.get("root") if isinstance(bundle.get("root"), str) else None,
        checks=checks,
        records=[
            RecordCheck(r.capsule_id, r.identity_ok, r.signature, r.key_id, r.seq, r.messages)
            for r in result.records
        ],
        checkpoint=dict(result.signed_checkpoint),
        checkpoint_authenticated=bool(result.signed_checkpoint),
        signer_matches_checkpoint=result.signer_matches_checkpoint,
        missing=tuple(str(m) for m in missing),
        closure_depth=depth if isinstance(depth, int) and not isinstance(depth, bool) else None,
        countersignatures=len(result.countersignatures),
        extensions=tuple(sorted(str(k) for k in extensions)),
        witness=witness,
        supplied_key_ids=_named_by_records(candidates, result.records),
        witness_receipts=[
            {
                "ts_url": w.ts_url,
                "binding": w.binding,
                "status": w.status,
                "reason": w.reason,
                "registration_time": w.registration_time,
                "registration_time_reason": w.registration_time_reason,
            }
            for w in result.witness_receipts
        ],
    )
