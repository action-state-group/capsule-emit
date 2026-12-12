# SPDX-License-Identifier: Apache-2.0
"""The producer :class:`Signer` seam — ``seal()``'s real signing surface.

Since 0.5.0 every capsule minted by ``seal()``/``received()`` (standalone or
composed via a slot wrapper -- ``capsule_emit.core._emit_capsule``) carries a
cryptographic proof over its ``capsule_id`` plus the ``key_id`` that
produced it -- this is the
*self-attested* rung of the ladder: "your key,
your claim". It is what a lone producer has *before* any witness or anchor
ever sees the record, and it is what upgrades in place as checkpoints get
witnessed (see ``capsule_emit.witness``) -- a different, heavier layer that
signs MMR checkpoint digests, not capsule content, and is not this module.

**draft-04 reversal (2026-08-24).** The producer proof
is a **COSE_Sign1 envelope** over the raw 32-byte ``capsule_id`` digest (the
frozen AAC producer-envelope profile: ``alg`` ML-DSA-65 for a new key, with
the key's COSE Key Thumbprint as ``kid``; an existing Ed25519 key signs EdDSA
with the raw 32-byte public key as ``kid``; ML-DSA-87 is opt-in;
``content_type`` ``application/agent-action-capsule-id``, empty unprotected
map) -- reusing ``scitt_cose.cose_sign1`` for
the COSE/CBOR machinery (boundary rule: no hand-rolled COSE). ``capsule_id``
itself is signer-independent again: computed over the signature-free payload
(see ``capsule_emit.canonicalization``), the same for any signer over
identical content, exactly as pre-#94. ``capsule["signature"]`` now carries
the hex-encoded COSE_Sign1 envelope (previously a bare 64-byte Ed25519
signature); ``capsule["key_id"]`` is unchanged (the raw public key, hex).
Both fields are added to the capsule dict *after* ``capsule_id`` is computed
and are never part of its preimage (see ``capsule_emit.canonicalization``'s
``_LOCAL_ONLY_FIELDS``) -- no fold-in, no exclusion-hack recompute dance.

**Signer protocol.** ``sign(payload: bytes) -> (signature, key_id)`` -- a
single atomic call returning a hex-encoded signature paired with the
hex-encoded id of the key that produced it. This is the stable public API's shape
verbatim, and it is atomic on purpose: an earlier draft split this into
``sign(payload) -> str`` plus a separately-read mutable ``key_id``
attribute, which let a ``rotate()`` land between the two reads and mint a
capsule signed by the OLD key but labeled with the NEW ``key_id``. Returning
both from one call makes that pairing correct by construction -- there is no
window between "which key signed" and "which key_id got recorded" for a
concurrent rotation to land in. KMS/HSM/TPM signers are just other
implementations of this protocol -- ``capsule_emit`` never imports one
concretely, matching the public API's "custody is pluggable at the one
seam custody flows through" (§7d). This generic ``sign()`` stays the
protocol's one REQUIRED method, used verbatim for producer signing by any
``Signer`` that does not additionally implement the OPTIONAL
``sign_envelope(payload: bytes) -> (envelope, key_id)`` capability below --
its output is stored as-is (a documented escape hatch for a bring-your-own
signer that predates this profile, or chooses not to implement it); it
simply will not verify as a conformant COSE_Sign1 envelope, which
:func:`verify_capsule_signature` reports honestly (``False``), same as any
other malformed/foreign signature.

**Default implementation.** :class:`LocalKeypairSigner` -- a persisted
keypair (ML-DSA-65 unless the key file or the caller says otherwise),
auto-generated on first use and written to disk (PKCS8 PEM, mode 0600) so the
SAME key signs every capsule across process restarts. For Ed25519 ``key_id``
is the raw public key, so a verifier needs nothing but the capsule (see
:func:`verify_capsule_signature`); for ML-DSA it is the key's thumbprint, and
the public key is written beside the key file (``<key>.pub.pem``).
It implements ``sign()`` (a bare signature -- used by
the unrelated checkpoint-signing path, see ``capsule_emit.witness``'s
``_PersistedCheckpointSigner``, and by ``rotate()``'s key-binding receipt),
``sign_envelope()`` (a real COSE_Sign1 producer envelope, used for producer
signing -- see :func:`sign_producer_envelope`), AND
``sign_cose_statement()`` (a generic SCITT Signed Statement with caller-
supplied content type and CWT ``iss``/``sub`` claims -- used by
``capsule_emit.checkpoint.cose_wire`` to put a CLL checkpoint on the wire).

**Persistence path.** One key per ledger by default -- ``<ledger>.signing_key.pem``
next to the ledger file, mirroring the per-ledger-path scoping
``capsule_emit.witness`` already uses for its own (unrelated) checkpoint
signer. Override with the ``signing_key_path=`` kwarg on ``seal()`` (threaded
through ``_emit_capsule``), or the ``CAPSULE_SIGNING_KEY_PATH`` env var, for a
single producer identity shared across ledgers.

**Rotation.** :meth:`LocalKeypairSigner.rotate` generates a new keypair and
returns a :class:`RotationRecord` binding old key to new: the OLD key signs
the NEW ``key_id``, so a party that already trusted the old key can verify
the succession without needing the old private key again ("the rotation record cites old key, new key, and the binding, so
identity survives rotation by construction"). Sealing that record as a
WHO-slot key-binding receipt is the caller's job -- this module only produces
the record; it does not seal one.
"""
from __future__ import annotations

import contextlib
import logging
import os
import tempfile
import threading
import warnings
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

from .keys import checked_keys, cose_keys, public_key_path, record_public_key, verify_producer

__all__ = [
    "Signer",
    "LocalKeypairSigner",
    "RotationRecord",
    "SIGNING_KEY_PATH_ENV_VAR",
    "resolve_signer",
    "sign_producer_envelope_with_key",
    "sign_producer_envelope",
    "AuthorshipVerdict",
    "verify_capsule_signature",
    "verify_capsule_signature_tristate",
    "verify_store_signed",
]

#: Overrides the default per-ledger key path with one shared producer
#: identity. ``seal(..., signing_key_path=...)`` takes precedence over this.
SIGNING_KEY_PATH_ENV_VAR = "CAPSULE_SIGNING_KEY_PATH"


class Signer(Protocol):
    """``seal()``'s signing seam. Any object with
    a ``sign(payload: bytes) -> (signature, key_id)`` method: signs arbitrary
    bytes and atomically returns the hex-encoded signature together with the
    hex-encoded id of the key that produced it, so a caller never reads
    ``key_id`` as a step separate from the signature it labels.

    A signer MAY additionally implement ``sign_envelope(payload: bytes) ->
    (envelope, key_id)`` -- same atomic-pair contract, but ``envelope`` is a
    hex-encoded COSE_Sign1 producer envelope over ``payload`` rather than a
    bare signature (see :func:`sign_producer_envelope`, which duck-types this
    capability and falls back to ``sign()`` when absent).
    """

    def sign(self, payload: bytes) -> tuple[str, str]: ...


@dataclass(frozen=True)
class RotationRecord:
    """Binds a retired key to its successor -- the substrate for a §7a
    key-binding WHO-slot receipt. ``binding_signature`` is the OLD key's
    signature over the NEW ``key_id`` (ascii-encoded)."""

    old_key_id: str
    new_key_id: str
    binding_signature: str


def _pem_private_bytes(key) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def _load_pem_private_key(data: bytes):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return load_pem_private_key(data, password=None)


def _public_bytes(key) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


#: The algorithm of a key generated for a missing key file. An existing key
#: file keeps its own.
DEFAULT_ALGORITHM = "ML-DSA-65"

# The Producer Envelope algorithms, by the names scitt_cose signs them under.
_COSE_ALGORITHMS = {"EdDSA": -8, "ML-DSA-65": -49, "ML-DSA-87": -50}


def _private_key_class(algorithm: str):
    # cryptography is imported per algorithm, so Ed25519 needs no ML-DSA support.
    if algorithm == "EdDSA":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric import mldsa

    return mldsa.MLDSA65PrivateKey if algorithm == "ML-DSA-65" else mldsa.MLDSA87PrivateKey


def _key_algorithm(key) -> str | None:
    """The Producer Envelope algorithm a private key signs, or ``None``."""
    for algorithm in _COSE_ALGORITHMS:
        try:
            key_class = _private_key_class(algorithm)
        except ImportError:
            continue
        if isinstance(key, key_class):
            return algorithm
    return None


def _mldsa_cose_key(algorithm: str, public_key: bytes):
    from agent_action_capsule import cosekey

    return cosekey.Key(cosekey.KTY_AKP, _COSE_ALGORITHMS[algorithm], 0, public_key)


def _key_id(algorithm: str, public_key: bytes, *, cnsa2: bool = False) -> bytes:
    """The envelope ``kid``: the raw Ed25519 public key, or the RFC 9679 COSE
    Key Thumbprint of an ML-DSA key (SHA-384 under CNSA 2.0, else SHA-256)."""
    if cnsa2 and algorithm != "ML-DSA-87":
        raise ValueError("the CNSA 2.0 profile needs an ML-DSA-87 key")
    if algorithm == "EdDSA":
        return public_key
    from agent_action_capsule import cosekey

    return cosekey.thumbprint(_mldsa_cose_key(algorithm, public_key), "sha384" if cnsa2 else "sha256")


def _sign_ml_dsa_statement(
    payload: bytes, algorithm: str, private_key_pem: bytes, *, kid: bytes, content_type: str, claims: dict
) -> bytes:
    """``build_signed_statement``'s statement with a deterministically encoded
    protected header, which the ML-DSA checkpoint profile (CLL -03) requires
    and scitt-cose's builder does not give: it keeps the order the members
    were set in, so they are set here in the encoded order."""
    import cbor2
    from scitt_cose.cose_sign1 import sign_sign1

    ordered = dict(sorted(claims.items(), key=lambda item: cbor2.dumps(item[0], canonical=True)))
    protected = {1: _COSE_ALGORITHMS[algorithm], 3: content_type, 4: kid, 15: ordered}
    return sign_sign1(payload, alg=algorithm, private_key_pem=private_key_pem, protected=protected, unprotected={})


def _self_check_mldsa(capsule_id: str, envelope: bytes, algorithm: str, public_key: bytes) -> None:
    """Verify an ML-DSA envelope with agent-action-capsule, with the signer's
    own key as the one candidate. Raises when it does not verify, including
    when this runtime cannot check the signature."""
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    from .produce.verify import EnvelopeVerificationError

    result = verify_producer_envelope(capsule_id, envelope, [_mldsa_cose_key(algorithm, public_key)])
    if not result.ok:
        raise EnvelopeVerificationError(result)


class LocalKeypairSigner:
    """Zero-config default producer signer: a persisted keypair, ML-DSA-65
    unless the key file or the caller says otherwise.

    Auto-generates a fresh keypair the first time ``key_path`` does not
    exist, and persists it immediately so a second signer pointed at the
    same path -- in this process or a later one -- loads the identical key.

    ``algorithm`` (``"ML-DSA-65"``, ``"ML-DSA-87"`` or ``"EdDSA"``) chooses
    the key to generate; omitted, a new key is ML-DSA-65. An existing key file
    decides the algorithm, and asking for a different one raises.
    ``cnsa2=True`` selects the CNSA 2.0 profile (ML-DSA-87 only), whose
    ``kid`` is the SHA-384 thumbprint. It is not stored in the key file, so
    pass it each time the key is loaded: ``signing_key_path=`` and
    ``CAPSULE_SIGNING_KEY_PATH`` load a key without it, so a CNSA 2.0
    producer passes ``signer=``. Because the profile is chosen per load, one
    ML-DSA-87 key can appear under two ``key_id`` values.

    ``key_id`` is the envelope ``kid``, hex-encoded: for Ed25519 the raw
    public key, which a verifier reconstructs from the record; for ML-DSA the
    key's thumbprint, and a verifier also needs the public key. It is written
    to ``<key>.pub.pem`` beside the key file, with one block per key across
    :meth:`rotate`; ledger readers pick it up, and library calls take it as
    ``keys=``. Evidence Request replies and refusals are Ed25519 only.

    One signer object owns a key path: a second one rotating the same file is
    not detected.
    """

    def __init__(
        self, key_path: str | os.PathLike, *, algorithm: str | None = None, cnsa2: bool = False
    ) -> None:
        if algorithm is not None and algorithm not in _COSE_ALGORITHMS:
            raise ValueError(f"algorithm must be one of {sorted(_COSE_ALGORITHMS)}, not {algorithm!r}")
        # A symlinked key is signed with, and replaced on rotation, at its target.
        self._path = Path(os.path.realpath(key_path))
        self._lock = threading.Lock()
        self._cnsa2 = cnsa2
        if self._path.exists():
            key = _load_pem_private_key(self._path.read_bytes())
        else:
            wanted = algorithm or DEFAULT_ALGORITHM
            new_key = _private_key_class(wanted).generate()
            # Everything that can refuse the choice runs before a key is written.
            _key_id(wanted, _public_bytes(new_key), cnsa2=cnsa2)
            key = self._create(new_key)
        found = _key_algorithm(key)
        if found is None:
            raise ValueError(f"{self._path} holds a key that cannot sign a Producer Envelope")
        if algorithm is not None and found != algorithm:
            raise ValueError(f"{self._path} holds an {found} key, not {algorithm}")
        self._use(key, found)
        self._publish_public_key()

    def _publish_public_key(self) -> None:
        """An ML-DSA envelope names its key only by thumbprint, so verifiers
        need the public key: keep it beside the key file. An Ed25519 envelope
        carries its own. A key file in a read-only place keeps signing."""
        if self.algorithm == "EdDSA":
            return
        try:
            record_public_key(self._path, self._private_key.public_key())
        except (OSError, ValueError) as exc:
            warnings.warn(f"could not write the public key beside {self._path}: {exc}", stacklevel=3)

    def _carry_public_keys(self, old_path: Path) -> None:
        """A key moved to a new file brings the public keys of the old one, so
        records signed before the rotation still resolve beside the new key."""
        from .keys import load_public_keys, public_key_from_raw

        try:
            held = load_public_keys(public_key_path(old_path))
        except (OSError, ValueError):
            return
        for raw in held:
            try:
                record_public_key(self._path, public_key_from_raw(raw))
            except (OSError, ValueError) as exc:
                warnings.warn(f"could not carry the public keys beside {old_path}: {exc}", stacklevel=3)
                return

    def _use(self, key, algorithm: str) -> None:
        public_key = _public_bytes(key)
        key_id = _key_id(algorithm, public_key, cnsa2=self._cnsa2).hex()
        self._private_key = key
        self.algorithm = algorithm
        self.public_key = public_key
        self.key_id = key_id

    def _create(self, key):
        """Persist a new key without ever replacing one
        (``ledger_store.publish_new_file``), which fails if a key appeared meanwhile (another
        process, or ``capsule-emit ledger import`` copying the old ledger's key).
        Then that key is used instead, so two writers never sign as different
        producers for one ledger."""
        from .ledger_store import publish_new_file

        self._path.parent.mkdir(parents=True, exist_ok=True)
        if publish_new_file(self._path, _pem_private_bytes(key)):
            return key
        return _load_pem_private_key(self._path.read_bytes())

    def _persist(self, key, path: Path) -> None:
        """Replace the key file at ``path`` with ``key`` (rotation): a fresh, exclusive
        temp file beside it (never a fixed name another writer could fill),
        fsynced, then renamed over the key."""
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(_pem_private_bytes(key))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def sign(self, payload: bytes) -> tuple[str, str]:
        """Sign ``payload`` and return ``(signature, key_id)`` as one atomic
        pair, both read under the same lock ``rotate()`` swaps them under --
        so a rotation landing concurrently can never pair a signature from
        one key with the ``key_id`` of another.

        Returns a bare signature (hex; 64 bytes for Ed25519) -- used as-is by
        callers that need a raw signature over arbitrary bytes: the
        unrelated checkpoint-signing path (``capsule_emit.witness``'s
        ``_PersistedCheckpointSigner``) and ``rotate()``'s key-binding
        receipt. Producer capsule signing uses :meth:`sign_envelope`
        instead -- see :func:`sign_producer_envelope`.
        """
        with self._lock:
            key = self._private_key
            key_id = self.key_id
        return key.sign(payload).hex(), key_id

    def sign_envelope(self, payload: bytes) -> tuple[str, str]:
        """Build a COSE_Sign1 producer envelope over ``payload`` (the raw
        32-byte ``capsule_id`` digest -- the frozen AAC producer-envelope
        profile) and return ``(envelope_hex, key_id)`` as one atomic pair,
        for the same reason :meth:`sign` does: both are read from the SAME
        lock-protected snapshot of this signer's key, so a concurrent
        ``rotate()`` can never pair an envelope signed by one key with
        another key's ``key_id``.

        Reuses ``scitt_cose.cose_sign1.sign_sign1`` for the COSE/CBOR
        machinery (boundary rule: no hand-rolled COSE) -- this signer has
        direct access to its own private key, unlike an arbitrary
        bytes-in/bytes-out :class:`Signer`, so it can build a real,
        cross-verifiable envelope in one atomic step. See
        :func:`sign_producer_envelope` for the generic-signer fallback.
        """
        envelope, key_id, _ = self.sign_envelope_with_key(payload)
        return envelope, key_id

    def sign_envelope_with_key(self, payload: bytes) -> tuple[str, str, bytes]:
        """:meth:`sign_envelope` plus the public key that verifies it, all
        three from one snapshot of this signer's key."""
        from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
        from scitt_cose.cose_sign1 import sign_sign1

        with self._lock:
            key = self._private_key
            key_id = self.key_id
            algorithm = self.algorithm
            public_key = self.public_key
        protected = {3: CAPSULE_ID_MEDIA_TYPE, 4: bytes.fromhex(key_id)}
        envelope = sign_sign1(
            payload,
            alg=algorithm,
            private_key_pem=_pem_private_bytes(key),
            protected=protected,
            unprotected={},
        )
        if algorithm != "EdDSA":
            _self_check_mldsa(payload.hex(), envelope, algorithm, public_key)
        return envelope.hex(), key_id, public_key

    def sign_cose_statement(
        self,
        payload: bytes,
        *,
        content_type: str,
        issuer: str,
        subject: str,
        extra_cwt_claims: dict | None = None,
    ) -> bytes:
        """Build a generic SCITT Signed Statement (COSE_Sign1) over
        ``payload``, with this signer's key as ``kid`` and CWT ``iss``/
        ``sub`` identity claims in the protected header -- the profile
        ``capsule_emit.checkpoint.cose_wire`` uses to put a CLL checkpoint on
        the wire, and any future caller wanting
        the same signed-statement shape over a different payload/claims.

        Reuses ``scitt_cose.statement.build_signed_statement`` for the
        COSE/CBOR machinery (boundary rule: no hand-rolled COSE) --
        unlike :meth:`sign_envelope` (the fixed AAC producer-envelope
        profile: no CWT claims, a pinned content type), this is the
        general-purpose sibling: caller-supplied content type and CWT
        identity. Both share the same atomicity contract as :meth:`sign`/
        :meth:`sign_envelope`: the key and ``key_id`` are read together
        under one lock so a concurrent ``rotate()`` can never pair a
        statement signed by one key with another key's ``kid``.
        """
        from scitt_cose.statement import build_signed_statement

        with self._lock:
            key = self._private_key
            key_id = self.key_id
            algorithm = self.algorithm
        if self._cnsa2:
            # checkpointed-local-log 0.12 verifies no SHA-384 thumbprint.
            raise ValueError("a CNSA 2.0 key (SHA-384 thumbprint) cannot sign a checkpoint statement")
        if algorithm != "EdDSA":
            return _sign_ml_dsa_statement(
                payload,
                algorithm,
                _pem_private_bytes(key),
                kid=bytes.fromhex(key_id),
                content_type=content_type,
                claims={**(extra_cwt_claims or {}), 1: issuer, 2: subject},
            )
        return build_signed_statement(
            payload,
            alg="EdDSA",
            private_key_pem=_pem_private_bytes(key),
            issuer=issuer,
            subject=subject,
            content_type=content_type,
            extra_cwt_claims=extra_cwt_claims,
            kid=bytes.fromhex(key_id),
        )

    def rotate(self, key_path: str | os.PathLike | None = None) -> RotationRecord:
        """Generate a new keypair of the same algorithm, persist it (replacing
        the key at ``key_path``, or this signer's own path when omitted), and
        return the old-to-new :class:`RotationRecord`. After this call the
        signer signs with the NEW key. An ML-DSA record names its key only by
        thumbprint: read ``public_key`` before rotating and keep it for the
        verifiers of earlier records."""
        # One lock for the whole rotation: the binding is signed by the key
        # this signer replaces, and it moves to the new key only once that
        # key is on disk.
        with self._lock:
            old_key_id = self.key_id
            new_private_key = _private_key_class(self.algorithm).generate()
            new_key_id = _key_id(self.algorithm, _public_bytes(new_private_key), cnsa2=self._cnsa2).hex()
            binding_signature = self._private_key.sign(new_key_id.encode("ascii")).hex()
            new_path = Path(key_path) if key_path is not None else self._path
            if new_path.name.casefold().endswith(".pub.pem") or new_path.resolve() == public_key_path(self._path).resolve():
                raise ValueError(f"{new_path} is where the public keys of {self._path} are kept")
            self._persist(new_private_key, new_path)
            self._use(new_private_key, self.algorithm)
            old_path, self._path = self._path, new_path
            if new_path != old_path:
                self._carry_public_keys(old_path)
            self._publish_public_key()

        return RotationRecord(
            old_key_id=old_key_id,
            new_key_id=new_key_id,
            binding_signature=binding_signature,
        )


def _default_key_path(ledger_path: str | os.PathLike) -> Path:
    """``<ledger>.signing_key.pem``. A flat ledger keeps the spelling it was
    given, so a symlinked ``ledger.jsonl`` keeps its key; a ledger store uses
    its canonical path (``ledger_store.store_root``), so ``capsule-ledger/``
    and ``capsule-ledger`` share one key beside the directory, never inside
    it."""
    from .ledger_store import is_store_target, store_root

    if is_store_target(ledger_path):
        return Path(os.fspath(store_root(ledger_path)) + ".signing_key.pem")
    return Path(os.fspath(ledger_path) + ".signing_key.pem")


_cache_lock = threading.Lock()
_cache: dict[str, LocalKeypairSigner] = {}


def resolve_signer(
    ledger_path: str | os.PathLike,
    *,
    signer: Signer | None = None,
    key_path: str | os.PathLike | None = None,
) -> Signer:
    """The :class:`Signer` a ``seal()`` call actually signs with
    (:func:`_resolve_signer`), whose ML-DSA public key is also kept beside the
    ledger's own key file when it signs with another one, so that every reader
    that finds the ledger's public keys (``capsule_emit.keys.ledger_public_keys``)
    finds this one too. Only a public key is written."""
    found = _resolve_signer(ledger_path, signer=signer, key_path=key_path)
    _share_public_key(found, ledger_path)
    return found


def share_public_keys(ledger_path: str | os.PathLike, signer: Signer | None, keys: Iterable[bytes]) -> None:
    """Keep the ML-DSA public ``keys`` that just signed (what
    :func:`sign_producer_envelope_with_key` returned, so a rotation in between
    is not missed) beside the ledger's own key file, unless that is the key
    file ``signer`` signs with, whose public keys are already there."""
    from ._locator import is_url
    from .keys import _ML_DSA_ALGORITHMS, public_key_from_raw

    if is_url(ledger_path):
        return
    default = _default_key_path(ledger_path)
    own = getattr(signer, "_path", None)  # a bring-your-own signer has no key file here
    if own is not None and public_key_path(default) == public_key_path(own):
        return
    for public_key in keys:
        if len(public_key) not in _ML_DSA_ALGORITHMS:
            continue
        marker = (os.path.realpath(default), bytes(public_key))
        if marker in _shared_keys and public_key_path(default).exists():
            continue
        try:
            record_public_key(default, public_key_from_raw(bytes(public_key)))
        except (OSError, ValueError) as exc:
            # Logged, not warned: the append does not depend on this file, and a
            # warnings filter that raises must not abort it.
            logging.getLogger(__name__).warning("could not write the public key beside %s: %s", default, exc)
            return
        _shared_keys.add(marker)


_shared_keys: set = set()


def _share_public_key(signer: Signer, ledger_path: str | os.PathLike) -> None:
    public_key = getattr(signer, "public_key", None)
    if isinstance(public_key, bytes):
        share_public_keys(ledger_path, signer, (public_key,))


def _resolve_signer(
    ledger_path: str | os.PathLike,
    *,
    signer: Signer | None = None,
    key_path: str | os.PathLike | None = None,
) -> Signer:
    """Resolve the :class:`Signer` a ``seal()`` call actually signs with.

    Precedence: an explicit ``signer=`` object wins outright (bring your own
    KMS/HSM); else an explicit ``key_path=``; else ``CAPSULE_SIGNING_KEY_PATH``;
    else a key file next to ``ledger_path``. The resolved
    :class:`LocalKeypairSigner` is cached per resolved key path so repeated
    ``seal()`` calls against the same ledger reuse one signer object instead
    of re-reading the key file every time.
    """
    if signer is not None:
        return signer
    from ._locator import is_url

    if key_path is None and not os.environ.get(SIGNING_KEY_PATH_ENV_VAR) and is_url(ledger_path):
        from .ledger_store import LedgerLayoutError

        raise LedgerLayoutError(
            "a database ledger needs signer=, signing_key_path= or "
            f"{SIGNING_KEY_PATH_ENV_VAR}: no key file is made from a URL"
        )

    resolved_path = Path(
        key_path
        if key_path is not None
        else os.environ.get(SIGNING_KEY_PATH_ENV_VAR) or _default_key_path(ledger_path)
    ).resolve()
    cache_key = str(resolved_path)
    with _cache_lock:
        cached = _cache.get(cache_key)
        if cached is not None:
            return cached
    from .ledger_store import is_store_target

    store_key = key_path is None and not os.environ.get(SIGNING_KEY_PATH_ENV_VAR) and is_store_target(ledger_path)
    with contextlib.ExitStack() as stack:
        if store_key and not resolved_path.exists():
            # A store's default key is created only under the store's writer
            # lock (and rechecked inside it, by LocalKeypairSigner), so it
            # never races an import copying the old ledger's key into place.
            # _append_lock first, the order every append takes, so a thread in
            # this process appending meanwhile waits instead of meeting our
            # flock; both before _cache_lock, so the wait never blocks signer
            # resolution for other ledgers. Entered inside the ExitStack, so a
            # failure taking the flock releases _append_lock.
            from . import ledger as _ledger
            from .ledger_store import store_root

            root = store_root(ledger_path)
            root.parent.mkdir(parents=True, exist_ok=True)  # the lock sits beside the store
            stack.enter_context(_ledger._append_lock)
            stack.enter_context(_ledger._writer_lock(root, wait=True))
        stack.enter_context(_cache_lock)
        cached = _cache.get(cache_key)
        if cached is None:
            cached = _cache[cache_key] = LocalKeypairSigner(resolved_path)
        return cached


def sign_producer_envelope(signer: Signer, capsule_id: str) -> tuple[str, str]:
    """Sign ``capsule_id`` (lowercase hex) and return ``(envelope_hex,
    key_id)`` -- the frozen AAC producer-envelope profile: a COSE_Sign1
    envelope over the raw 32-byte digest (decoded from the lowercase-hex id,
    NOT its ASCII bytes).

    Signers implementing the optional ``sign_envelope`` capability (e.g.
    :class:`LocalKeypairSigner`) produce a real, cross-verifiable COSE_Sign1
    envelope. Other :class:`Signer` implementations fall back to the generic
    ``sign()`` contract verbatim -- see the module docstring's "Signer
    protocol" section for why that is a documented escape hatch, not a bug.
    """
    payload = bytes.fromhex(capsule_id)
    sign_envelope = getattr(signer, "sign_envelope", None)
    if callable(sign_envelope):
        return sign_envelope(payload)
    return signer.sign(payload)


def needs_public_key(capsule_id: str, envelope: str) -> bool:
    """Whether the hex ``envelope`` can only be verified with a public key from
    outside it, as an ML-DSA one."""
    try:
        checked = verify_producer(capsule_id, bytes.fromhex(envelope))
    except ValueError:  # not hex, so not an envelope
        return False
    return "envelope_key_unresolved" in [f.code for f in checked.findings]


def sign_producer_envelope_with_key(signer: Signer, capsule_id: str) -> tuple[str, str, tuple[bytes, ...]]:
    """:func:`sign_producer_envelope` plus the public key a writer needs to
    verify it, which only an ML-DSA envelope does. The envelope says so, not
    the signer's optional attributes. A signer with ``sign_envelope_with_key``
    gives the key that signed; any other gives its ``public_key``."""
    with_key = getattr(signer, "sign_envelope_with_key", None)
    public_key = None
    # Ed25519 keeps going through sign_envelope(), which wrappers hook.
    if callable(with_key) and getattr(signer, "algorithm", None) != "EdDSA":
        envelope, key_id, public_key = with_key(bytes.fromhex(capsule_id))
    else:
        envelope, key_id = sign_producer_envelope(signer, capsule_id)
    if not needs_public_key(capsule_id, envelope):
        return envelope, key_id, ()
    public_key = public_key or getattr(signer, "public_key", None)
    return envelope, key_id, (public_key,) if isinstance(public_key, bytes) else ()


class AuthorshipVerdict(str, Enum):
    """Three-state per-entry authorship verdict --
    the SAME shape already
    shipped for witness-stamp authenticity (see
    ``cll.checkpoint.emit.StampVerdict``, which folds in the self-hosted-TS
    pin case too): a claim, once made, is either upheld or a forgery: never
    is *absence* of a claim treated as forgery. Capsule-authorship and
    witness-stamp authenticity are different concepts living in different
    repos (``capsule_emit`` carries capsule vocabulary that
    ``cll``/``cll.checkpoint`` deliberately never does -- see
    ``capsule_emit.record_proof``'s module docstring), so this is a distinct enum
    rather than a re-exported one -- "one shared tri-state code path" here
    means every capsule-emit call site that must grade authorship
    (:func:`capsule_emit.record_proof.verify_record_proof`,
    :func:`verify_store_signed`) routes through the ONE function below
    (:func:`verify_capsule_signature_tristate`), not that the two repos
    share a Python class across the capsule/log boundary.
    """

    AUTHORED = "authored"
    """Claimed (``signature``+``key_id`` present) and the producer envelope
    verifies. The full self-attested authorship guarantee."""

    UNCLAIMED = "unclaimed"
    """No producer signature was ever claimed (``signature``/``key_id`` both
    absent -- e.g. a :func:`capsule_emit.surface.log` entry). NOT evidence of
    forgery -- the log-integrity guarantees (order, completeness,
    contemporaneity, tamper-evidence, witnessing) still hold from the CLL
    layer alone; only per-record *authorship* is unclaimed."""

    INVALID = "invalid"
    """Either a malformed claim (only one of ``signature``/``key_id``
    present) or a claim that was made and fails to verify -- forgery, or
    content/signature/key_id tampered after signing."""


def verify_capsule_signature_tristate(
    capsule: dict, *, keys: Iterable[bytes] = ()
) -> tuple[AuthorshipVerdict, list[str]]:
    """Grade a capsule's self-attested producer-authorship claim as one of
    THREE states. It raises only for a ``keys`` entry that is not a public
    key (``ValueError``); no capsule makes it raise. See :class:`AuthorshipVerdict` for the
    discipline this enforces: absence of a claim (``signature``/``key_id``
    both missing, e.g. a :func:`capsule_emit.surface.log` entry) is
    :attr:`AuthorshipVerdict.UNCLAIMED`, never :attr:`AuthorshipVerdict.INVALID`
    -- conflating the two would report a genuinely-unsigned, honestly-logged
    entry as forged.

    ``capsule["signature"]`` is a hex-encoded COSE_Sign1 envelope over the
    raw ``capsule_id`` digest (the frozen AAC producer-envelope profile);
    verification reuses ``agent_action_capsule.producer_envelope`` (which in
    turn reuses ``scitt_cose`` for the COSE/CBOR machinery -- boundary rule:
    no hand-rolled COSE). This proves "the holder of this key signed this
    exact ``capsule_id``"; it does NOT prove who that key belongs to (see the identity-binding layers for that), and it does
    NOT by itself prove ``capsule_id`` matches this capsule's carried value
    -- callers that read a carried ``capsule_id`` separately (e.g.
    ``capsule_emit.record_proof.verify_record_proof``) check that independently.

    ``capsule_id`` is signer-independent (draft-04 reversal):
    computed over the signature-free payload,
    excluding only ``capsule_id`` itself plus ``signature``/``key_id`` (see
    ``capsule_emit.canonicalization`` -- never folded in, so no strip-and-
    recompute dance is needed here; ``compute_capsule_id`` already excludes
    them, which is exactly what makes an absent-signature entry's
    ``capsule_id`` identical to what it would be once later signed).

    ``keys`` are raw public keys that resolve an ML-DSA envelope, whose
    ``key_id`` is the key's thumbprint (see :mod:`capsule_emit.keys`); they say
    nothing about trust. Without its key an ML-DSA record is ``INVALID``, and so
    is one this runtime cannot check.

    Returns ``(verdict, messages)`` -- ``messages`` is empty for
    :attr:`AuthorshipVerdict.AUTHORED` and :attr:`AuthorshipVerdict.UNCLAIMED`
    (nothing wrong to report), and carries a human-readable finding for
    :attr:`AuthorshipVerdict.INVALID`.
    """
    from agent_action_capsule.producer_envelope import verify_record_signature

    candidates = cose_keys(checked_keys(keys))
    verdict, messages = (
        verify_record_signature(capsule, candidates) if candidates else verify_record_signature(capsule)
    )
    messages = [
        f"{m}. The record's public key was not supplied: pass it in keys= "
        "(capsule-emit verify --public-key-file)"
        if "envelope_key_unresolved" in m
        else m
        for m in messages
    ]
    if verdict == "unchecked":  # no key or no ML-DSA backend: not verified, so never a pass
        return AuthorshipVerdict.INVALID, messages
    return AuthorshipVerdict(verdict), messages


def verify_capsule_signature(capsule: dict, *, keys: Iterable[bytes] = ()) -> bool:
    """Thin bool collapse of :func:`verify_capsule_signature_tristate` --
    ``True`` iff :attr:`AuthorshipVerdict.AUTHORED`. Every capsule minted by
    ``seal()``/``received()`` is always signed (0.5.0, no opt-out), so for
    that whole population this is equivalent to the pre-tristate behavior.
    Callers that must tell an honestly-unclaimed :func:`capsule_emit.surface.log`
    entry apart from a forged one -- :func:`capsule_emit.record_proof.verify_record_proof`,
    :func:`verify_store_signed` -- use the tristate function instead; this
    bool form flattens :attr:`AuthorshipVerdict.UNCLAIMED` and
    :attr:`AuthorshipVerdict.INVALID` together, which is exactly the
    conflation the tristate verdict fixes at those two
    call sites.
    """
    verdict, _ = verify_capsule_signature_tristate(capsule, keys=keys)
    return verdict is AuthorshipVerdict.AUTHORED


def verify_store_signed(
    records: list[dict], *, require_signature: bool = False, keys: Iterable[bytes] = ()
) -> list:
    """``agent_action_capsule.verify_store(records)``, plus the producer
    signature check that verifier deliberately never performs.

    ``agent_action_capsule.verify`` is the neutral Class 1 payload verifier
    (spec §6): its own docstring excludes "the COSE_Sign1 signature ...
    by reference" as substrate-verifier territory. ``capsule_emit``'s
    self-attested producer envelope (this module) is exactly that substrate
    layer for the self-attested rung -- it is a ``capsule_emit`` concept, not
    part of the neutral spec, so it does not belong inside
    ``agent_action_capsule`` itself. Every ``capsule-emit`` surface that
    renders a verify verdict (CLI ``verify``, ``ledger view``'s inline verify
    column, ``permalink``'s ``check_capsules``) must compose the two checks
    here rather than trust ``verify_store`` alone: ``verify_store`` only
    confirms ``capsule_id`` recomputes from the carried content -- it never
    checks that any cryptographic proof exists over it at all, so a wholly
    attacker-authored capsule (fabricated content, a self-consistent
    ``capsule_id``, no real signer behind it) reports VALID from that check
    alone. Only :func:`verify_capsule_signature` confirms a COSE_Sign1
    envelope genuinely verifies against ``capsule_id`` under the key named
    in ``key_id``.

    Mutates and returns the same ``VerificationResult`` list
    ``verify_store`` produces (``result.ok``/``result.findings`` gain the
    producer-authorship verdict) so every existing caller of ``verify_store``
    becomes a drop-in caller of this instead. Never raises.

    **Three-state, not two:** an
    entry with no producer signature at all (e.g. a
    :func:`capsule_emit.surface.log` entry) gets a ``severity="warning"``
    finding (``producer_signature_unclaimed``) that does NOT gate
    ``result.ok`` -- ``agent_action_capsule.contracts``'s own severity
    convention already treats ``"warning"`` as non-gating (see
    ``Finding``'s docstring), so this reuses that convention rather than
    inventing a new one. Only a claimed-and-failing signature
    (``producer_signature_invalid``, ``severity="error"``) gates ``ok``, the
    same as before.

    ``require_signature=True`` (capsule-emit#185) promotes
    ``producer_signature_unclaimed`` itself to ``severity="error"`` -- for
    ledgers whose producer always signs, an attacker who strips the
    ``signature``/``key_id`` envelope after tampering (recomputing
    ``capsule_id`` over the stripped content) should not get a quiet pass
    just because :func:`verify_capsule_signature_tristate` cannot
    distinguish "never signed" from "signature removed". This is opt-in,
    not the default: an honestly-unclaimed :func:`capsule_emit.surface.log`
    entry is a legitimate, expected shape for a mixed ledger, and demoting
    it to fatal by default would break that case.
    """
    from agent_action_capsule import Finding

    from .verification import verify_store

    keys = checked_keys(keys)
    results = verify_store(records)
    for record, result in zip(records, results):
        verdict, messages = verify_capsule_signature_tristate(record, keys=keys)
        cid = record.get("capsule_id", "<none>") if isinstance(record, dict) else "<none>"
        if verdict is AuthorshipVerdict.INVALID:
            result.findings.append(
                Finding(
                    code="producer_signature_invalid",
                    detail="; ".join(messages) or f"capsule_id={cid}: producer signature invalid",
                    severity="error",
                )
            )
        elif verdict is AuthorshipVerdict.UNCLAIMED:
            result.findings.append(
                Finding(
                    code="producer_signature_unclaimed",
                    detail=(
                        f"capsule_id={cid}: no producer signature present -- "
                        "log-verified, authorship not claimed"
                    ),
                    severity="error" if require_signature else "warning",
                )
            )
        result.ok = not any(f.severity == "error" for f in result.findings)
    return results
