# SPDX-License-Identifier: Apache-2.0
"""Which public keys a checkpoint is verified under.

An Ed25519 checkpoint carries its key. An ML-DSA one names it by thumbprint,
so it verifies only under a public key the reader holds, bound to the log the
checkpoint names. Such a key resolves the signature; it does not say whose it
is. Verification is checkpointed-local-log's.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .keys import _ML_DSA_ALGORITHMS

__all__ = [
    "bundle_checkpoint_keys",
    "checkpoint_trust",
    "is_ml_dsa_statement",
    "statement_checkpoint_keys",
    "verify_record",
    "verify_statement",
]


def checkpoint_trust(log_id: str, keys: Iterable[bytes]) -> list:
    """The ML-DSA keys in ``keys`` as trusted keys of the log ``log_id``."""
    found = [bytes(k) for k in keys if len(k) in _ML_DSA_ALGORITHMS]
    if not found:
        return []
    from cll.checkpoint.sigprofile import TrustedKey

    return [TrustedKey(log_id, _ML_DSA_ALGORITHMS[len(k)], k) for k in found]


def statement_checkpoint_keys(statement: bytes, keys: Iterable[bytes]) -> list | None:
    """``checkpoint_keys=`` for agent-action-capsule's bundle calls over the
    checkpoint ``statement``: the ML-DSA keys in ``keys`` bound to its log, when
    it is signed with ML-DSA and some key fits; else ``None``. An Ed25519
    checkpoint carries its key, and giving trusted keys would replace that."""
    log_id = _ml_dsa_log_id(statement)
    trusted = checkpoint_trust(log_id, keys) if log_id else []
    return trusted or None


def bundle_checkpoint_keys(bundle: Any, keys: Iterable[bytes]) -> list | None:
    """:func:`statement_checkpoint_keys` for an Evidence Bundle's own
    ``checkpoint.cose``; ``None`` for anything unreadable."""
    import base64

    try:
        encoded = bundle["checkpoint"]["cose"]
        return statement_checkpoint_keys(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)), keys)
    except Exception:  # noqa: BLE001 -- unreadable means no key to offer
        return None


def verify_statement(statement: bytes, keys: Iterable[bytes] = ()) -> Any:
    """``cll``'s ``verify_checkpoint_cose_offline``, trying ``keys`` when the
    statement is signed with ML-DSA."""
    from cll.checkpoint import verify_checkpoint_cose_offline

    checked = verify_checkpoint_cose_offline(statement)
    if checked.ok:
        return checked
    log_id = _ml_dsa_log_id(statement)
    trusted = checkpoint_trust(log_id, keys) if log_id else []
    return verify_checkpoint_cose_offline(statement, trusted_keys=trusted) if trusted else checked


def verify_record(checkpoint: Any, keys: Iterable[bytes] = ()) -> bool:
    """``cll``'s ``verify_checkpoint_signature_offline``, trying ``keys`` when
    the checkpoint's own key does not verify it."""
    from cll.checkpoint import verify_checkpoint_signature_offline

    if verify_checkpoint_signature_offline(checkpoint):
        return True
    trusted = checkpoint_trust(checkpoint.log_id, keys)
    return bool(trusted) and verify_checkpoint_signature_offline(checkpoint, trusted_keys=trusted)


def is_ml_dsa_statement(statement: bytes) -> bool:
    """Whether the checkpoint ``statement`` says it is signed with ML-DSA."""
    return _ml_dsa_log_id(statement) is not None


def _ml_dsa_log_id(statement: bytes) -> str | None:
    """The log an ML-DSA statement names, read before verification only to
    bind the candidate keys to it; ``None`` for anything else."""
    import cbor2

    try:
        protected = cbor2.loads(cbor2.loads(statement).value[0])
        if protected.get(1) not in _ML_DSA_ALGORITHMS.values():
            return None
        issuer = protected.get(15, {}).get(1)
        return issuer.decode() if isinstance(issuer, bytes) else issuer
    except Exception:  # noqa: BLE001 -- an unreadable statement has no key to try
        return None
