# SPDX-License-Identifier: Apache-2.0
"""Public keys a reader brings to verify a Producer Envelope.

An Ed25519 envelope carries its key in ``kid``. An ML-DSA one names its key by
thumbprint, so the reader supplies the key, as raw public key bytes whose
length names the algorithm. A supplied key only resolves a signature: whether
the signer is trusted is a separate check. Verification is
agent-action-capsule's.
"""
from __future__ import annotations

import os
from collections.abc import Iterable
from typing import Any

__all__ = ["load_public_key", "producer_key_id", "verify_producer"]

ED25519_KEY_SIZE = 32
# Raw ML-DSA public key size -> COSE algorithm.
_ML_DSA_ALGORITHMS = {1952: -49, 2592: -50}
KEY_SIZES = frozenset({ED25519_KEY_SIZE, *_ML_DSA_ALGORITHMS})


def checked_keys(keys: Iterable[bytes]) -> tuple[bytes, ...]:
    """``keys`` copied; ``ValueError`` for one that is not an Ed25519,
    ML-DSA-65 or ML-DSA-87 public key by its length."""
    given = tuple(keys)
    # Checked before the copy: bytes(1952) would be an all-zero "key".
    if not all(isinstance(k, (bytes, bytearray, memoryview)) for k in given):
        raise ValueError("a public key is bytes")
    copied = tuple(bytes(k) for k in given)
    if any(len(k) not in KEY_SIZES for k in copied):
        raise ValueError("a public key is 32 (Ed25519), 1952 (ML-DSA-65) or 2592 (ML-DSA-87) bytes")
    return copied


def cose_keys(keys: Iterable[bytes]) -> list:
    """The ML-DSA keys in ``keys`` as agent-action-capsule candidates. An
    Ed25519 key needs none: its envelope carries it."""
    found = [bytes(k) for k in keys if len(k) in _ML_DSA_ALGORITHMS]
    if not found:
        return []
    from agent_action_capsule import cosekey

    return [cosekey.Key(cosekey.KTY_AKP, _ML_DSA_ALGORITHMS[len(k)], 0, k) for k in found]


def verify_producer(capsule_id: str, envelope: bytes, keys: Iterable[bytes] = ()) -> Any:
    """agent-action-capsule's ``verify_producer_envelope``, with ``keys`` as
    its candidates."""
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    candidates = cose_keys(keys)
    if candidates:
        return verify_producer_envelope(capsule_id, envelope, candidates)
    return verify_producer_envelope(capsule_id, envelope)


def producer_key_id(result: Any) -> str:
    """The ``key_id`` a verified envelope's line carries: the raw Ed25519
    public key, or the ML-DSA envelope's ``kid`` (the key's thumbprint)."""
    if getattr(result, "alg", -8) == -8:
        return result.public_key.hex()
    return result.kid.hex()


def failure_detail(result: Any) -> str:
    """Why a result is not ``ok``, an unchecked signature included."""
    return ",".join(f.code for f in result.findings) or str(getattr(result, "detail", "") or "not verified")


def load_public_key(path: str | os.PathLike) -> bytes:
    """The raw public key in a PEM SubjectPublicKeyInfo file."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    refused = f"{os.fspath(path)}: not an Ed25519 or ML-DSA public key"
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        key = load_pem_public_key(data)
    except UnsupportedAlgorithm as exc:
        raise ValueError(f"{refused} this cryptography build can read") from exc
    # By type, not length: an X25519 key is 32 bytes too.
    if not type(key).__name__.startswith(("Ed25519", "MLDSA", "_Ed25519", "_MLDSA")):
        raise ValueError(refused)
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return checked_keys([raw])[0]
