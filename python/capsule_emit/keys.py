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
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

__all__ = [
    "signer_public_keys",
    "load_all_public_keys",
    "public_key_from_raw",
    "load_public_key",
    "load_public_keys",
    "producer_key_id",
    "public_key_path",
    "record_public_key",
    "thumbprints",
    "ledger_public_keys",
    "verify_producer",
]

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


def thumbprints(key: bytes) -> tuple[str, ...]:
    """The hex COSE Key Thumbprints an ML-DSA ``key`` can be named by in a
    ``key_id`` (SHA-256, and SHA-384 under CNSA 2.0); ``()`` for Ed25519, whose
    ``key_id`` is the key."""
    from agent_action_capsule import cosekey

    return tuple(cosekey.thumbprint(found, alg).hex() for found in cose_keys([key]) for alg in ("sha256", "sha384"))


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
    """The one raw public key in a PEM SubjectPublicKeyInfo file."""
    found = load_public_keys(path)
    if len(found) != 1:
        raise ValueError(f"{os.fspath(path)}: holds {len(found)} public keys, not one")
    return found[0]


def load_public_keys(path: str | os.PathLike) -> tuple[bytes, ...]:
    """Every raw public key in a file of PEM SubjectPublicKeyInfo blocks.
    ``ValueError`` for a file with none, or with anything else in it."""
    with open(path, "rb") as fh:
        data = fh.read()
    refused = f"{os.fspath(path)}: not an Ed25519 or ML-DSA public key"
    blocks = [part + _END for part in data.split(_END)]
    if blocks.pop().strip() != _END or not blocks:  # text after the last block
        raise ValueError(refused)
    return tuple(_load_block(block, refused) for block in blocks)


_END = b"-----END PUBLIC KEY-----"


def _load_block(data: bytes, refused: str) -> bytes:
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    try:
        key = load_pem_public_key(data)
    except UnsupportedAlgorithm as exc:
        raise ValueError(f"{refused} this cryptography build can read") from exc
    except ValueError as exc:  # not a public key, a private one included
        raise ValueError(refused) from exc
    # By type, not length: an X25519 key is 32 bytes too.
    if not type(key).__name__.startswith(("Ed25519", "MLDSA", "_Ed25519", "_MLDSA")):
        raise ValueError(refused)
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return checked_keys([raw])[0]


def public_key_path(key_path: str | os.PathLike) -> Path:
    """Where the public keys of the private key file ``key_path`` are kept:
    ``x.pem`` has ``x.pub.pem``."""
    # Where the key file really is: a symlinked key is signed with, and its
    # public keys are kept, beside its target, for writers and readers alike.
    path = Path(os.path.realpath(key_path))
    stem = path.name[: -len(".pem")] if path.name.endswith(".pem") else path.name
    return path.with_name(stem + ".pub.pem")


def load_all_public_keys(paths: Iterable[str | os.PathLike]) -> tuple[bytes, ...]:
    """Every public key in each of ``paths``: a file may hold several, as a
    ``.pub.pem`` does after a rotation."""
    return tuple(key for path in paths for key in load_public_keys(path))


def record_public_key(key_path: str | os.PathLike, public_key: Any) -> None:
    """Add ``public_key`` to the public key file beside ``key_path``
    (:func:`_record_public_key`), under a lock shared by every process that
    writes that file, so two signers adding their keys together keep both."""
    path = public_key_path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        import fcntl
    except ImportError:  # no flock here: the write is still atomic, not merged under a lock
        _record_public_key(key_path, public_key)
        return
    # The lock is on the directory, so no lock file is left beside the keys.
    # Another writer holds it only for a read and a rename; waiting is bounded,
    # so a publish can never stall an append (OSError, which the caller reports).
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        deadline = time.monotonic() + 2.0
        while True:
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise OSError(f"{path}: another process is writing its public keys") from None
                time.sleep(0.01)
        _record_public_key(key_path, public_key)
    finally:
        os.close(directory)  # closing releases the lock


def _record_public_key(key_path: str | os.PathLike, public_key: Any) -> None:
    """Add ``public_key`` (a ``cryptography`` public key object) to the file
    beside ``key_path``, keeping the keys already there, so records signed
    before a rotation still verify. Only public keys are read or written: the
    file is parsed strictly and rewritten from its parsed keys, and a file that
    holds anything else (a private key, say) is left alone with ``ValueError``.
    A key already there is not added twice."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    if not hasattr(public_key, "public_bytes") or hasattr(public_key, "private_bytes"):
        raise TypeError("record_public_key takes a public key")
    new_raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    path = public_key_path(key_path)
    try:
        held = list(load_public_keys(path))
    except FileNotFoundError:
        held = []
    if new_raw in held:
        return
    blocks = []
    for raw in [*held, new_raw]:
        key = public_key_from_raw(raw)
        blocks.append(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(b"".join(blocks))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def public_key_from_raw(raw: bytes) -> Any:
    """A ``cryptography`` public key object for ``raw``, of the kind its length
    names (Ed25519, ML-DSA-65 or ML-DSA-87)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    if len(raw) == ED25519_KEY_SIZE:
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    from cryptography.hazmat.primitives.asymmetric import mldsa

    kinds = {1952: mldsa.MLDSA65PublicKey, 2592: mldsa.MLDSA87PublicKey}
    return kinds[len(raw)].from_public_bytes(raw)


def signer_public_keys(signer: Any) -> tuple[bytes, ...]:
    """The public keys of a signer's key file (it keeps those of earlier keys)
    and its current key. ``signer`` may be the signer, its checkpoint adapter,
    or the bound ``sign`` method of either; anything else gives ``()``."""
    for _ in range(3):
        inner = getattr(signer, "__self__", None) or getattr(signer, "_signing_signer", None)
        if inner is None:
            break
        signer = inner
    found: list[bytes] = []
    path = getattr(signer, "_path", None)
    if path is not None:
        try:
            found.extend(load_public_keys(public_key_path(path)))
        except (OSError, ValueError):
            pass
    public_key = getattr(signer, "public_key", None)
    if isinstance(public_key, bytes):
        found.append(public_key)
    return tuple(dict.fromkeys(found))


def ledger_public_keys(ledger_path: str | os.PathLike) -> tuple[bytes, ...]:
    """The public keys capsule-emit wrote beside the signing key of the ledger
    at ``ledger_path`` (its default key, and ``CAPSULE_SIGNING_KEY_PATH``). They
    resolve ML-DSA signatures only. ``()`` when there are none, or when a file
    cannot be read."""
    from ._locator import is_url
    from .signing import SIGNING_KEY_PATH_ENV_VAR, _default_key_path

    given = os.environ.get(SIGNING_KEY_PATH_ENV_VAR)
    key_files = [Path(given)] if given else []
    if not is_url(ledger_path):
        key_files.append(_default_key_path(ledger_path))
    found: list[bytes] = []
    for key_file in key_files:
        try:
            found.extend(load_public_keys(public_key_path(key_file)))
        except (OSError, ValueError):
            continue
    return tuple(dict.fromkeys(found))
