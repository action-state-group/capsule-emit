# SPDX-License-Identifier: Apache-2.0
"""The storage-driver-free artifact record model.

A byte-compatible Python port of the Go module's ``artifact`` package and the
TypeScript ``./artifact`` subpath, following the shared contract in
``docs/artifact-store.md``. It verifies with the ``agent_action_capsule``
reference verifier rather than reimplementing Capsule or Producer Envelope
checks.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..keys import checked_keys, verify_producer

PAYLOAD_DIGEST = "model_attestation.compute_attestation.agent_input_digest"
AGENT_OUTPUT_DIGEST = "model_attestation.compute_attestation.agent_output_digest"
EFFECT_REQUEST_DIGEST = "effect.request_digest"
EFFECT_RESPONSE_DIGEST = "effect.response_digest"
DIGEST_FIELDS = frozenset({PAYLOAD_DIGEST, AGENT_OUTPUT_DIGEST, EFFECT_REQUEST_DIGEST, EFFECT_RESPONSE_DIGEST})

PRESENT = "present"
PURGED = "purged"
NEVER_RETAINED = "never_retained"

#: Record classes (the contract's ``class``). A store admits the two
#: non-default ones only when constructed with ``admit``.
CAPSULE = "capsule"
UNSIGNED_CAPSULE = "unsigned_capsule"
ENTRY = "entry"
OPT_IN_CLASSES = frozenset({UNSIGNED_CAPSULE, ENTRY})

MAX_ARTIFACTS = 64
MAX_ENVELOPE = 65_535
#: The unbound artifact a SQL ledger keeps an ML-DSA producer's public key in,
#: so a reader can resolve the signature without being given the key. A stored
#: contract (``docs/artifact-store.md``). It resolves; it never authorizes.
PRODUCER_KEY = "producer_public_key"
#: The default ``max_record_bytes`` and the largest a store accepts.
MAX_TOTAL = 8 * 1024 * 1024
MAX_RECORD_BYTES_CEILING = 256 * 1024 * 1024
_MAX_JSON_DEPTH = 1000

#: The ``record_type`` of a padding record (Evidence Layer -00, "What a
#: Checkpoint Reveals"): a log leaf that is not a Capsule. A store admits it
#: beside Capsules, so ``get`` can return one; a caller that needs a Capsule
#: checks ``record_type``.
PADDING_RECORD_TYPE = "padding"
#: A stored padding record's closed member set, as AAC's padding vectors pin it.
_PADDING_MEMBERS = frozenset({"capsule_id", "record_type", "epistemic_type", "store_nonce"})

NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
ID_PATTERN = re.compile(r"[0-9a-f]{64}")


def valid_name(value: object) -> bool:
    """Reports whether ``value`` is a valid namespace or artifact name."""
    return isinstance(value, str) and NAME_PATTERN.fullmatch(value) is not None


def valid_id(value: object) -> bool:
    """Reports whether ``value`` is 64 lowercase hex characters."""
    return isinstance(value, str) and ID_PATTERN.fullmatch(value) is not None


class ArtifactError(Exception):
    """A contract failure. ``code`` is one of the contract's error codes."""

    code = ""

    def __init__(self, message: str = "") -> None:
        super().__init__(message or self.code)


class InvalidError(ArtifactError):
    code = "invalid"


class ConflictError(ArtifactError):
    code = "conflict"


class NotFoundError(ArtifactError):
    code = "not_found"


class PurgedError(ArtifactError):
    code = "purged"


class DigestMismatchError(ArtifactError):
    code = "digest_mismatch"


class UntrustedSignerError(ArtifactError):
    code = "untrusted_signer"


class CorruptError(ArtifactError):
    code = "corrupt"


class UnsupportedError(ArtifactError):
    """The store does not offer this operation: a record class it does not
    admit, or a declared capability limit (the legacy ledger backend refuses
    originals and purge)."""

    code = "unsupported"


@dataclass
class Artifact:
    """An exact original. An empty ``binding`` means NOT authenticated by the
    Capsule. ``content`` is None when absent; ``b""`` is present and empty.
    ``content_sha256`` protects exact-byte storage integrity, not authorship."""

    name: str
    state: str
    binding: str = ""
    content: bytes | None = None
    content_sha256: str = ""


@dataclass
class Record:
    """A Capsule with one Producer Envelope and its declared originals.

    ``record_class`` is the contract's ``class``. An ``unsigned_capsule`` has
    an empty ``producer_envelope``. An ``entry`` has one too, and no
    artifacts: its ``capsule`` is opaque bytes that nothing authenticates, kept
    under the ``capsule_id`` the caller names."""

    capsule_id: str
    capsule: bytes
    producer_envelope: bytes
    artifacts: list = field(default_factory=list)
    record_class: str = CAPSULE


@dataclass(frozen=True)
class ArtifactVerification:
    """Separates a verified preimage from an unbound attachment."""

    state: str
    bound: bool
    verified: bool


def producer_keys(record: Record) -> list:
    """The record's stored producer key, if it has one that was not purged."""
    found = [a.content for a in record.artifacts if a.name == PRODUCER_KEY and a.content is not None]
    return _resolution_keys(found) if found else []


def copy_record(record: Record) -> Record:
    """Returns a deep copy that shares no mutable state with ``record``."""
    return Record(
        capsule_id=record.capsule_id,
        capsule=bytes(record.capsule),
        producer_envelope=bytes(record.producer_envelope),
        artifacts=[dataclasses.replace(a) for a in record.artifacts],
        record_class=record.record_class,
    )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _StrictJSONError(ValueError):
    pass


def _reject_duplicates(pairs: list) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise _StrictJSONError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def _reject_constant(token: str) -> Any:
    raise _StrictJSONError(f"non-JSON constant {token}")


def _depth(value: Any, level: int = 1) -> int:
    stack = [(value, level)]
    deepest = level
    while stack:
        item, depth = stack.pop()
        deepest = max(deepest, depth)
        if deepest > _MAX_JSON_DEPTH:
            break
        if isinstance(item, dict):
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)
    return deepest


def decode_strict_json(data: bytes) -> Any:
    """Decodes UTF-8 JSON, rejecting duplicate keys, NaN/Infinity, trailing
    data and nesting beyond 1000 levels, like the Go and TypeScript decoders."""
    try:
        text = bytes(data).decode("utf-8")
        value = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise _StrictJSONError(str(exc)) from exc
    if _depth(value) > _MAX_JSON_DEPTH:
        raise _StrictJSONError("JSON exceeds maximum depth")
    return value


def _decode_capsule(data: bytes) -> dict:
    capsule = decode_strict_json(data)
    if not isinstance(capsule, dict):
        raise _StrictJSONError("capsule payload is not an object")
    if capsule.get("format_version") != "4" or capsule.get("canonicalization_id") != "jcs":
        raise _StrictJSONError('only AAC format 4 with canonicalization_id "jcs" is supported')
    return capsule


def _digest_at(capsule: Mapping[str, Any], binding: str) -> str:
    if binding not in DIGEST_FIELDS:
        raise InvalidError(f"unsupported digest field {binding}")
    value: Any = capsule
    for key in binding.split("."):
        if not isinstance(value, dict) or key not in value:
            raise InvalidError(f"missing {binding}")
        value = value[key]
    if not valid_id(value):
        raise InvalidError(f"malformed {binding}")
    return value


def _json_digest(content: bytes) -> str:
    from agent_action_capsule.canonical import json_digest

    return json_digest(decode_strict_json(content))


def _verify_padding(capsule_id: str, padding: dict) -> None:
    """Checks a padding record: exactly its four members, ``epistemic_type``
    ``producer_claim``, a 64-lowercase-hex ``store_nonce``, and a
    ``capsule_id`` that is the JSON-DIGEST of the record without
    ``capsule_id``."""
    from agent_action_capsule.canonical import json_digest

    extra = sorted(set(padding) - _PADDING_MEMBERS)
    if extra:
        raise InvalidError(f"padding record carries {extra[0]!r}")
    if padding.get("epistemic_type") != "producer_claim":
        raise InvalidError("padding record epistemic_type")
    if not valid_id(padding.get("store_nonce")):
        raise InvalidError("padding record store_nonce")
    body = {k: v for k, v in padding.items() if k != "capsule_id"}
    if padding.get("capsule_id") != capsule_id or json_digest(body) != capsule_id:
        raise InvalidError("padding record capsule id")


def check_class(record_class: object, admit: Iterable[str]) -> None:
    """A class this library does not know is ``invalid``; one it knows but the
    caller does not admit is ``unsupported``. ``capsule`` is always admitted."""
    if record_class == CAPSULE:
        return
    if not isinstance(record_class, str) or record_class not in OPT_IN_CLASSES:
        raise InvalidError("record class")
    if record_class not in admit:
        raise UnsupportedError(f"the store does not admit {record_class} records")


def verify(
    record: Record,
    trusted: Sequence[bytes],
    *,
    admit: Iterable[str] = (),
    any_signer: bool = False,
    keys: Sequence[bytes] = (),
) -> dict:
    """Checks a record as its class requires and verifies every available bound
    original. Returns ``{name: ArtifactVerification}``.

    A ``capsule`` is authenticated and its signer authorized against
    ``trusted`` (any signer with ``any_signer``). The other classes are refused
    unless named in ``admit``, because they carry no signature: an
    ``unsigned_capsule`` only has its content checked, and an ``entry`` is
    opaque bytes that are not checked at all. It does not verify CLL inclusion,
    external references or business correctness.

    The options are validated as a store's constructor validates them:
    ``admit`` lists class names, and ``any_signer`` takes no ``trusted``
    keys.

    ``trusted`` may hold ML-DSA-65/-87 public keys as well as Ed25519 ones.
    ``keys`` only resolve an ML-DSA envelope and authorize nothing."""
    admit = _admitted(admit)
    if not isinstance(any_signer, bool) or (any_signer and trusted):
        raise InvalidError("any_signer takes no trusted keys")
    keys = tuple(_resolution_keys(keys))
    check_class(record.record_class, admit)
    if not valid_id(record.capsule_id):
        raise InvalidError("capsule id")
    if record.record_class != CAPSULE and record.producer_envelope:
        raise InvalidError(f"an {record.record_class} record has no producer envelope")
    if record.record_class == ENTRY:
        if record.artifacts:
            raise InvalidError("an entry record has no artifacts")
        return {}
    capsule = _verify_content(record)
    if record.record_class == CAPSULE:
        _verify_signer(record, trusted, any_signer, keys)
    return _verify_artifacts(record, capsule)


def _verify_content(record: Record) -> dict:
    """The record's decoded Capsule, or its padding form (``capsule`` only)."""
    from agent_action_capsule.verify import verify as verify_class1

    try:
        decoded = decode_strict_json(record.capsule)
    except _StrictJSONError as exc:
        raise InvalidError(f"capsule verification: {exc}") from exc
    if (
        record.record_class == CAPSULE
        and isinstance(decoded, dict)
        and decoded.get("record_type") == PADDING_RECORD_TYPE
    ):
        _verify_padding(record.capsule_id, decoded)
        capsule = decoded
    else:
        try:
            capsule = _decode_capsule(record.capsule)
        except _StrictJSONError as exc:
            raise InvalidError(f"capsule verification: {exc}") from exc
        result = verify_class1(capsule)
        if not result.ok or result.capsule_id != record.capsule_id:
            codes = ",".join(f.code for f in result.errors)
            raise InvalidError(f"capsule verification: {codes or 'capsule id mismatch'}")
    return capsule


def _verify_signer(
    record: Record, trusted: Sequence[bytes], any_signer: bool, keys: Sequence[bytes] = ()
) -> None:
    envelope = verify_producer(record.capsule_id, bytes(record.producer_envelope), [*trusted, *keys])
    if not envelope.ok or envelope.public_key is None:
        raise InvalidError("envelope: " + ",".join(f.code for f in envelope.findings))
    if not any_signer and not any(bytes(key) == envelope.public_key for key in trusted):
        raise UntrustedSignerError("producer signer is not trusted")


def _verify_artifacts(record: Record, capsule: Mapping[str, Any]) -> dict:
    results: dict = {}
    for a in record.artifacts:
        if not valid_name(a.name):
            raise InvalidError("artifact name")
        if a.name in results:
            raise InvalidError(f"duplicate artifact {a.name}")
        committed = _digest_at(capsule, a.binding) if a.binding else ""
        verified = False
        if a.state == PRESENT:
            if a.content is None:
                raise InvalidError(f"missing content for {a.name}")
            if a.content_sha256 and a.content_sha256 != _sha256(a.content):
                raise CorruptError(a.name)
            if a.binding:
                try:
                    digest = _json_digest(a.content)
                except (ValueError, TypeError) as exc:
                    raise DigestMismatchError(f"{a.name} ({a.binding})") from exc
                if digest != committed:
                    raise DigestMismatchError(f"{a.name} ({a.binding})")
                verified = True
        elif a.state == PURGED:
            if a.content is not None or not valid_id(a.content_sha256):
                raise InvalidError("invalid purge tombstone")
        elif a.state == NEVER_RETAINED:
            if a.content is not None or a.content_sha256 != "":
                raise InvalidError("never-retained content")
        else:
            raise InvalidError("retention state")
        results[a.name] = ArtifactVerification(state=a.state, bound=bool(a.binding), verified=verified)
    return results


def _b64(data: bytes) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


def _dumps(value: Any) -> str:
    # No whitespace and no ASCII escaping, matching Go encoding/json/v2 and
    # JavaScript JSON.stringify for this store's constrained values.
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def storage_checksum(record: Record) -> str:
    """The contract's storage checksum: commits the exact Capsule, envelope and
    complete artifact inventory with each original's SHA-256, unchanged by
    purge. Byte-identical to Go ``StorageChecksum`` and TS ``storageChecksum``.
    It is NOT a producer authentication claim."""
    artifacts = []
    for a in sorted(record.artifacts, key=lambda a: a.name.encode("utf-8")):
        item: dict = {"name": a.name}
        if a.binding:
            item["binding"] = a.binding
        item["state"] = PRESENT if a.state == PURGED else a.state
        if a.content_sha256:
            item["content_sha256"] = a.content_sha256
        artifacts.append(item)
    return _sha256(_dumps(_wire(record, artifacts)).encode("utf-8"))


def _wire(record: Record, artifacts: list) -> dict:
    """The checksum and JSONL member order; ``class`` only when not default."""
    encoded: dict = {"capsule_id": record.capsule_id}
    if record.record_class != CAPSULE:
        encoded["class"] = record.record_class
    encoded["capsule"] = _b64(record.capsule)
    encoded["producer_envelope"] = _b64(record.producer_envelope)
    encoded["artifacts"] = artifacts
    return encoded


def prepare(record: Record, max_record_bytes: int = MAX_TOTAL) -> Record:
    """Copies the caller's buffers, fills exact-byte checksums and enforces the
    admission limits. It does not authenticate a producer; stores also call
    :func:`verify` with their trusted keys before persisting."""
    prepared = copy_record(record)
    size = len(prepared.capsule) + len(prepared.producer_envelope)
    if len(prepared.artifacts) > MAX_ARTIFACTS or len(prepared.producer_envelope) > MAX_ENVELOPE:
        raise InvalidError("record limits")
    for a in prepared.artifacts:
        if a.state == PURGED:
            raise PurgedError("originals were purged")
        if a.content is not None:
            a.content = bytes(a.content)
            size += len(a.content)
        if a.state == PRESENT:
            digest = _sha256(a.content or b"")
            if a.content_sha256 and a.content_sha256 != digest:
                raise CorruptError("content checksum")
            a.content_sha256 = digest
    if size > max_record_bytes:
        raise InvalidError(f"record exceeds {max_record_bytes} bytes")
    return prepared


def purged_copy(record: Record) -> Record:
    """Returns ``record`` with every present original replaced by a tombstone
    that keeps its SHA-256."""
    result = copy_record(record)
    for a in result.artifacts:
        if a.state == PRESENT:
            a.content = None
            a.state = PURGED
    return result


def has_purged(record: Record) -> bool:
    return any(a.state == PURGED for a in record.artifacts)


def trusted_keys(keys: Iterable[bytes]) -> list:
    """Validates and copies a store's trusted public keys (Ed25519, ML-DSA-65
    or ML-DSA-87)."""
    copied = _resolution_keys(keys)
    if not copied:
        raise InvalidError("store configuration")
    return copied


def _resolution_keys(keys: Iterable[bytes]) -> list:
    try:
        return list(checked_keys(keys))
    except ValueError as exc:
        raise InvalidError("public key size") from exc


def check_store_config(namespace: str, trusted: Iterable[bytes]) -> list:
    """Validates a constructor's namespace and returns the copied keys."""
    if not valid_name(namespace):
        raise InvalidError("store configuration")
    return trusted_keys(trusted)


def _admitted(admit: object) -> frozenset:
    """The ``admit`` option as a set of known class names, else ``invalid``."""
    if isinstance(admit, str) or not isinstance(admit, Iterable):
        raise InvalidError("admit must list record classes")
    names = list(admit)
    if any(not isinstance(c, str) or c not in OPT_IN_CLASSES for c in names):
        raise InvalidError("admit lists an unknown record class")
    return frozenset(names)


@dataclass(frozen=True)
class StoreConfig:
    """A store's validated construction options, and the admission and read
    checks that apply them."""

    namespace: str
    trusted: tuple
    admit: frozenset
    any_signer: bool
    max_record_bytes: int
    keys: tuple = ()  # resolve ML-DSA signatures; authorize nothing
    record_keys: bool = False  # also resolve with the record's PRODUCER_KEY (the SQL ledger)

    def prepare(self, record: Record) -> Record:
        """The admission steps up to verification (``put``)."""
        check_class(record.record_class, self.admit)
        prepared = prepare(record, self.max_record_bytes)
        self.verify(prepared)
        return prepared

    def verify(self, record: Record) -> None:
        """The fail-closed checks of a read."""
        keys = [*self.keys, *(self._stored_key(record) if self.record_keys else ())]
        verify(record, self.trusted, admit=self.admit, any_signer=self.any_signer, keys=keys)

    @staticmethod
    def _stored_key(record: Record) -> list:
        """The record's stored producer key, which must itself verify the
        envelope: another key given by the caller never covers a wrong one."""
        found = producer_keys(record)
        if found:
            checked = verify_producer(record.capsule_id, bytes(record.producer_envelope), found)
            if record.record_class != CAPSULE or not checked.ok or getattr(checked, "alg", -8) == -8:
                raise InvalidError(f"the stored {PRODUCER_KEY} is not the key of this record's signature")
        return found


def store_config(
    namespace: str,
    trusted: Iterable[bytes] | None,
    admit: Iterable[str] = (),
    any_signer: bool = False,
    max_record_bytes: int = MAX_TOTAL,
    keys: Iterable[bytes] = (),
) -> StoreConfig:
    """Validates a constructor's options. ``trusted`` is required unless
    ``any_signer``, and refused with it, so pinned keys are never ignored."""
    if not valid_name(namespace) or not isinstance(any_signer, bool):
        raise InvalidError("store configuration")
    if any_signer:
        if trusted is not None and list(trusted):
            raise InvalidError("any_signer takes no trusted keys")
        authorized: list = []
    else:
        if trusted is None:
            raise InvalidError("store configuration")
        authorized = trusted_keys(trusted)
    admitted = _admitted(admit)
    if (
        isinstance(max_record_bytes, bool)
        or not isinstance(max_record_bytes, int)
        or not 1 <= max_record_bytes <= MAX_RECORD_BYTES_CEILING
    ):
        raise InvalidError(f"max_record_bytes must be 1 to {MAX_RECORD_BYTES_CEILING}")
    resolution = tuple(_resolution_keys(keys))
    return StoreConfig(namespace, tuple(authorized), admitted, any_signer, max_record_bytes, resolution)


# ---- JSONL wire codec ------------------------------------------------------


def encode_record(record: Record) -> str:
    """The record's one-line JSON wire form (no trailing newline), byte-identical
    to the Go and TypeScript JSONL stores: keys in declaration order, standard
    base64, ``binding``/``content_sha256`` omitted when empty, ``content``
    omitted only when absent."""
    artifacts = []
    for a in record.artifacts:
        item: dict = {"name": a.name}
        if a.binding:
            item["binding"] = a.binding
        if a.content is not None:
            item["content"] = _b64(a.content)
        item["state"] = a.state
        if a.content_sha256:
            item["content_sha256"] = a.content_sha256
        artifacts.append(item)
    return _dumps(_wire(record, artifacts))


def _unb64(value: Any) -> bytes:
    if not isinstance(value, str):
        raise CorruptError("malformed record in JSONL store")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise CorruptError("invalid base64 in JSONL store") from exc


def decode_record(line: str) -> Record:
    """Parses a wire line back to a Record; raises :class:`CorruptError`."""
    try:
        stored = json.loads(line)
    except ValueError as exc:
        raise CorruptError("invalid JSON in JSONL store") from exc
    if not isinstance(stored, dict) or not isinstance(stored.get("capsule_id"), str):
        raise CorruptError("malformed record in JSONL store")
    if not isinstance(stored.get("class", CAPSULE), str):
        raise CorruptError("malformed record in JSONL store")
    raw_artifacts = stored.get("artifacts")
    if not isinstance(raw_artifacts, list):
        raise CorruptError("malformed record in JSONL store")
    artifacts = []
    for raw in raw_artifacts:
        if (
            not isinstance(raw, dict)
            or not isinstance(raw.get("name"), str)
            or not isinstance(raw.get("state"), str)
            or not isinstance(raw.get("binding", ""), str)
            or not isinstance(raw.get("content_sha256", ""), str)
        ):
            raise CorruptError("malformed artifact in JSONL store")
        artifacts.append(
            Artifact(
                name=raw["name"],
                state=raw["state"],
                binding=raw.get("binding", ""),
                content=_unb64(raw["content"]) if "content" in raw else None,
                content_sha256=raw.get("content_sha256", ""),
            )
        )
    return Record(
        capsule_id=stored["capsule_id"],
        capsule=_unb64(stored.get("capsule")),
        producer_envelope=_unb64(stored.get("producer_envelope")),
        artifacts=artifacts,
        record_class=stored.get("class", CAPSULE),
    )
