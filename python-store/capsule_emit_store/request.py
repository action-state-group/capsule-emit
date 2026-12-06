# SPDX-License-Identifier: Apache-2.0
"""Evidence requests and replies on the wire (draft-mih-agent-evidence-request-00,
profiles evidence-interop/0 and evidence-interop/1).

The request map, the reply envelope and the signed refusal are
agent-action-capsule's ``evidence_request`` types. This module adds what Go's
``evidencerequest`` does beyond them: the request's ``profile`` member, Go's
stricter derivation token form, and a refusal's optional ``detail``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from typing import Any

import cbor2
from agent_action_capsule.canonical import MAX_NESTING_DEPTH, jcs
from agent_action_capsule.evidence_request import (
    DERIVATION_HISTORY_CARD,
    PROFILE,
    PROFILES,
    REASON_COVERAGE_UNSATISFIABLE,
    REASON_REQUEST_MALFORMED,
    Coverage,
    Envelope,
    Refusal,
    RequestError,
    Subject,
    VerificationError,
    is_digest,
    parse_reply as _parse_reply,
    parse_request,
    parse_utc,
)
from agent_action_capsule.interop_profile import _cbor
from agent_action_capsule.interop_profile._common import is_profile_time, refusal_reasons_for

from ._limits import MAX_REPLY_DEPTH, json_depth_over
from .errors import InvalidError

try:  # agent-action-capsule 0.19.0 and later (ER -03 §3.1)
    from agent_action_capsule.evidence_request import SUBJECT_CHECKPOINT_RANGE
except ImportError:  # 0.17.x names the ranged form `checkpoints` with content
    SUBJECT_CHECKPOINT_RANGE = None

#: The subject form the installed agent-action-capsule reads and writes for the
#: checkpoints at positions a through b. ER -03 §3.1 gives it its own token,
#: ``checkpoint_range``; 0.17.x (ER -02 plus an optional range) writes
#: ``{"checkpoints": [a, b]}``.
NATIVE_RANGE_FORM = SUBJECT_CHECKPOINT_RANGE or "checkpoints"
#: The other version's token. Only an agent-action-capsule that still reads
#: ``checkpoints`` with a range (0.17.x) leaves the book reading ``checkpoint_range``
#: too (see ``_other_range_octets``); on 0.19.0 and later ``{"checkpoints": [a, b]}``
#: is refused as ER -03 §3.1 says (Sherlock2, capsule-emit#603).
OTHER_RANGE_FORM = "checkpoints" if SUBJECT_CHECKPOINT_RANGE else "checkpoint_range"


def checkpoint_range_subject(first: int, last: int) -> Subject:
    """The subject of a request for the checkpoints at positions ``first``
    through ``last``, in the form the installed agent-action-capsule accepts."""
    return Subject(NATIVE_RANGE_FORM, (first, last))


def is_checkpoint_range(subject: Subject) -> bool:
    """Whether ``subject`` names a range of checkpoints, in either version's form."""
    return subject.form in ("checkpoints", "checkpoint_range") and subject.content is not None


def native_subject(subject: Subject) -> Subject:
    """``subject`` in the installed library's form, so the library's own checks
    (``sign_envelope``) accept it."""
    if is_checkpoint_range(subject) and subject.form != NATIVE_RANGE_FORM:
        return Subject(NATIVE_RANGE_FORM, subject.content)
    return subject


_JSON_DECODER = json.JSONDecoder()
_JSON_SPACE = re.compile(r"[ \t\n\r]*")


def _json_top_level_subject(text: str) -> int | None:
    """The offset of the value of the top-level ``subject`` member of the JSON
    object ``text``, found by walking the top-level members only (a look-alike
    inside another member is skipped with that member), or ``None``."""
    i = _JSON_SPACE.match(text, 0).end()
    if text[i : i + 1] != "{":
        return None
    i = _JSON_SPACE.match(text, i + 1).end()
    try:
        while text[i : i + 1] == '"':
            key, i = _JSON_DECODER.raw_decode(text, i)
            i = _JSON_SPACE.match(text, i).end()
            if text[i : i + 1] != ":":
                return None
            i = _JSON_SPACE.match(text, i + 1).end()
            if key == "subject":
                return i
            _, i = _JSON_DECODER.raw_decode(text, i)
            i = _JSON_SPACE.match(text, i).end()
            if text[i : i + 1] != ",":
                return None
            i = _JSON_SPACE.match(text, i + 1).end()
    except (ValueError, RecursionError):
        return None
    return None


def _cbor_head(data: bytes, i: int) -> tuple[int, int, int]:
    """The major type, argument and next offset of the CBOR head at ``i``
    (definite lengths only)."""
    major, info = data[i] >> 5, data[i] & 31
    i += 1
    if info < 24:
        return major, info, i
    if info < 28:
        width = 1 << (info - 24)
        if i + width > len(data):
            raise IndexError("short head")
        return major, int.from_bytes(data[i : i + width], "big"), i + width
    raise ValueError("indefinite length")


def _cbor_skip(data: bytes, i: int, depth: int = 0) -> int:
    """The offset after the CBOR item at ``i`` (definite lengths only);
    ``IndexError`` or ``ValueError`` for anything else."""
    if depth > MAX_NESTING_DEPTH:
        raise ValueError("too deep")
    major, arg, i = _cbor_head(data, i)
    if major in (2, 3):
        return i + arg
    if major in (4, 5):
        for _ in range(arg * (2 if major == 5 else 1)):
            i = _cbor_skip(data, i, depth + 1)
        return i
    if major == 6:
        return _cbor_skip(data, i, depth + 1)
    return i


def _cbor_top_level_subject(data: bytes) -> int | None:
    """The offset of the value of the top-level ``subject`` member of the CBOR
    map ``data``, or ``None``."""
    try:
        major, count, i = _cbor_head(data, 0)
        if major != 5:
            return None
        for _ in range(count):
            key_end = _cbor_skip(data, i)
            if data[i] >> 5 != 3:
                return None
            if data[i:key_end] == b"\x67subject":
                return key_end
            i = _cbor_skip(data, key_end)
    except (IndexError, ValueError, RecursionError):
        return None
    return None


def _other_range_octets(octets: bytes, binding: str) -> bytes | None:
    """``octets`` with the top-level subject's other-version range token renamed
    to the installed library's, or ``None``. Only that one key changes: the
    library then applies every check of the received octets (duplicate members,
    integer range, CBOR core deterministic encoding), and a rename never makes a
    malformed message well formed. Not a decode and re-encode, which would. The
    subject member is located by walking the top-level members, so a look-alike
    inside an extension member is never renamed. The token is matched as a JSON
    key or a CBOR text in shortest form, which is how every writer here writes
    it; another encoding is not read in the other version's form."""
    if SUBJECT_CHECKPOINT_RANGE is not None:
        return None  # ER -03: `checkpoints` with content is malformed; no compatibility window
    old, new = OTHER_RANGE_FORM.encode(), NATIVE_RANGE_FORM.encode()
    if binding == "json":
        try:
            text = octets.decode("utf-8")
        except UnicodeDecodeError:
            return None
        at = _json_top_level_subject(text)
        match = None if at is None else re.compile(r'\{[ \t\n\r]*"' + OTHER_RANGE_FORM + '"').match(text, at)
        if match is None:
            return None
        start = match.end() - len(OTHER_RANGE_FORM) - 2
        text = text[:start] + '"' + NATIVE_RANGE_FORM + '"' + text[match.end():]
        return text.encode("utf-8")
    at = _cbor_top_level_subject(octets)
    head = b"\xa1" + bytes([0x60 + len(old)]) + old
    if at is None or octets[at : at + len(head)] != head:
        return None
    return octets[:at] + b"\xa1" + bytes([0x60 + len(new)]) + new + octets[at + len(head):]


def _other_range_content(message: Message) -> tuple[int, int] | None:
    """The bounds when the received top-level subject is exactly
    ``{other form: [a, b]}`` by the store's own decoder, else ``None``, so a
    rename is only ever read as the subject's."""
    if message.media_type == MEDIA_TYPE_JSON and json_depth_over(message.octets, MAX_NESTING_DEPTH):
        return None  # AAC refused it for depth; json.loads must not recurse into it
    try:
        subject = _decoded(message).get("subject")
    except (ValueError, AttributeError, RecursionError, cbor2.CBORDecodeError):
        return None
    if not isinstance(subject, dict) or list(subject) != [OTHER_RANGE_FORM]:
        return None
    bounds = subject[OTHER_RANGE_FORM]
    if isinstance(bounds, list) and len(bounds) == 2 and all(type(v) is int for v in bounds):
        return bounds[0], bounds[1]
    return None


def _read_other_range(message: Message, read, errors: tuple, original: Exception):
    """The result of ``read`` on ``message`` with its top-level subject's
    other-version range token renamed. Raises ``original`` unless the subject is
    exactly a well-shaped foreign range the library then accepts."""
    binding = _BINDINGS[message.media_type]
    content = _other_range_content(message)
    if content is None:
        raise original
    renamed = _other_range_octets(message.octets, binding)
    if renamed is None:
        raise original
    try:
        return read(renamed, binding)
    except errors as err:
        # The library's reason for the range itself (coverage_unsatisfiable for a
        # missing or double coverage) is the answer, as it is in the native form.
        if getattr(err, "reason", None) not in (None, getattr(original, "reason", None)):
            raise err from None
        raise original from None


#: history_card/2 (ER -03 §8.1.2): a logarithmic sample of the stream's
#: checkpoints, where history_card/1 lists every one.
DERIVATION_HISTORY_CARD_2 = "history_card/2"

__all__ = [
    "PROFILE",
    "PROFILE_V1",
    "DERIVATION_HISTORY_CARD",
    "DERIVATION_HISTORY_CARD_2",
    "MEDIA_TYPE_JSON",
    "MEDIA_TYPE_CBOR",
    "Message",
    "Subject",
    "Coverage",
    "EvidenceRequest",
    "Envelope",
    "Refusal",
    "Reply",
    "encode_request",
    "parse_reply",
    "refusal_conforming",
    "checkpoint_range_subject",
    "is_checkpoint_range",
]

MEDIA_TYPE_JSON = "application/json"
MEDIA_TYPE_CBOR = "application/cbor"
_BINDINGS = {MEDIA_TYPE_JSON: "json", MEDIA_TYPE_CBOR: "cbor"}
#: The revision that pins ER -02 and registers its two refusal reasons
#: (``spec/interop-profile-v1.md``, P-65).
PROFILE_V1 = "evidence-interop/1"
#: The profiles the book answers, in code-point order (profile §3.3). Not the
#: library's ``PROFILES``, which also names evidence-interop/2: the book does not
#: implement /2, so a request naming it is refused like any unknown profile
#: (evidencebook#436).
_SUPPORTED_PROFILES = ("evidence-interop/0", PROFILE_V1)
_DERIVATION_TOKEN = re.compile(r"[a-z0-9_]+/[0-9]+\Z")


@dataclass(frozen=True)
class Message:
    """Octets as carried, with the media type they were carried under."""

    octets: bytes
    media_type: str = MEDIA_TYPE_JSON


@dataclass(frozen=True)
class EvidenceRequest:
    """The request map (ER §3, profile §6.1). ``profile`` empty is answered
    as :data:`PROFILE` (profile §3.3 step 2)."""

    subject: Subject
    coverage: Coverage
    derivation: str | None = None
    deadline: str | None = None
    nonce: str | None = None
    route: str | None = None
    profile: str = ""

    def value(self) -> dict:
        """The request's wire value, checked as Go's ``Request.Value`` checks it."""
        try:
            parse_request(jcs({"subject": self.subject.to_wire(), "coverage": {"expected_pin": "0" * 64}}))
        except (RequestError, ValueError, TypeError):
            raise InvalidError("subject is not one of the forms the installed agent-action-capsule defines, with conforming content") from None
        coverage: dict[str, Any] = {}
        pin, floor = self.coverage.expected_pin, self.coverage.min_freshness
        if pin is not None:
            if not is_digest(pin):
                raise InvalidError("expected_pin is not a digest")
            coverage["expected_pin"] = pin
        if floor is not None:
            if type(floor) is int and 0 <= floor <= (1 << 53) - 1 or isinstance(floor, str) and parse_utc(floor):
                coverage["min_freshness"] = floor
            else:
                raise InvalidError("min_freshness is exactly one of a size or an RFC 3339 UTC time")
        if len(coverage) != 1:
            raise InvalidError("coverage carries exactly one of expected_pin or min_freshness")
        out: dict[str, Any] = {"subject": self.subject.to_wire(), "coverage": coverage}
        if self.derivation:
            if not valid_derivation(self.derivation):
                raise InvalidError(f"derivation {self.derivation!r} is neither a registered token form nor a digest")
            out["derivation"] = self.derivation
        if self.deadline:
            if parse_utc(self.deadline) is None:
                raise InvalidError(f"deadline {self.deadline!r} is not an RFC 3339 UTC time")
            out["deadline"] = self.deadline
        for name in ("nonce", "route", "profile"):
            if getattr(self, name):
                out[name] = getattr(self, name)
        return out


def valid_derivation(name: str) -> bool:
    return bool(_DERIVATION_TOKEN.match(name)) or is_digest(name)


def encode(media_type: str, value: Any) -> bytes:
    """JCS for JSON (byte strings as unpadded base64url), core deterministic CBOR for CBOR."""
    if media_type == MEDIA_TYPE_JSON:
        return jcs(_json_model(value))
    if media_type == MEDIA_TYPE_CBOR:
        return _cbor.encode(value)
    raise InvalidError(f"media type {media_type!r} is neither {MEDIA_TYPE_JSON} nor {MEDIA_TYPE_CBOR}")


def _json_model(value: Any) -> Any:
    import base64

    if isinstance(value, (bytes, bytearray)):
        return base64.urlsafe_b64encode(bytes(value)).rstrip(b"=").decode("ascii")
    if isinstance(value, (list, tuple)):
        return [_json_model(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_model(item) for key, item in value.items()}
    return value


def encode_request(request: EvidenceRequest, media_type: str = MEDIA_TYPE_JSON) -> bytes:
    """``request`` encoded in ``media_type`` (profile §5.1, P-9)."""
    return encode(media_type, request.value())


@dataclass(frozen=True)
class RequestCheck:
    """Received request octets read (profile §6.1 steps 1 to 5): the request,
    or the refusal reason and, for an unknown profile only, the detail sent."""

    request: EvidenceRequest | None = None
    reason: str = ""
    why: str = ""
    detail: str = ""


def _member_rules(fields: Any) -> str:
    """Go's member rules agent-action-capsule's reader does not apply: a
    profile member must be text, a derivation Go's token form or a digest."""
    if not isinstance(fields, dict):
        return ""
    if "profile" in fields and not isinstance(fields["profile"], str):
        return "profile is not a text string"
    derivation = fields.get("derivation")
    if isinstance(derivation, str) and not valid_derivation(derivation):
        return "derivation is neither a registered token form nor a definition digest"
    return ""


class _Duplicate(ValueError):
    pass


def _object(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise _Duplicate(f"duplicate member {key!r}")
        out[key] = value
    return out


def _reject_constant(text: str) -> Any:
    raise ValueError(f"{text} is not JSON")


def _lone_surrogate(value: Any) -> bool:
    """Whether any text in ``value``, member names included, holds an
    unpaired surrogate, which has no UTF-8 form (Go refuses it)."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return True
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item)
            stack.extend(item.values())
    return False


def strict_json(octets: bytes) -> Any:
    """JSON read as Go's ``evidencerequest.DecodeJSON`` reads it: UTF-8, no
    duplicate member, no NaN or infinity, no unpaired surrogate, nested no
    deeper than :data:`MAX_REPLY_DEPTH` (Go's decoder refuses deeper input
    too, and ``json.loads`` would otherwise recurse past Python's limit).
    Raises ``ValueError``."""
    if json_depth_over(octets, MAX_REPLY_DEPTH):
        raise ValueError(f"limit: depth: over {MAX_REPLY_DEPTH}")
    value = json.loads(octets.decode("utf-8"), object_pairs_hook=_object, parse_constant=_reject_constant)
    if _lone_surrogate(value):
        raise ValueError("a text holds an unpaired surrogate")
    return value


_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*\Z")


def strict_hex(text: Any) -> bytes | None:
    """Hex as Go's ``hex.DecodeString`` reads it (no whitespace), or ``None``."""
    if not isinstance(text, str) or not _HEX.match(text):
        return None
    return bytes.fromhex(text)


def _decoded(message: Message) -> Any:
    if message.media_type == MEDIA_TYPE_JSON:
        return json.loads(message.octets)
    return cbor2.loads(message.octets)


def _parse_request(message: Message, binding: str):
    """AAC's ``parse_request``. With agent-action-capsule 0.17.x, which reads a
    range as ``{"checkpoints": [a, b]}``, a request naming ``checkpoint_range``
    (ER -03 §3.1) is read as the range it names, with the subject it carried and
    the digest over the received octets, and is answered in that form. With 0.19.0
    and later the old form is refused ``request_malformed``, as -03 says."""
    try:
        return parse_request(message.octets, binding=binding)
    except RequestError as err:
        if err.reason != REASON_REQUEST_MALFORMED:
            raise
        parsed = _read_other_range(message, lambda octets, b: parse_request(octets, binding=b), (RequestError,), err)
        content = parsed.subject.content
        if not isinstance(content, tuple):  # `checkpoint_range: null` is not a range
            raise err from None
        return replace(parsed, subject=Subject(OTHER_RANGE_FORM, content))


def read_request(message: Message) -> RequestCheck:
    """Validate received request octets, refusing as Go's ``ParseRequest`` does."""
    binding = _BINDINGS.get(message.media_type)
    if binding is None:
        return RequestCheck(reason=REASON_REQUEST_MALFORMED, why="not a request media type")
    try:
        parsed = _parse_request(message, binding)
    except RequestError as err:
        if err.reason == REASON_COVERAGE_UNSATISFIABLE:
            # The bytes decoded; a malformed member wins over the coverage rule.
            fields = _decoded(message)
            why = _member_rules(fields)
            if message.media_type == MEDIA_TYPE_JSON and _lone_surrogate(fields):
                why = "a text holds an unpaired surrogate"
            if why:
                return RequestCheck(reason=REASON_REQUEST_MALFORMED, why=why)
        return RequestCheck(reason=err.reason, why=str(err))
    fields = _decoded(message)
    if message.media_type == MEDIA_TYPE_JSON and _lone_surrogate(fields):
        return RequestCheck(reason=REASON_REQUEST_MALFORMED, why="a text holds an unpaired surrogate")
    why = _member_rules(fields)
    if why:
        return RequestCheck(reason=REASON_REQUEST_MALFORMED, why=why)
    profile = fields.get("profile", "")
    if profile and profile not in _SUPPORTED_PROFILES:
        return RequestCheck(reason=REASON_REQUEST_MALFORMED, why="profile is not supported",
                            detail="profiles supported: " + ", ".join(_SUPPORTED_PROFILES))
    request = EvidenceRequest(
        subject=parsed.subject, coverage=parsed.coverage, derivation=parsed.derivation, deadline=parsed.deadline,
        nonce=parsed.nonce, route=parsed.route, profile=profile or PROFILE,
    )
    return RequestCheck(request=request)


# --- replies ------------------------------------------------------------------


@dataclass(frozen=True)
class Reply:
    """A reply as carried: exactly one of an envelope or a refusal."""

    message: Message
    envelope: Envelope | None = None
    refusal: Refusal | None = None
    #: A refusal's optional human-readable text, outside its signature.
    detail: str = ""


def refusal_value(refusal: Refusal, detail: str = "") -> dict:
    out = refusal.to_dict()
    if detail:
        out["detail"] = detail
    return out


def encode_refusal(refusal: Refusal, media_type: str, detail: str = "") -> Reply:
    return Reply(Message(encode(media_type, refusal_value(refusal, detail)), media_type), refusal=refusal, detail=detail)


def encode_envelope(envelope: Envelope, media_type: str) -> Reply:
    return Reply(Message(encode(media_type, envelope.to_value()), media_type), envelope=envelope)


def _parse_reply_octets(message: Message, binding: str):
    """AAC's reply reader; an envelope echoing a ranged request in the other
    version's form keeps that subject (it is what the responder signed)."""
    try:
        return _parse_reply(message.octets, binding)
    except (VerificationError, ValueError) as err:
        parsed = _read_other_range(message, _parse_reply, (VerificationError, ValueError), err)
        if not isinstance(parsed, Envelope) or not isinstance(parsed.subject.content, tuple):
            raise err from None
        return replace(parsed, subject=Subject(OTHER_RANGE_FORM, parsed.subject.content))


def parse_reply(message: Message) -> Reply:
    """Read a received reply: exactly one of an envelope or a refusal. Every
    failure is :class:`InvalidError`. Parsing authenticates nothing. JSON
    nested deeper than :data:`MAX_REPLY_DEPTH` is refused before it is
    decoded."""
    binding = _BINDINGS.get(message.media_type)
    if binding is None:
        raise InvalidError(f"a reply is carried as {MEDIA_TYPE_JSON} or {MEDIA_TYPE_CBOR}")
    if message.media_type == MEDIA_TYPE_JSON and json_depth_over(message.octets, MAX_REPLY_DEPTH):
        raise InvalidError(f"limit: reply depth: over {MAX_REPLY_DEPTH}")
    try:
        parsed = _parse_reply_octets(message, binding)
    except (VerificationError, ValueError) as err:
        raise InvalidError(f"reply: {err}") from None
    if isinstance(parsed, Refusal):
        detail = _decoded(message).get("detail", "")
        if not isinstance(detail, str):
            raise InvalidError("reply: detail is not a text string")
        return Reply(message, refusal=parsed, detail=detail)
    return Reply(message, envelope=parsed)


def refusal_conforming(refusal: Refusal, profile: str = PROFILE) -> bool:
    """A conforming refusal (profile §7.2 reason_registered, issued_at_form)
    to a request that asked for ``profile``: one reason registered under it
    (v1 §6.3; ER -02's two only under ``evidence-interop/1``), or, for a
    profile the package does not implement, under any it does, the profile's
    seconds time form, a digest."""
    reasons = refusal_reasons_for(profile, PROFILES)
    return refusal.reason in reasons and is_profile_time(refusal.issued_at) and is_digest(refusal.request_digest)


def request_profile(message: Message) -> str:
    """The profile a request refused for a limit asks for, so the refusal
    conforms under it: the profile of a request :func:`read_request` reads
    as well formed, :data:`PROFILE` for any other (profile §3.3 step 2), as
    Go's ``requestProfile`` does. Requests are read under one definition of
    well formed."""
    check = read_request(message)
    return check.request.profile if not check.reason and check.request is not None else PROFILE
