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
from agent_action_capsule.canonical import jcs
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
#: The other version's token. The book reads it too (see ``_other_range_octets``)
#: and echoes it back to a requester that used it.
OTHER_RANGE_FORM = "checkpoints" if SUBJECT_CHECKPOINT_RANGE else "checkpoint_range"


def checkpoint_range_subject(first: int, last: int) -> Subject:
    """The subject of a request for the checkpoints at positions ``first``
    through ``last``, in the form the installed agent-action-capsule accepts."""
    return Subject(NATIVE_RANGE_FORM, (first, last))


def is_checkpoint_range(subject: Subject) -> bool:
    """Whether ``subject`` names a range of checkpoints, in either version's form."""
    return subject.form == "checkpoint_range" or subject.form == "checkpoints" and subject.content is not None


def native_subject(subject: Subject) -> Subject:
    """``subject`` in the installed library's form, so the library's own checks
    (``sign_envelope``) accept it."""
    if is_checkpoint_range(subject) and subject.form != NATIVE_RANGE_FORM:
        return Subject(NATIVE_RANGE_FORM, subject.content)
    return subject


_MAX_RENAME_CANDIDATES = 8


def _other_range_candidates(octets: bytes, binding: str) -> list[bytes]:
    """``octets`` with one occurrence of the subject's other-version range token
    renamed to the installed library's, one candidate per occurrence (the
    top-level ``subject`` is the one whose rename the library accepts; an
    extension member may hold a look-alike). Only a key changes: the library
    then applies every check of the received octets (duplicate members, integer
    range, CBOR core deterministic encoding), and a rename never makes a
    malformed message well formed. Not a decode and re-encode, which would.
    CBOR is matched in its shortest form, which is how every writer here
    encodes; another encoding is not read in the other version's form."""
    old, new = OTHER_RANGE_FORM.encode(), NATIVE_RANGE_FORM.encode()
    if binding == "json":
        pattern = re.compile(rb'("subject"\s*:\s*\{\s*")' + re.escape(old) + rb'("\s*:)')
        spans = [m.span() for m in pattern.finditer(octets)]
        rewrite = lambda m: m.group(1) + new + m.group(2)  # noqa: E731
        return [octets[:i] + pattern.sub(rewrite, octets[i:j], 1) + octets[j:] for i, j in spans[:_MAX_RENAME_CANDIDATES]]
    needle = b"\x67subject\xa1" + bytes([0x60 + len(old)]) + old
    swap = b"\x67subject\xa1" + bytes([0x60 + len(new)]) + new
    out, at = [], octets.find(needle)
    while at >= 0 and len(out) < _MAX_RENAME_CANDIDATES:
        out.append(octets[:at] + swap + octets[at + len(needle):])
        at = octets.find(needle, at + 1)
    return out


def _other_range_content(message: Message) -> tuple[int, int] | None:
    """The bounds when the received top-level subject is exactly
    ``{other form: [a, b]}`` by the store's own decoder, else ``None``, so a
    rename is only ever read as the subject's."""
    try:
        subject = _decoded(message).get("subject")
    except (ValueError, AttributeError, cbor2.CBORDecodeError):
        return None
    if not isinstance(subject, dict) or list(subject) != [OTHER_RANGE_FORM]:
        return None
    bounds = subject[OTHER_RANGE_FORM]
    if isinstance(bounds, list) and len(bounds) == 2 and all(type(v) is int for v in bounds):
        return bounds[0], bounds[1]
    return None


def _read_other_range(message: Message, read, errors: tuple, original: Exception):
    """Read ``message`` with its other-version range token renamed: the result of
    ``read`` on the first candidate the library accepts, else the error that
    names why the range itself is refused (a reason the foreign form shares
    with the native one, such as ``coverage_unsatisfiable``), else ``original``.
    Raises ``original`` for anything that is not a well-shaped foreign range."""
    binding = _BINDINGS[message.media_type]
    content = _other_range_content(message)
    if content is None:
        raise original
    failures = []
    for renamed in _other_range_candidates(message.octets, binding):
        try:
            parsed = read(renamed, binding)
        except errors as err:
            failures.append(err)
        else:
            return parsed
    for err in failures:
        if getattr(err, "reason", None) not in (None, getattr(original, "reason", None)):
            raise err from None
    raise original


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
    """AAC's ``parse_request``; a ranged request in the other version's form is
    read as the range it names, with the subject it carried (the digest the
    answer binds is over the received octets either way). ER -03 §3.1 refuses
    ``{"checkpoints": [a, b]}``; the book still reads it because released
    0.17.x clients send it, and answers in the form it was asked in."""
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
