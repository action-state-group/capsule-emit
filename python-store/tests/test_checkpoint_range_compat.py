"""A ranged checkpoints request in both versions' wire forms (capsule-emit#603).

agent-action-capsule 0.17.x reads ``{"checkpoints": [a, b]}``; 0.19.0 and later
(ER -03 §3.1) read ``{"checkpoint_range": [a, b]}`` and refuse the first. The
book answers a ``checkpoint_range`` request on either library, binds the digest of
the octets as received and answers in the form it was asked in. The old form is
read only by a 0.17.x library; on 0.19.0 and later the book refuses it
``request_malformed`` as ER -03 says (Sherlock2's ruling on capsule-emit#603).
The raw octets below are written by hand, not built by the library, so each run
covers the form the installed library does not write."""

from __future__ import annotations

import hashlib
import json

import cbor2
import pytest

import capsule_emit_store as eb
from capsule_emit_store.request import is_checkpoint_range

from test_book import Clock, book, key, keys_of

OLD, NEW = "checkpoints", "checkpoint_range"
#: A library that reads the old form natively (0.17.x); with 0.19.0 and later it is malformed.
OLD_READ = eb.request.NATIVE_RANGE_FORM == OLD
renamed_only = pytest.mark.skipif(not OLD_READ, reason="the rename runs only where the library lacks checkpoint_range")


def reads(form: str) -> bool:
    return form == NEW or OLD_READ


def many(n: int = 20):
    b = book(Clock(), "range-compat")
    b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
    b.checkpoint()
    for _ in range(n):
        b.append(eb.Entry("observation", eb.OBSERVED_EVENT))
        b.checkpoint()
    return b


def raw_json(form: str, content, pin: str, nonce: str = "n-603") -> bytes:
    """JCS by construction: members sorted, no space."""
    subject = json.dumps({form: content}, separators=(",", ":"))
    return (f'{{"coverage":{{"expected_pin":"{pin}"}},"nonce":"{nonce}","profile":"evidence-interop/0",'
            f'"subject":{subject}}}').encode()


def raw_cbor(form: str, content, pin: str) -> bytes:
    """Core deterministic CBOR: shortest forms, keys sorted by length then bytes."""
    return cbor2.dumps({"subject": {form: content}, "coverage": {"expected_pin": pin}, "profile": "evidence-interop/0"},
                       canonical=True)


@pytest.mark.parametrize("form", [OLD, NEW])
def test_either_form_is_answered_in_the_form_asked_and_verified_by_a_requester(form: str) -> None:
    r = many()
    q = book(Clock(), "requester")
    pin = r.checkpoints()[-1].anchor_digest
    octets = raw_json(form, [4, 12], pin)
    reply, _ = r.respond(eb.Message(octets))
    if not reads(form):
        assert reply.refusal is not None and reply.refusal.reason == "request_malformed"
        with pytest.raises(eb.InvalidError):
            q.request_sent(eb.Message(octets))
        return
    e = reply.envelope
    assert e is not None, reply.refusal
    # The answer binds the received octets and the signed subject is the one asked.
    assert e.request_digest == hashlib.sha256(octets).hexdigest()
    assert json.loads(reply.message.octets)["subject"] == {form: [4, 12]}
    assert len(json.loads(e.artifact)["history"]) == 9
    # The requester reads the reply and verifies it, whichever form it used.
    sent = q.request_sent(eb.Message(octets))  # as composed elsewhere, exactly as given
    statement = q.record_response(sent.record_id, reply.message, keys_of(r)).header.statement
    assert statement["outcome"] == "artifact", statement
    assert statement["artifact_digest"] == hashlib.sha256(e.artifact).hexdigest()


@pytest.mark.parametrize("form", [OLD, NEW])
def test_either_form_is_read_as_cbor_too(form: str) -> None:
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    octets = raw_cbor(form, [4, 12], pin)
    reply, _ = r.respond(eb.Message(octets, eb.MEDIA_TYPE_CBOR))
    if not reads(form):
        assert reply.refusal is not None and reply.refusal.reason == "request_malformed"
        return
    assert reply.envelope is not None, reply.refusal
    assert reply.envelope.request_digest == hashlib.sha256(octets).hexdigest()
    assert cbor2.loads(reply.message.octets)["subject"] == {form: [4, 12]}


@pytest.mark.parametrize("form", [OLD, NEW])
def test_a_range_past_the_anchor_is_refused_in_either_form(form: str) -> None:
    r = many()
    reply, _ = r.respond(eb.Message(raw_json(form, [5, 21], r.checkpoints()[-1].anchor_digest)))
    assert reply.refusal is not None
    assert reply.refusal.reason == ("coverage_unsatisfiable" if reads(form) else "request_malformed")


@pytest.mark.parametrize("form", [OLD, NEW])
@pytest.mark.parametrize("content", [[5, 2], [4], [None, 3], ["a", "b"], [1, 2, 3], [-1, 2]])
def test_a_bad_range_is_malformed_in_either_form(form: str, content) -> None:
    r = many()
    reply, _ = r.respond(eb.Message(raw_json(form, content, r.checkpoints()[-1].anchor_digest)))
    assert reply.refusal is not None and reply.refusal.reason == "request_malformed"


def test_nulls_by_form() -> None:
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    assert r.respond(eb.Message(raw_json(OLD, None, pin)))[0].envelope is not None  # every checkpoint, as -02 and -03
    reply, _ = r.respond(eb.Message(raw_json(NEW, None, pin)))
    assert reply.refusal is not None and reply.refusal.reason == "request_malformed"


@renamed_only
def test_the_rename_keeps_every_check_on_the_received_octets() -> None:
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    other = NEW
    good = raw_json(other, [4, 12], pin)
    duplicate = good.replace(b'"subject":', b'"subject":{"full_history":null},"subject":', 1)
    assert r.respond(eb.Message(duplicate))[0].refusal.reason == "request_malformed"
    # A decoy member that is not the top-level subject does not make a malformed subject well formed.
    decoy = good.replace(f'"subject":{{"{other}":[4,12]}}'.encode(),
                         f'"subject":{{"a":1,"b":2}},"x":{{"subject":{{"{other}":[4,12]}}}}'.encode())
    assert decoy != good and r.respond(eb.Message(decoy))[0].refusal.reason == "request_malformed"
    # CBOR not in core deterministic encoding stays refused after the rename.
    pinned = raw_cbor(other, [4, 12], pin)
    non_minimal = pinned.replace(bytes([0x82, 0x04]), bytes([0x82, 0x18, 0x04]), 1)  # 4 as a one-byte uint
    assert non_minimal != pinned
    reply, _ = r.respond(eb.Message(non_minimal, eb.MEDIA_TYPE_CBOR))
    assert reply.refusal is not None and reply.refusal.reason == "request_malformed"


def test_the_old_form_is_refused_with_a_range_by_a_current_library() -> None:
    if OLD_READ:
        pytest.skip("this library reads the old form natively")
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    for octets, media in ((raw_json(OLD, [4, 12], pin), eb.MEDIA_TYPE_JSON), (raw_cbor(OLD, [4, 12], pin), eb.MEDIA_TYPE_CBOR)):
        reply, _ = r.respond(eb.Message(octets, media))
        assert reply.refusal is not None and reply.refusal.reason == "request_malformed"


def test_a_requester_sends_only_the_installed_libraries_form() -> None:
    other = NEW if OLD_READ else OLD
    content = (4, 12)
    with pytest.raises(eb.InvalidError):
        eb.EvidenceRequest(eb.Subject(other, content), eb.Coverage(expected_pin="0" * 64)).value()
    assert eb.EvidenceRequest(eb.checkpoint_range_subject(*content), eb.Coverage(expected_pin="0" * 64)).value()


@pytest.mark.parametrize("form", [OLD, NEW])
def test_the_refusal_reason_is_the_same_in_either_form(form: str) -> None:
    if not reads(form):
        pytest.skip("refused as malformed, not read")
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    subject = json.dumps({form: [4, 12]}, separators=(",", ":"))
    missing = f'{{"profile":"evidence-interop/0","subject":{subject}}}'.encode()
    both = (f'{{"coverage":{{"expected_pin":"{pin}","min_freshness":1}},'
            f'"profile":"evidence-interop/0","subject":{subject}}}').encode()
    for octets in (missing, both):
        assert r.respond(eb.Message(octets))[0].refusal.reason == "coverage_unsatisfiable"


@renamed_only
def test_an_extension_member_holding_a_look_alike_subject_does_not_hide_the_real_one() -> None:
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    other = NEW
    good = raw_json(other, [4, 12], pin)
    ext = ",".join(f'"ext{i}":{{"subject":{{"{other}":[1,2]}}}}' for i in range(20))
    look_alike = good.replace(b'"nonce"', ext.encode() + b',"nonce"', 1)
    assert look_alike != good
    reply, _ = r.respond(eb.Message(look_alike))
    assert reply.envelope is not None and json.loads(reply.message.octets)["subject"] == {other: [4, 12]}
    # The same in CBOR: a look-alike in an extension member sorted before "subject".
    cbor = cbor2.dumps({"subject": {other: [4, 12]}, "coverage": {"expected_pin": pin}, "profile": "evidence-interop/0",
                        "ext": {"subject": {other: [1, 2]}}}, canonical=True)
    reply, _ = r.respond(eb.Message(cbor, eb.MEDIA_TYPE_CBOR))
    assert reply.envelope is not None and cbor2.loads(reply.message.octets)["subject"] == {other: [4, 12]}


@renamed_only
def test_a_wide_cbor_map_and_a_deep_json_request() -> None:
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    other = NEW
    wide = {"subject": {other: [4, 12]}, "coverage": {"expected_pin": pin}}
    wide.update({f"x{i:02d}": i for i in range(30)})  # a top-level map head of two bytes
    reply, _ = r.respond(eb.Message(cbor2.dumps(wide, canonical=True), eb.MEDIA_TYPE_CBOR))
    assert reply.envelope is not None, reply.refusal
    deep = (b'{"coverage":{"expected_pin":"' + pin.encode() + b'"},"ext":' + b"[" * 20_000 + b"]" * 20_000
            + b',"subject":{"' + other.encode() + b'":[4,12]}}')
    reply, _ = r.respond(eb.Message(deep))
    assert reply.refusal is not None and reply.refusal.reason == "request_malformed"


@renamed_only
@pytest.mark.parametrize("form", [OLD, NEW])
def test_a_request_nested_to_the_librarys_limit_reads_the_same_in_either_form(form: str) -> None:
    from agent_action_capsule.canonical import MAX_NESTING_DEPTH
    r = many()
    pin = r.checkpoints()[-1].anchor_digest
    inside = MAX_NESTING_DEPTH - 2  # the request map and the ext member are two levels
    ext_json = b"[" * inside + b"]" * inside
    octets = (b'{"coverage":{"expected_pin":"' + pin.encode() + b'"},"ext":' + ext_json + b',"subject":{"'
              + form.encode() + b'":[4,12]}}')
    assert r.respond(eb.Message(octets))[0].envelope is not None
    nested: list = []
    for _ in range(inside - 1):
        nested = [nested]
    cbor = cbor2.dumps({"subject": {form: [4, 12]}, "coverage": {"expected_pin": pin}, "ext": nested}, canonical=True)
    assert r.respond(eb.Message(cbor, eb.MEDIA_TYPE_CBOR))[0].envelope is not None


def test_a_null_content_range_is_no_range_in_either_spelling() -> None:
    for form in (OLD, NEW):
        assert not is_checkpoint_range(eb.Subject(form))
        assert is_checkpoint_range(eb.Subject(form, (1, 2)))
