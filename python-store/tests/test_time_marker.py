"""The Capsule member that states a record's time markers (evidencebook#1330):
the withheld bundles Go wrote (testdata/time-marker) read the same here, and a
header that carries the markers is sealed and checked with the same member."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import capsule_emit_store as eb
from capsule_emit_store._capsule import seal_record
from capsule_emit_store.book import _header_commitment
from capsule_emit_store.errors import InvalidError
from capsule_emit_store.record import Header
from capsule_emit_store.subject_bundle import read_bundle
from capsule_emit_store.time_marker import TimeMarker, parse_time_marker, read_time_marker, time_marker_for

from agent_action_capsule.canonical import jcs

DIR = Path(__file__).resolve().parents[2] / "go" / "store" / "testdata" / "time-marker"
AT = datetime(2026, 9, 20, 9, 30, tzinfo=timezone.utc)


def _signer():
    return eb.Ed25519Signer(hashlib.sha256(b"time marker tests").digest())


def _header(**kw) -> Header:
    base = dict(book_id="case", seq=1, record_type="observation", epistemic_type="observed_event",
                committed_at="2026-09-20T09:30:00Z", subject_ref="s")
    base.update(kw)
    return Header(**base)


def _seal(header: Header):
    header_bytes = jcs(header.value())
    record_id, capsule, _ = seal_record(header, header_bytes, operator="op", developer="eb", at=AT, signer=_signer())
    return record_id, capsule, header_bytes


def test_reads_the_withheld_bundles_go_wrote():
    index = json.loads((DIR / "index.json").read_text())
    assert len(index) == 6
    for name, want in index.items():
        verified = read_bundle((DIR / f"{name}.json").read_bytes())
        peer = next(r for r in verified.records if r.record_id == want["record_id"])
        assert peer.header is None, f"{name}: the header is withheld"
        assert peer.time_marker == TimeMarker(want["known"], want["placed"], want["placed_records"], want["reproduced"]), name
        # An absent member is never known: the old withheld bundle proves nothing.
        assert peer.time_marker.known == (want["member"] is not None), name


def test_a_marked_header_is_sealed_with_its_member():
    placed = _header(placement=("stated", "self_attested", "2026-09-26T12:00:01Z"))
    record_id, capsule, header_bytes = _seal(placed)
    assert capsule["evidence_time_marker"] == {"rule": 1, "placement": "stated"}
    assert _header_commitment(record_id, capsule, header_bytes) == ""

    record_id, capsule, header_bytes = _seal(_header(reproduction="caller"))
    assert capsule["evidence_time_marker"] == {"rule": 1, "reproduction": "caller"}
    assert _header_commitment(record_id, capsule, header_bytes) == ""

    record_id, capsule, header_bytes = _seal(_header(seq=3, record_type="close", placed_records=2))
    assert capsule["evidence_time_marker"] == {"rule": 1, "placed_records": 2}
    assert _header_commitment(record_id, capsule, header_bytes) == ""

    # The sealer states the rule on an unmarked header too (evidencebook#1336):
    # provably unmarked, not unknown.
    record_id, capsule, header_bytes = _seal(_header())
    assert capsule["evidence_time_marker"] == {"rule": 1}
    assert read_time_marker(capsule) == TimeMarker(known=True)
    assert _header_commitment(record_id, capsule, header_bytes) == ""


def test_a_marked_record_sealed_before_the_member_still_checks():
    # An older sealer: the same header, no member. Absence is "unknown", not a refusal.
    reproduced = _header(reproduction="caller")
    header_bytes = jcs(reproduced.value())
    _, legacy, _ = seal_record(reproduced, header_bytes, operator="op", developer="eb", at=AT, signer=_signer())
    legacy.pop("capsule_id")
    legacy.pop("evidence_time_marker")
    from agent_action_capsule.canonical import compute_capsule_id

    legacy["capsule_id"] = compute_capsule_id(legacy)
    assert _header_commitment(legacy["capsule_id"], legacy, header_bytes) == ""


def test_a_member_that_disagrees_with_its_header_is_refused():
    _, placed_capsule, _ = _seal(_header(placement=("stated", "self_attested", "2026-09-26T12:00:01Z")))
    unmarked = _header()
    header_bytes = jcs(unmarked.value())
    # The placed capsule's member under an unmarked header's commitment.
    forged = dict(_seal(unmarked)[1])
    forged.pop("capsule_id")
    forged["evidence_time_marker"] = placed_capsule["evidence_time_marker"]
    from agent_action_capsule.canonical import compute_capsule_id

    forged["capsule_id"] = compute_capsule_id(forged)
    detail = _header_commitment(forged["capsule_id"], forged, header_bytes)
    assert "disagrees" in detail


def _open_book() -> eb.Book:
    signer = eb.Ed25519Signer(hashlib.sha256(b"case signer").digest())
    log_key = eb.Ed25519Signer(hashlib.sha256(b"case log").digest())
    return eb.Book("case", "case-operator", signer=signer, log_id="case-log", log_key=log_key, now=lambda: AT)


def test_the_sealer_alone_sets_the_member():
    book = _open_book()
    with pytest.raises(InvalidError):
        book.append(eb.Entry(record_type="observation", epistemic_type="observed_event", subject_ref="s",
                             members={"evidence_time_marker": {"rule": 1}}))
    assert book.size() == 0


@pytest.mark.parametrize("text", [
    "[]", "null", "{}", '{"rule":2}', '{"rule":"1"}', '{"rule":1.0}', '{"rule":true}', '{"rule":1,"extra":true}',
    '{"rule":1,"placement":"actual"}', '{"rule":1,"reproduction":"clock"}', '{"rule":1,"placed_records":0}',
    '{"rule":1,"placed_records":-1}', '{"rule":1,"placed_records":"2"}', '{"rule":1,"placed_records":true}',
    '{"rule":1,"placement":null}', '{"rule":1,"placement":"stated","reproduction":"caller"}',
    '{"rule":1,"placement":"stated","placed_records":1}',
])
def test_malformed_members_are_refused(text):
    with pytest.raises(InvalidError):
        parse_time_marker(json.loads(text))


def test_well_formed_members():
    assert parse_time_marker({"rule": 1}) == TimeMarker(True)
    assert parse_time_marker({"rule": 1, "placement": "stated"}) == TimeMarker(True, placed=True)
    assert parse_time_marker({"rule": 1, "placed_records": 3}) == TimeMarker(True, placed_records=3)
    assert parse_time_marker({"rule": 1, "placed_records": 3_000_000_000}).placed_records == 3_000_000_000
    assert parse_time_marker({"rule": 1, "placed_records": 2**53 - 1}).placed_records == 2**53 - 1
    with pytest.raises(InvalidError):  # past the interoperable integer range, as Go and Rust read it
        parse_time_marker({"rule": 1, "placed_records": 2**53})
    assert parse_time_marker({"rule": 1, "reproduction": "caller", "placed_records": 2}) == TimeMarker(
        True, placed_records=2, reproduced=True)
    assert time_marker_for(_header()) is None
    assert time_marker_for(_header(), rule=True) == {"rule": 1}


class _Originals:
    def __init__(self):
        self.held = []

    def put(self, record):
        self.held.append(record)


def test_a_caller_sealed_capsule_carries_the_sealers_member_exactly():
    from types import SimpleNamespace

    signer = eb.Ed25519Signer(hashlib.sha256(b"case signer").digest())
    log_key = eb.Ed25519Signer(hashlib.sha256(b"case log").digest())
    originals = _Originals()
    book = eb.Book("case", "case-operator", signer=signer, log_id="case-log", log_key=log_key,
                   now=lambda: AT, originals=originals)

    def sealer(extra):
        def seal(header, header_bytes):
            from agent_action_capsule.canonical import compute_capsule_id
            from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
            from capsule_emit_store.signer import sign1

            members = {"evidence_record_header": json.loads(header_bytes), **extra}
            _, capsule, _ = seal_record(header, header_bytes, operator="case-operator", developer="eb", at=AT,
                                        signer=signer, members=members)
            # A caller-sealed capsule's member is the caller's to state, and
            # the book's rule for it is unchanged: none for an unmarked header
            # of a plain book. Take the sealer's member off and put back what
            # this test's caller says.
            capsule.pop("evidence_time_marker", None)
            if "evidence_time_marker" in extra:
                capsule["evidence_time_marker"] = extra["evidence_time_marker"]
            # The capsule carries its header inline, not as a digest: finish it
            # (id and envelope) after that, so it verifies as itself.
            capsule.pop("model_attestation")
            capsule.pop("capsule_id")
            capsule_id = compute_capsule_id(capsule)
            capsule["capsule_id"] = capsule_id
            envelope = sign1(signer, {3: CAPSULE_ID_MEDIA_TYPE, 4: signer.public_key(), 1: -8}, bytes.fromhex(capsule_id))
            return SimpleNamespace(capsule_id=capsule_id, payload=jcs(capsule), envelope=envelope)
        return seal

    entry = eb.Entry(record_type="observation", epistemic_type="observed_event", subject_ref="s")
    # Control: with no member, the same sealer's capsule for an unmarked header
    # is accepted, so the refusals below are the member's and nothing else.
    record = book.append_capsule(entry, [], sealer({}))
    assert record.seq == 1
    entry = eb.Entry(record_type="observation", epistemic_type="observed_event", subject_ref="s2")
    # An unmarked header in a plain book calls for no member: one is refused,
    # whatever its value.
    for extra in ({"evidence_time_marker": {"rule": 1}}, {"evidence_time_marker": {"rule": 1, "placement": "stated"}}):
        with pytest.raises(InvalidError, match="evidence_time_marker (disagrees|is not)"):
            book.append_capsule(entry, [], sealer(extra))
        assert book.size() == 1, "a refused capsule writes nothing"


def test_a_plain_live_book_states_the_rule_on_every_record():
    # evidencebook#1336: the book's own sealer writes {"rule": 1} on a record
    # with no marker, so absence means only "sealed before the rule".
    book = _open_book()
    record = book.append(eb.Entry(record_type="observation", epistemic_type="observed_event", subject_ref="s"))
    capsule = book._stored[record.record_id].capsule
    assert capsule["evidence_time_marker"] == {"rule": 1}
    assert read_time_marker(capsule) == TimeMarker(known=True)
