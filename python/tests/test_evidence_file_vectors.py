# SPDX-License-Identifier: Apache-2.0
"""Evidence files saved by an independent producer on a live two-node run
(``test-vectors/evidence-file``). Their checkpoints' signatures hold, but the
signed claims are not in deterministic CBOR order, so they are refused for
that and nothing else, whichever checkpointed-local-log release is installed."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import cbor2
import pytest

pytest.importorskip("cll.checkpoint.index")

from _stub_receipt import build_stub_receipt_b64, checkpoint_entry_hash  # noqa: E402
from cll.checkpoint import root_from_peaks  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from test_evidence_file_witnesses import WITNESS, _directory  # noqa: E402

from capsule_emit.cli import main  # noqa: E402
from capsule_emit.evidence_file import (  # noqa: E402
    CHECKPOINT_CLAIMS_ORDER,
    CHECKPOINT_CLAIMS_ORDER_LINE,
    check_evidence_file,
)

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors" / "evidence-file"
FILES = ["two-node-provider.json", "two-node-requester.json"]
LINE = (
    "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, "
    "as the format requires. checkpointed-local-log (Rust) 0.2.0 and earlier wrote this order. "
    "Nothing here shows the content was changed after signing."
)


def _load(name: str = FILES[0]) -> dict:
    return json.loads((VECTORS / name).read_text())


def _status(check) -> dict:
    return {c.name: c for c in check.checks}


def _refused_for_order(bundle: dict) -> bool:
    return CHECKPOINT_CLAIMS_ORDER in _status(check_evidence_file(bundle))["checkpoint"].findings


@pytest.mark.parametrize("name", FILES)
def test_a_live_evidence_file_is_refused_for_its_claim_order(name):
    check = check_evidence_file(_load(name))
    status = _status(check)
    assert status["checkpoint"].status == "fail"
    assert status["checkpoint"].findings == (CHECKPOINT_CLAIMS_ORDER,)
    assert status["checkpoint"].plain == CHECKPOINT_CLAIMS_ORDER_LINE == LINE
    for other in ("records", "signatures", "graph_closure"):
        assert status[other].status == "pass", (other, status[other].findings)
    # Nothing is credited to the refused checkpoint.
    assert not check.checkpoint_authenticated and check.checkpoint == {}
    assert check.signer_matches_checkpoint is None
    assert [r.seq for r in check.records] == [1]
    assert check.verdict == "INVALID"
    interval, membership = status["interval_coverage"], status["per_record_membership"]
    # A verifier that only accepts a range root equal to the checkpoint's fails
    # both; one that accepts the consistency-bound range can show neither
    # without the checkpoint.
    assert {interval.status, membership.status} in ({"fail"}, {"withheld"})


def test_the_bundle_digest_is_the_whole_files():
    from agent_action_capsule.bundle import verify_bundle

    bundle = _load()
    assert check_evidence_file(bundle).bundle_digest == verify_bundle(bundle, strict=True).bundle_digest


def test_verify_bundle_says_the_line(capsys):
    assert main(["verify", "--bundle", str(VECTORS / FILES[0])]) == 1
    out = capsys.readouterr().out
    row = next(line for line in out.splitlines() if LINE in line)
    assert row.strip().startswith("FAIL")
    assert not any(word in out.lower() for word in ("tampered", "malformed", "signature failed"))


def test_a_trusted_witnesss_receipt_is_not_checked_against_a_refused_checkpoint():
    bundle = _load()
    entry_hash = checkpoint_entry_hash(bundle["checkpoint"])
    bundle["checkpoint"]["witnesses"] = [
        {"ts_url": WITNESS, "entry_hash": entry_hash, "receipt_b64": build_stub_receipt_b64(entry_hash),
         "leaf_index": "0", "tree_size": "1"}
    ]
    check = check_evidence_file(bundle, witness_directory=_directory())
    assert check.witness.status == "withheld"
    assert check.witness.findings == ("checkpoint_unverified",)
    assert all(r["status"] != "pass" for r in check.witness_receipts)
    assert _status(check)["checkpoint"].findings == (CHECKPOINT_CLAIMS_ORDER,)


def test_another_failure_keeps_its_own_check():
    bundle = _load()
    bundle["records"][0]["timestamp"] = "2020-01-01T00:00:00Z"
    status = _status(check_evidence_file(bundle))
    assert status["records"].status == "fail"
    assert status["checkpoint"].findings == (CHECKPOINT_CLAIMS_ORDER,)


# --- when the reason does not apply ----------------------------------------------------


def _statement(bundle: dict) -> list:
    encoded = bundle["checkpoint"]["cose"]
    return cbor2.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))).value


def _with_statement(bundle: dict, parts: list) -> dict:
    raw = cbor2.dumps(cbor2.CBORTag(18, parts))
    bundle["checkpoint"]["cose"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return bundle


def _with_claims(change) -> dict:
    """The live file's claims after ``change``, still in their order, newly signed."""

    def payload_of(payload: bytes) -> bytes:
        claims = cbor2.loads(payload)
        change(claims)
        return cbor2.dumps(claims)

    return _newly_signed(payload_of)


def _newly_signed(payload_of=lambda payload: payload) -> dict:
    """The live file's claims, in their order, under a key made here."""
    bundle = _load()
    protected_bytes, unprotected, payload, _ = _statement(bundle)
    key = Ed25519PrivateKey.generate()
    kid = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    protected = cbor2.loads(protected_bytes)
    protected[4] = kid
    protected_bytes, payload = cbor2.dumps(protected), payload_of(payload)
    signature = key.sign(cbor2.dumps(["Signature1", protected_bytes, b"", payload]))
    bundle["checkpoint"]["key_id"] = kid.hex()
    return _with_statement(bundle, [protected_bytes, unprotected, payload, signature])


def test_the_reason_follows_the_claims_not_the_key():
    assert _refused_for_order(_newly_signed())


def test_another_writers_order_is_refused_without_naming_a_writer():
    def backwards(payload: bytes) -> bytes:
        return cbor2.dumps(dict(reversed(list(cbor2.loads(payload).items()))))

    checkpoint = _status(check_evidence_file(_newly_signed(backwards)))["checkpoint"]
    assert checkpoint.findings == (CHECKPOINT_CLAIMS_ORDER,)
    assert checkpoint.plain == (
        "Not valid: the signature holds, but the checkpoint's claims are not in deterministic CBOR order, "
        "as the format requires. Nothing here shows the content was changed after signing."
    )


def test_an_extension_claim_does_not_hide_the_order():
    assert _refused_for_order(_with_claims(lambda claims: claims.update(extension=None)))


def test_a_shortest_form_float_extension_does_not_hide_the_order():
    # {…, "extension": 1.5} with 1.5 as a half float, its shortest form.
    def half_float(payload: bytes) -> bytes:
        assert payload[0] >> 5 == 5 and payload[0] & 0x1F < 23
        return bytes([payload[0] + 1]) + payload[1:] + cbor2.dumps("extension") + bytes.fromhex("f93e00")

    assert _refused_for_order(_newly_signed(half_float))


def test_a_claim_of_growth_with_no_consistency_proof_gets_no_such_reason():
    # Signed and copied consistently, so the missing proof is the only fault beside the order.
    bundle = _with_claims(lambda claims: claims.update(prev_size=1, prev_commitment=cbor2.dumps([bytes(32)])))
    bundle["checkpoint"]["prev_size"] = 1
    bundle["checkpoint"]["prev_root"] = root_from_peaks([bytes(32)]).hex()
    assert not _refused_for_order(bundle)


def test_padded_base64_gets_no_such_reason():
    bundle = _load()
    cose = bundle["checkpoint"]["cose"]
    bundle["checkpoint"]["cose"] = cose + "=" * (-len(cose) % 4 or 4)
    assert not _refused_for_order(bundle)


def test_a_signature_that_does_not_hold_gets_no_such_reason():
    bundle = _load()
    parts = list(_statement(bundle))
    parts[3] = parts[3][:-1] + bytes([parts[3][-1] ^ 1])
    assert not _refused_for_order(_with_statement(bundle, parts))


def test_a_small_order_key_gets_no_such_reason():
    bundle = _load()
    protected_bytes, unprotected, payload, _ = _statement(bundle)
    identity = bytes([1]) + bytes(31)  # a small-order point
    protected = cbor2.loads(protected_bytes)
    protected[4] = identity
    bundle["checkpoint"]["key_id"] = identity.hex()
    parts = [cbor2.dumps(protected), unprotected, payload, identity + bytes(32)]
    assert not _refused_for_order(_with_statement(bundle, parts))


def test_another_encoding_fault_beside_the_order_gets_no_such_reason():
    def long_integer(payload: bytes) -> bytes:
        short = cbor2.dumps("log_size") + cbor2.dumps(63)
        assert short in payload
        return payload.replace(short, cbor2.dumps("log_size") + b"\x19\x00\x3f")

    assert not _refused_for_order(_newly_signed(long_integer))


@pytest.mark.parametrize(
    "member, value",
    [
        ("log_id", "another-log"),
        ("mmr_size", 62),
        ("mmr_size", "63"),
        ("root", "00" * 32),
        ("key_id", "00" * 32),
        ("timestamp", "2020-01-01T00:00:00.000Z"),
        ("prev_size", 1),
        ("prev_root", "00" * 32),
    ],
)
def test_a_copy_that_differs_from_the_signed_claims_gets_no_such_reason(member, value):
    bundle = _load()
    bundle["checkpoint"][member] = value
    assert not _refused_for_order(bundle)


@pytest.mark.parametrize("member", ["log_id", "mmr_size", "root"])
def test_a_missing_copy_gets_no_such_reason(member):
    bundle = _load()
    del bundle["checkpoint"][member]
    assert not _refused_for_order(bundle)


def test_a_certificate_naming_another_log_gets_no_such_reason():
    bundle = copy.deepcopy(_load())
    bundle["completeness_certificate"]["log_id"] = "another-log"
    assert not _refused_for_order(bundle)


@pytest.mark.parametrize("cose", [None, 7, "", "not base64!", "AAAA"])
def test_an_unreadable_statement_never_raises(cose):
    bundle = _load()
    bundle["checkpoint"]["cose"] = cose
    check = check_evidence_file(bundle)
    assert CHECKPOINT_CLAIMS_ORDER not in _status(check)["checkpoint"].findings
