# SPDX-License-Identifier: Apache-2.0
"""The five-minute example as a user runs it: one command, a verdict and a page."""
import subprocess
import sys
from pathlib import Path

import run as example
from agent_action_capsule.canonical import jcs
from agent_action_capsule.evidence_request import parse_reply, request_digest, sign_envelope, sign_refusal

from capsule_emit.signing import LocalKeypairSigner

RUN = Path(__file__).resolve().parent / "run.py"


def run(tmp_path, *args):
    return subprocess.run([sys.executable, str(RUN), "--out", str(tmp_path), *args],
                          capture_output=True, text=True, timeout=300)


def test_the_four_verbs_end_valid_with_a_page(tmp_path):
    result = run(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    out = result.stdout
    for verb in ("RECORD", "ASK", "VERIFY", "SHOW"):
        assert f"\n{verb} " in f"\n{out}", verb
    assert "buyer   VALID" in out
    assert "seller  SIGNED REFUSAL" in out
    assert "carrier RECORDED ABSENCE" in out
    page = tmp_path / "five-minute.html"
    assert out.rstrip().endswith(str(page.resolve()))
    html = page.read_text(encoding="utf-8")
    assert "place_order" in html and "accept_order" in html
    assert "not_authorized" in html
    assert "http://" not in html and "https://" not in html  # nothing to fetch


def test_one_changed_byte_is_invalid_and_exits_non_zero(tmp_path):
    result = run(tmp_path, "--tamper")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "buyer   INVALID" in result.stdout
    assert "artifact does not hash to its signed digest" in result.stdout
    # The other two answers are unaffected by the change to the buyer's bundle.
    assert "seller  SIGNED REFUSAL" in result.stdout
    assert (tmp_path / "five-minute.html").is_file()


def test_a_refusal_holds_only_under_the_pinned_key(tmp_path):
    seller = LocalKeypairSigner(tmp_path / "seller.pem", algorithm="EdDSA")
    stranger = LocalKeypairSigner(tmp_path / "stranger.pem", algorithm="EdDSA")
    request = jcs({"subject": {"correlation": "order-1001"}, "coverage": {"min_freshness": 1}})
    reply = jcs(sign_refusal(request_digest(request), "not_authorized", signer=stranger,
                             issued_at="2026-12-08T00:00:00Z").to_dict())
    assert not example.verify_refusal_reply("seller", reply, request, seller.key_id).ok
    assert example.verify_refusal_reply("seller", reply, request, stranger.key_id).ok
    other_request = jcs({"subject": {"correlation": "order-1002"}, "coverage": {"min_freshness": 1}})
    assert not example.verify_refusal_reply("seller", reply, other_request, stranger.key_id).ok


def test_a_bundle_is_checked_even_when_its_sender_signed_it(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.delenv("CAPSULE_WITNESS_URL", raising=False)
    buyer, seller, _ = example.record(tmp_path)
    keys = {"buyer.example": buyer.signer.key_id, "seller.example": seller.signer.key_id}
    request = jcs({"subject": {"correlation": "order-1001"}, "coverage": {"min_freshness": 1}})
    reply = example.respond(buyer, request, discloses=True)
    assert example.verify_bundle_reply("buyer", reply, request, keys["buyer.example"], keys).ok

    # The buyer signs an envelope over a bundle it altered: the envelope checks,
    # the bundle does not.
    envelope = parse_reply(reply)
    altered = envelope.artifact.replace(b'"operator":"buyer.example"', b'"operator":"cuyer.example"', 1)
    resigned = sign_envelope(request, envelope.subject, envelope.anchor_digest, altered, signer=buyer.signer,
                             issued_at=envelope.issued_at, freshness=envelope.freshness).encode("json")
    verdict = example.verify_bundle_reply("buyer", resigned, request, keys["buyer.example"], keys)
    assert not verdict.ok
    assert "bundle: At least one record does not match its own id." in verdict.lines

    # A record signed by a key the auditor holds for no party does not hold either.
    only_buyer = {"buyer.example": keys["buyer.example"]}
    assert not example.verify_bundle_reply("buyer", reply, request, keys["buyer.example"], only_buyer).ok
