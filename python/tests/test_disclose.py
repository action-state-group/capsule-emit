# SPDX-License-Identifier: Apache-2.0
"""Tests for ``capsule_emit.disclose``.

Builds real checkpoint chains through ``seal()`` + the default witness
wiring (same stub-TS harness as ``tests/test_record_proof.py``), then checks that
``disclose()`` assembles bundle + selected payload content + a completeness
statement + audience-suppression profile + its own self-sealed disclosure
record — and that ``verify_disclosure()`` genuinely checks each piece
(every negative case below flips exactly one thing and confirms the mutant
is caught).
"""

from __future__ import annotations

import copy
import http.server
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest
from _stub_receipt import (
    TEST_TS_PUBLIC_KEY_PEM,
    build_stub_receipt_b64,
    checkpoint_dict_from_cose,
    checkpoint_entry_hash,
)

from capsule_emit import ledger as ledger_mod
from capsule_emit import push, seal, witness
from capsule_emit.disclose import (
    DiscloseError,
    Disclosure,
    disclose,
    verify_disclosure,
    verify_disclosure_detailed,
)
from capsule_emit.record_proof import RecordProofError, record_proof

# ---------------------------------------------------------------------------
# Hermetic stub Transparency Service — same shape as test_record_proof.py
# ---------------------------------------------------------------------------


class _StubWitnessTSHandler(http.server.BaseHTTPRequestHandler):
    received: list[dict] = []

    def log_message(self, *_args):
        pass

    def do_POST(self):
        if self.path == "/checkpoints":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                body = checkpoint_dict_from_cose(raw)
            except ValueError as exc:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(str(exc).encode())
                return
            self.received.append(body)
            entry_hash = checkpoint_entry_hash(body)
            resp = {
                "entry_hash": entry_hash,
                "receipt_b64": build_stub_receipt_b64(entry_hash),
                "leaf_index": 0,
                "tree_size": 1,
            }
            payload = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def _start_stub_ts():
    received: list[dict] = []
    handler_cls = type("_BoundStubWitnessTSHandler", (_StubWitnessTSHandler,), {"received": received})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}", received, srv.shutdown


@pytest.fixture
def stub_ts(monkeypatch):
    # A local witness. No witness has a built-in key: a test that needs a
    # stamp to read WITNESSED passes this stub's key (TEST_TS_PUBLIC_KEY_PEM).
    base_url, received, stop = _start_stub_ts()
    monkeypatch.setenv("CAPSULE_WITNESS_URL", base_url)
    yield base_url, received
    stop()


@pytest.fixture(autouse=True)
def _clean_witness_state():
    witness._counts.clear()
    witness._armed_at.clear()
    witness._states.clear()
    witness._dispatch_locks.clear()
    witness._notice_printed = False
    yield
    witness._counts.clear()
    witness._armed_at.clear()
    witness._states.clear()
    witness._dispatch_locks.clear()
    witness._notice_printed = False


def _wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    ok = predicate()
    while not ok and time.monotonic() < deadline:
        time.sleep(0.01)
        ok = predicate()
    return ok


def _stamp_count(ledger_path) -> int:
    entries = ledger_mod.read_ledger_entries(ledger_path)
    return sum(1 for e in entries if e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND)


# ---------------------------------------------------------------------------
# Three checkpointed records with distinct agent_input/agent_output — the
# common fixture for record-selection, payload, and completeness tests.
# ---------------------------------------------------------------------------


@pytest.fixture
def three_record_ledger(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "3")
    ts_url, _received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"

    caps = []
    payloads = []
    for i in range(3):
        agent_input = {"n": i, "kind": "input"}
        agent_output = {"n": i, "kind": "output"}
        result = seal(
            agent_input,
            action=f"act-{i}",
            operator="acme",
            agent_output=agent_output,
            anchor=False,
            ledger=ledger_path,
            witness_url=ts_url,
        )
        caps.append(result.capsule)
        payloads.append((agent_input, agent_output))
    assert _wait_for(lambda: _stamp_count(ledger_path) >= 1)

    return ledger_path, caps, payloads


def _reveal_all(caps, payloads):
    return {
        caps[i]["capsule_id"]: {"agent_input": payloads[i][0], "agent_output": payloads[i][1]}
        for i in range(len(caps))
    }


# ---------------------------------------------------------------------------
# Record selection — single id, contiguous range, explicit list.
# ---------------------------------------------------------------------------


def test_a_disclosure_record_declares_jcs(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    disclose(ledger_path, cid, audience="auditor", reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}})
    last = json.loads(open(ledger_path).read().splitlines()[-1])
    assert last["kind"] == "disclosure_record"
    assert last["canonicalization_id"] == "jcs"


def test_disclose_single_id_is_contiguous(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    assert d.record_ids == (cid,)
    assert d.completeness["records_mode"] == "contiguous"
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_accepts_unambiguous_prefix(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    prefix = cid[:10]
    d = disclose(ledger_path, prefix, audience="auditor", payloads="selected")
    assert d.record_ids == (cid,)


def test_disclose_range_is_contiguous(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    selector = f"{caps[0]['capsule_id']}..{caps[2]['capsule_id']}"
    d = disclose(ledger_path, selector, audience="auditor", reveal=_reveal_all(caps, payloads))
    assert d.record_ids == tuple(c["capsule_id"] for c in caps)
    assert d.completeness["records_mode"] == "contiguous"
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_explicit_list_is_producer_selected(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    selector = f"{caps[0]['capsule_id']},{caps[2]['capsule_id']}"  # skips caps[1]
    reveal = {
        caps[0]["capsule_id"]: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]},
        caps[2]["capsule_id"]: {"agent_input": payloads[2][0], "agent_output": payloads[2][1]},
    }
    d = disclose(ledger_path, selector, audience="auditor", reveal=reveal)
    assert d.record_ids == (caps[0]["capsule_id"], caps[2]["capsule_id"])
    assert d.completeness["records_mode"] == "producer-selected"
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_explicit_list_dedupes_and_orders_by_ledger_position(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    selector = f"{caps[2]['capsule_id']},{caps[0]['capsule_id']},{caps[0]['capsule_id']}"
    d = disclose(ledger_path, selector, audience="auditor", payloads="selected")
    assert d.record_ids == (caps[0]["capsule_id"], caps[2]["capsule_id"])


def test_disclose_range_backwards_raises(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    selector = f"{caps[2]['capsule_id']}..{caps[0]['capsule_id']}"
    with pytest.raises(DiscloseError, match="backwards"):
        disclose(ledger_path, selector, audience="auditor", payloads="selected")


def test_disclose_unknown_capsule_id_raises(three_record_ledger):
    ledger_path, _caps, _payloads = three_record_ledger
    with pytest.raises(DiscloseError, match="no record matches"):
        disclose(ledger_path, "f" * 64, audience="auditor", payloads="selected")


def test_disclose_ambiguous_prefix_raises(three_record_ledger):
    from capsule_emit.disclose import _match_one

    records = [{"capsule_id": "aaaaaaaa1111"}, {"capsule_id": "aaaaaaaa2222"}]
    with pytest.raises(DiscloseError, match="matches 2 records"):
        _match_one(records, "aaaaaaaa")


def test_disclose_cannot_target_a_checkpoint_stamp_entry(three_record_ledger):
    ledger_path, _caps, _payloads = three_record_ledger
    entries = ledger_mod.read_ledger_entries(ledger_path)
    stamp = next(e for e in entries if e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND)
    with pytest.raises(DiscloseError, match="no record matches"):
        disclose(ledger_path, stamp["capsule_id"], audience="auditor", payloads="selected")


def test_disclose_empty_ledger_raises(tmp_path):
    with pytest.raises(DiscloseError, match="empty or not found"):
        disclose(tmp_path / "nope.jsonl", "f" * 64, audience="auditor", payloads="selected")


def test_disclose_uncovered_record_raises(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ts_url, _received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    result = seal(
        None, action="lonely", operator="acme", anchor=False, ledger=ledger_path, witness_url=ts_url
    )
    with pytest.raises(DiscloseError, match="cannot bundle"):
        disclose(ledger_path, result.capsule["capsule_id"], audience="auditor", payloads="selected")


# ---------------------------------------------------------------------------
# Payload completeness — payloads="all" vs "selected", and the
# equivocation-honesty refusal.
# ---------------------------------------------------------------------------


def test_disclose_payloads_all_requires_every_eligible_field(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="payloads='all'"):
        disclose(
            ledger_path,
            cid,
            audience="auditor",
            payloads="all",
            reveal={cid: {"agent_input": payloads[0][0]}},  # agent_output missing
        )


def test_disclose_payloads_selected_allows_partial(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        payloads="selected",
        reveal={cid: {"agent_input": payloads[0][0]}},
    )
    assert d.envelopes[cid]["disclosures"] == {"agent_input": payloads[0][0]}
    assert d.completeness["payloads_mode"] == "selected"
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_default_payloads_mode_is_all(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    assert d.completeness["payloads_mode"] == "all"


def test_disclose_no_reveal_is_bundle_only(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(ledger_path, cid, audience="auditor", payloads="selected")
    assert d.envelopes[cid]["disclosures"] == {}
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_invalid_payloads_mode_raises(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="payloads must be one of"):
        disclose(ledger_path, cid, audience="auditor", payloads="everything")


def test_disclose_mismatched_payload_digest_raises(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="does not match"):
        disclose(
            ledger_path,
            cid,
            audience="auditor",
            payloads="selected",
            reveal={cid: {"agent_input": {"wrong": "value"}}},
        )


def test_disclose_reveal_for_unselected_record_raises(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    selected_cid = caps[0]["capsule_id"]
    other_cid = caps[1]["capsule_id"]
    with pytest.raises(DiscloseError, match="not part of"):
        disclose(
            ledger_path,
            selected_cid,
            audience="auditor",
            payloads="selected",
            reveal={other_cid: {"agent_input": payloads[1][0]}},
        )


def test_disclose_reveal_unknown_field_raises(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="not one of"):
        disclose(
            ledger_path,
            cid,
            audience="auditor",
            payloads="selected",
            reveal={cid: {"not_a_field": {}}},
        )


# ---------------------------------------------------------------------------
# Audience-suppression profile.
# ---------------------------------------------------------------------------


def test_disclose_suppress_excludes_field_from_all_requirement(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="public",
        payloads="all",
        reveal={cid: {"agent_input": payloads[0][0]}},
        suppress=["agent_output"],
    )
    assert d.suppressed_fields == ("agent_output",)
    assert "agent_output" not in d.envelopes[cid]["disclosures"]
    assert "agent_output" in d.completeness["payloads_note"]
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_suppress_and_reveal_same_field_conflict_raises(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="cannot be disclosed and suppressed"):
        disclose(
            ledger_path,
            cid,
            audience="public",
            payloads="selected",
            reveal={cid: {"agent_input": payloads[0][0]}},
            suppress=["agent_input"],
        )


def test_disclose_suppress_unknown_field_raises(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="unknown field"):
        disclose(ledger_path, cid, audience="public", payloads="selected", suppress=["ssn"])


# ---------------------------------------------------------------------------
# The self-sealing disclosure record — persisted, signed, and NOT a
# capsule for any other consumer.
# ---------------------------------------------------------------------------


def test_disclosure_record_is_persisted_and_excluded_from_read_ledger(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    before = len(ledger_mod.read_ledger_entries(ledger_path))
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    entries = ledger_mod.read_ledger_entries(ledger_path)
    assert len(entries) == before + 1
    assert entries[-1]["capsule_id"] == d.disclosure_record["capsule_id"]
    assert entries[-1]["kind"] == ledger_mod.DISCLOSURE_RECORD_KIND

    # never leaks into the capsule-only view
    capsule_ids = {c["capsule_id"] for c in ledger_mod.read_ledger(ledger_path)}
    assert d.disclosure_record["capsule_id"] not in capsule_ids


def test_disclosure_record_cannot_be_targeted_by_bundle(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    with pytest.raises(RecordProofError, match="no record matches"):
        record_proof(ledger_path, d.disclosure_record["capsule_id"])


def test_disclosure_record_becomes_an_mmr_leaf_for_the_next_checkpoint(
    three_record_ledger, stub_ts, monkeypatch
):
    ledger_path, caps, payloads = three_record_ledger
    ts_url, _received = stub_ts
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    before = _stamp_count(ledger_path)
    seal(None, action="another", operator="acme", anchor=False, ledger=ledger_path, witness_url=ts_url)
    seal(None, action="another2", operator="acme", anchor=False, ledger=ledger_path, witness_url=ts_url)
    assert _wait_for(lambda: _stamp_count(ledger_path) > before)

    # the disclosure record is now indexed as a leaf just like any other
    # entry, via the raw MMR reconstruction (not disclose()'s own
    # capsule-only resolver, which deliberately can't target it)
    from capsule_emit.checkpoint import core as mmr_core
    from capsule_emit.checkpoint.emit import CheckpointRecord

    entries = ledger_mod.read_ledger_entries(ledger_path)
    checkpoints = [
        CheckpointRecord.from_dict(e["checkpoint"])
        for e in entries
        if e.get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND
    ]
    disclosure_seq = next(
        i for i, e in enumerate(entries, start=1) if e.get("capsule_id") == d.disclosure_record["capsule_id"]
    )
    covering = next(cp for cp in checkpoints if mmr_core.leaf_count(cp.mmr_size) >= disclosure_seq)
    assert mmr_core.leaf_count(covering.mmr_size) >= disclosure_seq


# ---------------------------------------------------------------------------
# Serialization round-trip.
# ---------------------------------------------------------------------------


def test_disclosure_json_roundtrip_still_verifies(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    raw = json.dumps(d.to_dict())
    restored = Disclosure.from_dict(json.loads(raw))
    ok, errors = verify_disclosure(restored)
    assert ok, errors
    assert restored.to_dict() == d.to_dict()


# ---------------------------------------------------------------------------
# Mutation tests — every negative check in verify_disclosure must actually
# catch its mutant, one field at a time.
# ---------------------------------------------------------------------------


@pytest.fixture
def valid_disclosure(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    return disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )


def test_verify_disclosure_catches_tampered_record_signature(valid_disclosure):
    d = valid_disclosure
    tampered = dict(d.disclosure_record)
    tampered["signature"] = "00" * 64
    mutant = replace(d, disclosure_record=tampered)
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("signature" in e for e in errors)


def test_verify_disclosure_catches_tampered_record_content(valid_disclosure):
    d = valid_disclosure
    tampered = dict(d.disclosure_record)
    tampered["audience"] = "someone-else"  # content changed, capsule_id/signature stale
    mutant = replace(d, disclosure_record=tampered)
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("signature" in e for e in errors)


def test_verify_disclosure_catches_audience_mismatch(valid_disclosure):
    d = valid_disclosure
    mutant = replace(d, audience="not-the-real-audience")
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("audience" in e for e in errors)


def test_verify_disclosure_catches_record_ids_mismatch(valid_disclosure):
    d = valid_disclosure
    mutant = replace(d, record_ids=("f" * 64,))
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("disclosed_capsule_ids" in e for e in errors)


def test_verify_disclosure_catches_missing_bundle(valid_disclosure):
    d = valid_disclosure
    mutant = replace(d, bundles={})
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("missing bundle" in e for e in errors)


def test_verify_disclosure_catches_tampered_bundle(valid_disclosure):
    d = valid_disclosure
    cid = d.record_ids[0]
    tampered_receipt = dict(d.bundles[cid].receipt)
    tampered_receipt["capsule_id"] = "0" * 64
    tampered_bundle = replace(d.bundles[cid], receipt=tampered_receipt)
    mutant = replace(d, bundles={**d.bundles, cid: tampered_bundle})
    ok, errors = verify_disclosure(mutant)
    assert not ok


def test_verify_disclosure_catches_tampered_payload(valid_disclosure):
    d = valid_disclosure
    cid = d.record_ids[0]
    tampered_envelopes = copy.deepcopy(d.envelopes)
    tampered_envelopes[cid]["disclosures"]["agent_input"]["n"] = 9999
    mutant = replace(d, envelopes=tampered_envelopes)
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("does not match its committed digest" in e for e in errors)


def test_verify_disclosure_catches_disclosed_field_with_no_committed_digest(valid_disclosure):
    d = valid_disclosure
    cid = d.record_ids[0]
    tampered_envelopes = copy.deepcopy(d.envelopes)
    tampered_envelopes[cid]["disclosures"]["agent_output_extra"] = {"n": 1}
    mutant = replace(d, envelopes=tampered_envelopes)
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert any("no committed digest exists" in e for e in errors)


def test_verify_disclosure_returns_ok_never_raises_on_malformed_input(valid_disclosure):
    d = valid_disclosure
    mutant = replace(d, disclosure_record={})  # missing every expected key
    ok, errors = verify_disclosure(mutant)
    assert not ok
    assert errors


# ---------------------------------------------------------------------------
# CLI — capsule-emit disclose.
# ---------------------------------------------------------------------------


def test_cli_disclose_stdout_summary(three_record_ledger, capsys):
    from capsule_emit.cli import main

    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    input_file = ledger_path.parent / "input.json"
    output_file = ledger_path.parent / "output.json"
    input_file.write_text(json.dumps(payloads[0][0]))
    output_file.write_text(json.dumps(payloads[0][1]))

    rc = main(
        [
            "disclose",
            str(ledger_path),
            cid,
            "--audience",
            "auditor",
            "--reveal",
            f"{cid}:agent_input={input_file}",
            "--reveal",
            f"{cid}:agent_output={output_file}",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "audience='auditor'" in out
    assert "contiguous, nothing omitted" in out


def test_cli_disclose_json_and_out_file(three_record_ledger, tmp_path, capsys):
    from capsule_emit.cli import main

    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    input_file = ledger_path.parent / "input.json"
    input_file.write_text(json.dumps(payloads[0][0]))
    out_file = tmp_path / "disclosure.json"

    rc = main(
        [
            "disclose",
            str(ledger_path),
            cid,
            "--audience",
            "auditor",
            "--payloads",
            "selected",
            "--reveal",
            f"{cid}:agent_input={input_file}",
            "--json",
            "--out",
            str(out_file),
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    parsed = json.loads(out)
    assert parsed["audience"] == "auditor"
    assert json.loads(out_file.read_text()) == parsed


def test_cli_disclose_tampered_reveal_exits_1(three_record_ledger, capsys):
    from capsule_emit.cli import main

    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    input_file = ledger_path.parent / "bad_input.json"
    input_file.write_text(json.dumps({"not": "the-real-payload"}))

    rc = main(
        [
            "disclose",
            str(ledger_path),
            cid,
            "--audience",
            "auditor",
            "--payloads",
            "selected",
            "--reveal",
            f"{cid}:agent_input={input_file}",
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "does not match" in err


def test_cli_disclose_empty_ledger_exits_1(tmp_path, capsys):
    from capsule_emit.cli import main

    rc = main(["disclose", str(tmp_path / "nope.jsonl"), "f" * 64, "--audience", "auditor"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "empty or not found" in err


def test_cli_disclose_error_exits_1(three_record_ledger, capsys):
    from capsule_emit.cli import main

    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    rc = main(["disclose", str(ledger_path), cid, "--audience", "auditor"])  # payloads=all, no reveal
    err = capsys.readouterr().err
    assert rc == 1
    assert "payloads='all'" in err


def test_ADV_RUN2_verify_disclosure_rejects_forged_top_level_completeness(three_record_ledger):
    """[adv-run-2-fix-batch] A1 regression: verify_disclosure() must authenticate
    Disclosure.completeness/suppressed_fields against the SIGNED disclosure_record,
    not just accept whatever top-level values the caller hands it. Without the fix,
    an attacker who controls the Disclosure object in transit (not the signed ledger
    entry) could flip completeness.records_mode from honest "producer-selected" to a
    false "contiguous" and verify_disclosure() would still report ok=True."""
    ledger_path, caps, payloads = three_record_ledger
    selector = f"{caps[0]['capsule_id']},{caps[2]['capsule_id']}"
    reveal = {
        caps[0]["capsule_id"]: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]},
        caps[2]["capsule_id"]: {"agent_input": payloads[2][0], "agent_output": payloads[2][1]},
    }
    d = disclose(ledger_path, selector, audience="auditor", reveal=reveal)

    # positive control: genuine disclosure is honest and verifies clean
    assert d.completeness["records_mode"] == "producer-selected"
    assert d.disclosure_record["completeness"]["records_mode"] == "producer-selected"
    ok, errors = verify_disclosure(d)
    assert ok, errors

    # ATTACK: forge the top-level completeness only; the signed disclosure_record is untouched.
    forged_completeness = dict(d.completeness)
    forged_completeness["records_mode"] = "contiguous"  # lie: claim nothing was omitted
    forged = replace(d, completeness=forged_completeness)
    assert forged.disclosure_record["completeness"]["records_mode"] == "producer-selected"

    ok2, errors2 = verify_disclosure(forged)
    assert ok2 is False
    assert any("completeness" in e for e in errors2)

    # same attack against suppressed_fields
    forged_suppressed = replace(d, suppressed_fields=("agent_input",))
    assert forged_suppressed.disclosure_record["suppressed_fields"] != ["agent_input"]
    ok3, errors3 = verify_disclosure(forged_suppressed)
    assert ok3 is False
    assert any("suppressed_fields" in e for e in errors3)


def test_verify_disclosure_trusts_no_built_in_witness_key(three_record_ledger, stub_ts, monkeypatch):
    """No witness has a built-in key: with no key from the caller a stamp
    counts for nothing, so a checkpoint whose only other stamp does not verify
    fails, and the errors say the stamp had no key. With the caller's key,
    the stamp counts and the disclosure verifies."""
    ts_url, _received = stub_ts
    import cll.checkpoint.emit as cll_emit

    # If CLL ever reuses its legacy default pin, these checks must fail.
    monkeypatch.setattr(cll_emit, "DEFAULT_TS_URL", ts_url, raising=False)
    monkeypatch.setattr(cll_emit, "DEFAULT_TS_PUBLIC_KEY_PEM", TEST_TS_PUBLIC_KEY_PEM, raising=False)
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        audience="auditor",
        reveal={cid: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    # A stamp with no key is not an error on its own.
    ok, errors = verify_disclosure(d)
    assert ok, errors

    # Add a stamp that does not verify (bound to another checkpoint).
    b = d.bundles[cid]
    (good,) = b.checkpoint.witnesses
    assert good.ts_url == ts_url
    bad = replace(good, ts_url="https://other.example", entry_hash="00" * 32)
    two = replace(b, checkpoint=replace(b.checkpoint, witnesses=[good, bad]))
    d2 = replace(d, bundles={**d.bundles, cid: two})

    ok, errors, notices = verify_disclosure_detailed(d2)
    assert not ok
    assert any(f"witnessed by {ts_url}, pin not supplied" in n for n in errors + notices), notices
    assert any("none verify as authentic TS Receipts" in e for e in errors), errors

    ok, errors = verify_disclosure(d2, trust_anchor={ts_url: TEST_TS_PUBLIC_KEY_PEM})
    assert ok, errors


# ---------------------------------------------------------------------------
# Originals from an Artifact Store (#328). The ledger stays the legacy
# ledger.jsonl that seal() writes; the originals live in a separate store.
# ---------------------------------------------------------------------------


def _artifact_store(tmp_path, ledger_path, caps, payloads, *, states=None, extra=None):
    """A JSONL Artifact Store next to the legacy ledger, holding each capsule
    with its payload and agent output. ``states`` maps an index to
    ``{field: "purge" | "never_retained" | "omit"}``; ``extra`` maps an index
    to ``(first, artifact)``, an artifact put before (or after) the others."""
    from capsule_emit.artifact import (
        AGENT_OUTPUT_DIGEST,
        NEVER_RETAINED,
        PAYLOAD_DIGEST,
        PRESENT,
        Artifact,
    )
    from capsule_emit.artifact.jsonl import JsonlArtifactStore
    from capsule_emit.legacy_ledger import LegacyLedger

    states = states or {}
    legacy = LegacyLedger(ledger_path)
    trusted = [bytes.fromhex(caps[0]["key_id"])]
    store = JsonlArtifactStore(tmp_path / "originals.jsonl", "originals", trusted)
    store.init()
    purge = []
    for i, cap in enumerate(caps):
        record = legacy.get(cap["capsule_id"])
        for field, binding, value in (
            ("agent_input", PAYLOAD_DIGEST, payloads[i][0]),
            ("agent_output", AGENT_OUTPUT_DIGEST, payloads[i][1]),
        ):
            how = states.get(i, {}).get(field)
            if how == "omit":
                continue
            if how == "never_retained":
                record.artifacts.append(Artifact(field, NEVER_RETAINED, binding))
                continue
            content = json.dumps(value).encode()
            record.artifacts.append(Artifact(field, PRESENT, binding, content))
            if how == "purge" and cap["capsule_id"] not in purge:
                purge.append(cap["capsule_id"])
        if i in (extra or {}):
            first, artifact = extra[i]
            record.artifacts.insert(0 if first else len(record.artifacts), artifact)
        store.put(record)
    for cid in purge:
        store.purge(cid)
    legacy.close()
    return store


def _strip_seal(d):
    """The parts of a Disclosure that do not depend on when it was sealed."""
    return d.envelopes, d.completeness, d.suppressed_fields, d.record_ids


def test_disclose_from_store_matches_reveal(three_record_ledger, tmp_path):
    ledger_path, caps, payloads = three_record_ledger
    store = _artifact_store(tmp_path, ledger_path, caps, payloads)
    selector = f"{caps[0]['capsule_id']}..{caps[2]['capsule_id']}"

    via_store = disclose(ledger_path, selector, audience="auditor", store=store)
    via_reveal = disclose(ledger_path, selector, audience="auditor", reveal=_reveal_all(caps, payloads))

    assert _strip_seal(via_store) == _strip_seal(via_reveal)
    assert "unavailable" not in via_store.completeness
    ok, errors = verify_disclosure(via_store)
    assert ok, errors


def test_disclose_reveal_takes_precedence_over_store(three_record_ledger, tmp_path):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    store = _artifact_store(tmp_path, ledger_path, caps, payloads)
    # A wrong value in reveal must be the one used (and so fail its digest),
    # proving the store's correct copy did not override it.
    with pytest.raises(DiscloseError, match=cid):
        disclose(ledger_path, cid, audience="auditor", store=store, reveal={cid: {"agent_input": {"n": 99}}})
    d = disclose(ledger_path, cid, audience="auditor", store=store, reveal={cid: {"agent_input": payloads[0][0]}})
    assert d.envelopes[cid]["disclosures"] == {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}


@pytest.mark.parametrize(
    ("how", "state"),
    [("purge", "purged"), ("never_retained", "never_retained"), ("omit", "undeclared")],
)
def test_disclose_from_store_reports_unavailable_originals(three_record_ledger, tmp_path, how, state):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[1]["capsule_id"]
    store = _artifact_store(tmp_path, ledger_path, caps, payloads, states={1: {"agent_output": how}})

    with pytest.raises(DiscloseError, match=rf"agent_output \({state}\)"):
        disclose(ledger_path, cid, audience="auditor", store=store)

    d = disclose(ledger_path, cid, audience="auditor", store=store, payloads="selected")
    disclosed = d.envelopes[cid]["disclosures"]
    if how == "purge":  # purge erases every original of the record
        assert disclosed == {}
        assert d.completeness["unavailable"] == {cid: {"agent_input": "purged", "agent_output": "purged"}}
    else:
        assert disclosed == {"agent_input": payloads[1][0]}
        assert d.completeness["unavailable"] == {cid: {"agent_output": state}}
    assert "could not supply" in d.completeness["payloads_note"]
    assert d.disclosure_record["completeness"] == d.completeness
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_disclose_unavailable_original_can_be_suppressed_or_revealed(three_record_ledger, tmp_path):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[1]["capsule_id"]
    store = _artifact_store(tmp_path, ledger_path, caps, payloads, states={1: {"agent_output": "never_retained"}})

    suppressed = disclose(ledger_path, cid, audience="auditor", store=store, suppress=["agent_output"])
    assert "unavailable" not in suppressed.completeness
    revealed = disclose(
        ledger_path, cid, audience="auditor", store=store, reveal={cid: {"agent_output": payloads[1][1]}}
    )
    assert "unavailable" not in revealed.completeness
    assert revealed.envelopes[cid]["disclosures"]["agent_output"] == payloads[1][1]


def test_disclose_record_missing_from_store_is_not_stored(three_record_ledger, tmp_path):
    from capsule_emit.artifact.memory import MemoryArtifactStore

    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    store = MemoryArtifactStore("originals", [bytes.fromhex(caps[0]["key_id"])])
    store.init()

    with pytest.raises(DiscloseError, match=r"agent_input \(not_stored\)"):
        disclose(ledger_path, cid, audience="auditor", store=store)
    d = disclose(ledger_path, cid, audience="auditor", store=store, payloads="selected")
    assert d.completeness["unavailable"] == {cid: {"agent_input": "not_stored", "agent_output": "not_stored"}}


def test_disclose_store_errors_fail_closed(three_record_ledger, tmp_path):
    from capsule_emit.artifact.jsonl import JsonlArtifactStore

    ledger_path, caps, payloads = three_record_ledger
    _artifact_store(tmp_path, ledger_path, caps, payloads)
    # The same file opened with a different trusted key: every read is
    # untrusted_signer, which must not read as "not stored".
    untrusting = JsonlArtifactStore(tmp_path / "originals.jsonl", "originals", [b"\x01" * 32])
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="untrusted_signer"):
        disclose(ledger_path, cid, audience="auditor", store=untrusting, payloads="selected")
    # A record whose every field reveal supplies is not read from the store.
    d = disclose(ledger_path, cid, audience="auditor", store=untrusting, reveal=_reveal_all(caps[:1], payloads))
    assert set(d.envelopes[cid]["disclosures"]) == {"agent_input", "agent_output"}


def test_disclose_refuses_legacy_ledger_as_store(three_record_ledger):
    from capsule_emit.legacy_ledger import LegacyLedger

    ledger_path, caps, _payloads = three_record_ledger
    legacy = LegacyLedger(ledger_path)
    try:
        with pytest.raises(DiscloseError, match="keeps no originals"):
            disclose(ledger_path, caps[0]["capsule_id"], audience="auditor", store=legacy)
    finally:
        legacy.close()


@pytest.mark.parametrize("first", [True, False])
def test_disclose_present_original_wins_over_a_duplicate_binding(three_record_ledger, tmp_path, first):
    from capsule_emit.artifact import AGENT_OUTPUT_DIGEST, NEVER_RETAINED, Artifact

    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    old = Artifact("agent_output_old", NEVER_RETAINED, AGENT_OUTPUT_DIGEST)
    store = _artifact_store(tmp_path, ledger_path, caps, payloads, extra={0: (first, old)})
    d = disclose(ledger_path, cid, audience="auditor", store=store)
    assert d.envelopes[cid]["disclosures"]["agent_output"] == payloads[0][1]
    assert "unavailable" not in d.completeness


def test_disclose_null_original_is_digest_checked_not_withheld(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    # A JSON null must be checked like any other value, never read as
    # "withheld" while payloads="all" counts the field as supplied.
    with pytest.raises(DiscloseError, match="agent_output does not match the committed digest"):
        disclose(ledger_path, cid, audience="auditor", reveal={cid: {"agent_input": {"n": 0, "kind": "input"}, "agent_output": None}})


def test_disclose_null_original_from_store_and_reveal(tmp_path, stub_ts, monkeypatch):
    from agent_action_capsule.canonical import json_digest

    from capsule_emit import core

    # seal() commits no digest for None, so a capsule committing to JSON null
    # (as another producer may seal) is made by sealing a marker as null.
    real_digest = core._digest
    monkeypatch.setattr(core, "_digest", lambda v, salt=None: json_digest(None) if v == "<null>" else real_digest(v, salt))
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    ts_url, _received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    agent_input = {"kind": "input"}
    result = seal(
        agent_input, action="act", operator="acme", agent_output="<null>", anchor=False,
        ledger=ledger_path, witness_url=ts_url,
    )
    assert _wait_for(lambda: _stamp_count(ledger_path) >= 1)
    cap = result.capsule
    cid = cap["capsule_id"]
    assert cap["model_attestation"]["compute_attestation"]["agent_output_digest"] == json_digest(None)

    store = _artifact_store(tmp_path, ledger_path, [cap], [(agent_input, None)])
    via_store = disclose(ledger_path, cid, audience="auditor", store=store)
    via_reveal = disclose(
        ledger_path, cid, audience="auditor", reveal={cid: {"agent_input": agent_input, "agent_output": None}}
    )
    assert via_store.envelopes[cid]["disclosures"] == {"agent_input": agent_input, "agent_output": None}
    assert _strip_seal(via_store) == _strip_seal(via_reveal)
    assert via_store.disclosure_record["disclosed_fields"][cid] == ["agent_input", "agent_output"]
    for d in (via_store, via_reveal):
        ok, errors = verify_disclosure(d)
        assert ok, errors


# ---------------------------------------------------------------------------
# Policy mode: --policy FILE --recipient ID (a plain disclosure policy file).
# ---------------------------------------------------------------------------

_POLICY = {
    "format_version": "1",
    "recipients": {
        "auditor": {"disclose": ["agent_input", "agent_output"]},
        "customer": {"disclose": ["agent_output"]},
    },
}


def _policy_file(tmp_path, policy=None, text=None):
    path = tmp_path / "policy.json"
    path.write_text(text if text is not None else json.dumps(policy or _POLICY))
    return path


def _reveal_files(ledger_path, caps, payloads, index=0):
    cid = caps[index]["capsule_id"]
    input_file = ledger_path.parent / f"input{index}.json"
    output_file = ledger_path.parent / f"output{index}.json"
    input_file.write_text(json.dumps(payloads[index][0]))
    output_file.write_text(json.dumps(payloads[index][1]))
    return [
        "--reveal",
        f"{cid}:agent_input={input_file}",
        "--reveal",
        f"{cid}:agent_output={output_file}",
    ]


def _contains_value(node, needle):
    """True when ``needle`` is, or is nested in, ``node`` at any depth (keys included as strings)."""
    if node == needle:
        return True
    if isinstance(node, dict):
        return any(_contains_value(v, needle) for v in node.values())
    if isinstance(node, list):
        return any(_contains_value(v, needle) for v in node)
    return False


def _policy_cli(ledger_path, selector, policy, recipient, *extra):
    from capsule_emit.cli import main

    return main(["disclose", str(ledger_path), selector, "--policy", str(policy), "--recipient", recipient, *extra])


def test_policy_cli_output_carries_only_the_recipients_fields(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    out_file = tmp_path / "customer.json"
    rc = _policy_cli(
        ledger_path,
        cid,
        _policy_file(tmp_path),
        "customer",
        *_reveal_files(ledger_path, caps, payloads),
        "--json",
        "--out",
        str(out_file),
    )
    stdout = capsys.readouterr().out
    assert rc == 0
    d = Disclosure.from_dict(json.loads(stdout))
    assert json.loads(out_file.read_text()) == json.loads(stdout)
    assert d.envelopes[cid]["disclosures"] == {"agent_output": payloads[0][1]}
    assert d.audience == "customer"
    assert d.completeness["payloads_mode"] == "selected"
    assert d.suppressed_fields == ("agent_input",)
    record = d.disclosure_record
    assert record["audience"] == "customer"
    assert record["disclosed_fields"] == {cid: ["agent_output"]}
    assert record["suppressed_fields"] == ["agent_input"]
    # The withheld original appears nowhere in the output (stdout or --out) or the sealed record.
    assert not _contains_value(json.loads(stdout), payloads[0][0])
    assert not _contains_value(json.loads(out_file.read_text()), payloads[0][0])
    assert not _contains_value(record, payloads[0][0])
    assert _contains_value(json.loads(stdout), payloads[0][1])  # the helper does find a released one
    ok, errors = verify_disclosure(d)
    assert ok, errors


def test_policy_cli_other_recipient_gets_its_own_fields(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    rc = _policy_cli(
        ledger_path, cid, _policy_file(tmp_path), "auditor", *_reveal_files(ledger_path, caps, payloads), "--json"
    )
    d = Disclosure.from_dict(json.loads(capsys.readouterr().out))
    assert rc == 0
    assert d.envelopes[cid]["disclosures"] == {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}
    assert d.suppressed_fields == ()


def test_policy_mode_ignores_a_bad_payload_for_a_withheld_field(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"not": "the-real-payload"}))
    output_file = tmp_path / "out.json"
    output_file.write_text(json.dumps(payloads[0][1]))
    rc = _policy_cli(
        ledger_path,
        cid,
        _policy_file(tmp_path),
        "customer",
        "--reveal",
        f"{cid}:agent_input={bad}",
        "--reveal",
        f"{cid}:agent_output={output_file}",
        "--json",
    )
    d = Disclosure.from_dict(json.loads(capsys.readouterr().out))
    assert rc == 0
    assert d.envelopes[cid]["disclosures"] == {"agent_output": payloads[0][1]}


def test_policy_mode_does_not_backfill_a_withheld_null(three_record_ledger, tmp_path):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    d = disclose(
        ledger_path,
        cid,
        policy_text=json.dumps(_POLICY),
        recipient="customer",
        reveal={cid: {"agent_input": None, "agent_output": payloads[0][1]}},
    )
    assert d.envelopes[cid]["disclosures"] == {"agent_output": payloads[0][1]}
    assert d.disclosure_record["disclosed_fields"] == {cid: ["agent_output"]}


def test_policy_mode_reads_originals_from_the_store(three_record_ledger, tmp_path):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    store = _artifact_store(tmp_path, ledger_path, caps, payloads)
    d = disclose(ledger_path, cid, policy_text=json.dumps(_POLICY), recipient="customer", store=store)
    assert d.envelopes[cid]["disclosures"] == {"agent_output": payloads[0][1]}
    assert "unavailable" not in d.completeness
    # An explicit reveal still wins over the store's copy.
    with pytest.raises(DiscloseError, match="disclosure_mismatch"):
        disclose(
            ledger_path,
            cid,
            policy_text=json.dumps(_POLICY),
            recipient="customer",
            store=store,
            reveal={cid: {"agent_output": {"n": 99}}},
        )


def _ledger_entries(path):
    return json.dumps(ledger_mod.read_ledger_entries(path), sort_keys=True)


@pytest.mark.parametrize(
    ("recipient", "policy_text", "code"),
    [
        ("nobody", None, "policy_unknown_recipient"),
        ("", None, "policy_recipient_required"),
        ("customer", "{not json", "policy_malformed"),
        ("customer", json.dumps({"format_version": "1", "recipients": {}}), "policy_malformed"),
        (
            "customer",
            json.dumps({"format_version": "1", "recipients": {"customer": {"disclose": ["agent_input", "agent_input"]}}}),
            "policy_malformed",
        ),
        (
            "customer",
            json.dumps({"format_version": "1", "recipients": {"customer": {"disclose": ["secret"]}}}),
            "disclosure_ineligible_field",
        ),
    ],
)
def test_policy_cli_refusal_writes_nothing_and_records_nothing(
    three_record_ledger, tmp_path, capsys, recipient, policy_text, code
):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    before = _ledger_entries(ledger_path)
    out_file = tmp_path / "never.json"
    rc = _policy_cli(
        ledger_path,
        cid,
        _policy_file(tmp_path, text=policy_text),
        recipient,
        *_reveal_files(ledger_path, caps, payloads),
        "--json",
        "--out",
        str(out_file),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert captured.err.startswith(f"disclose: {code}")
    assert not out_file.exists()
    assert _ledger_entries(ledger_path) == before


def test_policy_cli_member_the_record_lacks_is_refused(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    output_file = tmp_path / "out.json"
    output_file.write_text(json.dumps(payloads[0][1]))
    before = _ledger_entries(ledger_path)
    rc = _policy_cli(
        ledger_path, cid, _policy_file(tmp_path), "auditor", "--reveal", f"{cid}:agent_output={output_file}"
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err.startswith("disclose: policy_member_not_in_record: agent_input")
    assert _ledger_entries(ledger_path) == before


def test_policy_cli_one_refused_record_stops_the_whole_range(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, payloads = three_record_ledger
    selector = f"{caps[0]['capsule_id']}..{caps[1]['capsule_id']}"
    out_file = tmp_path / "never.json"
    before = _ledger_entries(ledger_path)
    # Originals only for the first record: the second refuses after the first built.
    rc = _policy_cli(
        ledger_path,
        selector,
        _policy_file(tmp_path),
        "customer",
        *_reveal_files(ledger_path, caps, payloads, index=0),
        "--json",
        "--out",
        str(out_file),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "policy_member_not_in_record" in captured.err
    assert not out_file.exists()
    assert _ledger_entries(ledger_path) == before


def test_policy_cli_unreadable_policy_file_writes_nothing(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, _payloads = three_record_ledger
    before = _ledger_entries(ledger_path)
    rc = _policy_cli(ledger_path, caps[0]["capsule_id"], tmp_path / "missing.json", "customer")
    captured = capsys.readouterr()
    assert rc == 1
    assert "cannot read policy file" in captured.err
    assert _ledger_entries(ledger_path) == before


@pytest.mark.parametrize(
    "extra",
    [
        ["--policy", "p.json"],
        ["--recipient", "customer"],
        ["--policy", "p.json", "--recipient", "customer", "--audience", "x"],
        ["--policy", "p.json", "--recipient", "customer", "--payloads", "selected"],
        ["--policy", "p.json", "--recipient", "customer", "--payloads", "all"],
        ["--policy", "p.json", "--recipient", "customer", "--suppress", "agent_input"],
        [],
    ],
)
def test_policy_usage_errors_exit_2_before_anything_runs(three_record_ledger, capsys, extra):
    from capsule_emit.cli import main

    ledger_path, caps, _payloads = three_record_ledger
    before = _ledger_entries(ledger_path)
    with pytest.raises(SystemExit) as exc:
        main(["disclose", str(ledger_path), caps[0]["capsule_id"], *extra])
    assert exc.value.code == 2
    assert capsys.readouterr().out == ""
    assert _ledger_entries(ledger_path) == before


def test_without_a_policy_disclose_is_unchanged(three_record_ledger, capsys):
    from capsule_emit.cli import main

    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    # Omitted --payloads is still "all": a missing payload refuses; with both it succeeds as before.
    assert main(["disclose", str(ledger_path), cid, "--audience", "auditor"]) == 1
    assert "payloads='all'" in capsys.readouterr().err
    rc = main(
        ["disclose", str(ledger_path), cid, "--audience", "auditor", *_reveal_files(ledger_path, caps, payloads), "--json"]
    )
    d = Disclosure.from_dict(json.loads(capsys.readouterr().out))
    assert rc == 0
    assert d.audience == "auditor"
    assert d.completeness["payloads_mode"] == "all"
    assert d.envelopes[cid]["disclosures"] == {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}
    # An explicit --payloads all, and a bad payload for any field, behave as before.
    bad = ledger_path.parent / "bad_in.json"
    bad.write_text(json.dumps({"x": 1}))
    rc = main(
        ["disclose", str(ledger_path), cid, "--audience", "a", "--payloads", "selected", "--reveal", f"{cid}:agent_input={bad}"]
    )
    assert rc == 1
    assert "does not match" in capsys.readouterr().err


def test_policy_mode_empty_selection_is_refused(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, _payloads = three_record_ledger
    before = _ledger_entries(ledger_path)
    out_file = tmp_path / "never.json"
    rc = _policy_cli(ledger_path, ",", _policy_file(tmp_path), "customer", "--out", str(out_file))
    captured = capsys.readouterr()
    assert rc == 1
    assert "selects no record" in captured.err
    assert captured.out == "" and not out_file.exists()
    assert _ledger_entries(ledger_path) == before


@pytest.mark.parametrize("payloads", ["all", "selected"])
def test_an_empty_selection_is_refused_and_appends_nothing(three_record_ledger, payloads):
    ledger_path, _caps, _payloads = three_record_ledger
    before = _ledger_entries(ledger_path)
    with pytest.raises(DiscloseError, match="selects no record, so there is nothing to disclose"):
        disclose(ledger_path, ",", audience="x", payloads=payloads)
    assert _ledger_entries(ledger_path) == before


def test_a_failed_out_write_says_the_disclosure_is_already_recorded(three_record_ledger, tmp_path, capsys, monkeypatch):
    ledger_path, caps, _payloads = three_record_ledger
    before = len(ledger_mod.read_ledger_entries(ledger_path))
    out = tmp_path / "out.json"
    real_fdopen = os.fdopen

    def full_disk(fd, mode="r", *args, **kwargs):
        if mode != "w" or kwargs or args:
            return real_fdopen(fd, mode, *args, **kwargs)
        os.close(fd)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fdopen", full_disk)
    assert _disclose_to(ledger_path, caps[0]["capsule_id"], out) == 1
    monkeypatch.undo()
    captured = capsys.readouterr()
    assert captured.out == "" and out.exists()
    entries = ledger_mod.read_ledger_entries(ledger_path)
    assert len(entries) == before + 1
    assert f"disclose: could not write {out}: No space left on device. {out} is incomplete; delete it" in captured.err
    assert f"already recorded on the ledger as {entries[-1]['capsule_id']}" in captured.err


def test_an_out_that_cannot_be_opened_records_nothing(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, _payloads = three_record_ledger
    before = ledger_path.read_bytes()
    assert _disclose_to(ledger_path, caps[0]["capsule_id"], tmp_path) == 1
    assert "Nothing was recorded." in capsys.readouterr().err
    assert ledger_path.read_bytes() == before


def _disclose_to(ledger_path, cid, out):
    from capsule_emit.cli import main

    return main(["disclose", str(ledger_path), cid, "--audience", "a", "--payloads", "selected", "--out", str(out)])


@pytest.mark.parametrize("name", ["itself", "symlink", "hard link", "case variant", "another file"])
def test_out_never_writes_into_an_existing_file(three_record_ledger, tmp_path, capsys, name):
    ledger_path, caps, _payloads = three_record_ledger
    out = tmp_path / "out.json"
    if name == "itself":
        out = ledger_path
    elif name == "symlink":
        out.symlink_to(ledger_path)
    elif name == "hard link":
        os.link(ledger_path, out)
    elif name == "case variant":
        out = ledger_path.with_name(ledger_path.name.upper())
        if not out.exists():
            pytest.skip("a case-sensitive filesystem: the variant is another, new file")
    else:
        out.write_text("keep me")
    before = ledger_path.read_bytes(), out.read_bytes()

    assert _disclose_to(ledger_path, caps[0]["capsule_id"], out) == 1
    assert f"disclose: {out} already exists; choose another name. Nothing was recorded." in capsys.readouterr().err
    assert (ledger_path.read_bytes(), out.read_bytes()) == before


def test_a_failed_ledger_append_leaves_the_file_and_names_it(three_record_ledger, tmp_path, capsys, monkeypatch):
    ledger_path, caps, _payloads = three_record_ledger
    before = ledger_path.read_bytes()
    out = tmp_path / "out.json"

    def full_disk(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(ledger_mod, "append_to_ledger", full_disk)
    assert _disclose_to(ledger_path, caps[0]["capsule_id"], out) == 1
    err = capsys.readouterr().err
    assert "It may or may not be on the ledger; to see, run: " in err
    assert f"{out} is incomplete; delete it or choose another name." in err
    # The command named runs as written for this ledger, and finds nothing here.
    command = err.split("to see, run: ", 1)[1].splitlines()[0]
    assert re.fullmatch(f"grep [0-9a-f]{{64}} {re.escape(shlex.quote(str(ledger_path)))}", command)
    assert subprocess.run(command, shell=True, capture_output=True).returncode == 1
    assert out.read_bytes() == b""
    assert ledger_path.read_bytes() == before


def _only_a_test_stamp(monkeypatch):
    """Makes disclose() have its stub-stamp notice to print."""
    import capsule_emit.disclose as module

    real = module._without_test_stamps
    monkeypatch.setattr(module, "_without_test_stamps", lambda proof: (real(proof)[0], True, True))


def test_a_stderr_that_raises_leaves_no_file_and_no_record(three_record_ledger, tmp_path, monkeypatch):
    ledger_path, caps, _payloads = three_record_ledger
    _only_a_test_stamp(monkeypatch)
    before = ledger_path.read_bytes()
    out = tmp_path / "out.json"

    class Broken:
        def write(self, text):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            pass

    with monkeypatch.context() as patched:
        patched.setattr(sys, "stderr", Broken())
        with pytest.raises(BrokenPipeError):
            disclose(ledger_path, caps[0]["capsule_id"], audience="a", payloads="selected")
        with pytest.raises(BrokenPipeError):
            _disclose_to(ledger_path, caps[0]["capsule_id"], out)
    assert not out.exists()
    assert ledger_path.read_bytes() == before


def test_the_stub_stamp_notice_is_printed_once(three_record_ledger, tmp_path, capsys, monkeypatch):
    ledger_path, caps, _payloads = three_record_ledger
    _only_a_test_stamp(monkeypatch)
    capsys.readouterr()
    assert _disclose_to(ledger_path, caps[0]["capsule_id"], tmp_path / "out.json") == 0
    assert capsys.readouterr().err.count("was a test stub (CAPSULE_WITNESS=stub)") == 1


@pytest.mark.skipif(not os.path.exists("/dev/stderr"), reason="no /dev/stderr")
def test_out_to_dev_stderr_with_json_gives_one_document(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    run = subprocess.run(
        [sys.executable, "-m", "capsule_emit.cli", "disclose", str(ledger_path), caps[0]["capsule_id"],
         "--audience", "a", "--payloads", "selected", "--json", "--out", "/dev/stderr"],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "CAPSULE_WITNESS": "off"},
    )
    assert json.loads(run.stderr)["record_ids"] == [caps[0]["capsule_id"]]
    assert run.stdout == ""


def test_a_refused_disclosure_leaves_no_out_file(three_record_ledger, tmp_path):
    ledger_path, _caps, _payloads = three_record_ledger
    out = tmp_path / "out.json"
    assert _disclose_to(ledger_path, ",", out) == 1
    assert not out.exists()


def test_a_new_out_file_gets_the_usual_mode(three_record_ledger, tmp_path):
    ledger_path, caps, _payloads = three_record_ledger
    out, plain = tmp_path / "out.json", tmp_path / "plain"
    plain.write_text("")
    assert _disclose_to(ledger_path, caps[0]["capsule_id"], out) == 0
    assert out.stat().st_mode == plain.stat().st_mode


@pytest.mark.skipif(not os.path.exists("/dev/stdout"), reason="no /dev/stdout")
def test_out_to_dev_stdout_writes_to_the_pipe(three_record_ledger):
    ledger_path, caps, _payloads = three_record_ledger
    run = subprocess.run(
        [sys.executable, "-m", "capsule_emit.cli", "disclose", str(ledger_path), caps[0]["capsule_id"],
         "--audience", "a", "--payloads", "selected", "--out", "/dev/stdout"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(run.stdout)["record_ids"] == [caps[0]["capsule_id"]]
    assert "disclosure record:" in run.stderr


@pytest.mark.parametrize("flag", ["--recipient", "--policy"])
def test_policy_options_may_be_given_only_once(three_record_ledger, tmp_path, capsys, flag):
    from capsule_emit.cli import main

    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    policy = str(_policy_file(tmp_path))
    before = _ledger_entries(ledger_path)
    argv = ["disclose", str(ledger_path), cid, "--policy", policy, "--recipient", "customer"]
    argv += [flag, "customer" if flag == "--recipient" else policy]
    with pytest.raises(SystemExit) as exc:
        main(argv + _reveal_files(ledger_path, caps, payloads))
    assert exc.value.code == 2
    assert f"{flag} may be given only once" in capsys.readouterr().err
    assert _ledger_entries(ledger_path) == before


def test_policy_file_that_is_not_utf8_is_refused_with_the_policy_code(three_record_ledger, tmp_path, capsys):
    ledger_path, caps, _payloads = three_record_ledger
    policy = tmp_path / "policy.json"
    policy.write_bytes(b'{"format_version": "1", "recipients": \xff}')
    before = _ledger_entries(ledger_path)
    rc = _policy_cli(ledger_path, caps[0]["capsule_id"], policy, "customer")
    assert rc == 1
    assert capsys.readouterr().err.startswith("disclose: policy_malformed")
    assert _ledger_entries(ledger_path) == before


def test_policy_refusal_is_reported_before_an_unbundleable_record(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ts_url, _received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    result = seal(None, action="lonely", operator="acme", anchor=False, ledger=ledger_path, witness_url=ts_url)
    with pytest.raises(DiscloseError, match="policy_unknown_recipient"):
        disclose(ledger_path, result.capsule["capsule_id"], policy_text=json.dumps(_POLICY), recipient="nobody")
    # A valid policy and recipient but no original: the policy refusal still comes first.
    with pytest.raises(DiscloseError, match="policy_member_not_in_record"):
        disclose(ledger_path, result.capsule["capsule_id"], policy_text=json.dumps(_POLICY), recipient="auditor")


def test_explicit_none_payloads_is_still_refused_without_a_policy(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    with pytest.raises(DiscloseError, match="payloads must be one of"):
        disclose(ledger_path, cid, audience="auditor", payloads=None, reveal=_reveal_all(caps, payloads))
    with pytest.raises(DiscloseError, match="allowlist"):
        disclose(ledger_path, cid, policy_text=json.dumps(_POLICY), recipient="customer", payloads="all")


# ---------------------------------------------------------------------------
# An agent-action-capsule without build_disclosure_envelope_from_policy (no
# release through 0.19.0 has it): --policy refuses plainly, writes nothing.
# ---------------------------------------------------------------------------


@pytest.fixture
def no_policy_builder(monkeypatch):
    import agent_action_capsule

    # None, not delattr: a lazy module attribute would otherwise supply it again.
    monkeypatch.setattr(agent_action_capsule, "build_disclosure_envelope_from_policy", None, raising=False)


_MISSING_BUILDER = "build_disclosure_envelope_from_policy, which the installed agent-action-capsule "


def _ledger_files(path):
    """Every file under the ledger, with its bytes: a re-serialised ledger differs."""
    return sorted((str(p), p.read_bytes()) for p in Path(path).rglob("*") if p.is_file())


def test_policy_cli_without_the_aac_builder_refuses_in_one_line(
    three_record_ledger, tmp_path, capsys, no_policy_builder
):
    ledger_path, caps, payloads = three_record_ledger
    cid = caps[0]["capsule_id"]
    before = _ledger_files(ledger_path)
    out_file = tmp_path / "never.json"
    rc = _policy_cli(
        ledger_path,
        cid,
        _policy_file(tmp_path),
        "customer",
        *_reveal_files(ledger_path, caps, payloads),
        "--json",
        "--out",
        str(out_file),
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert len(captured.err.splitlines()) == 1
    assert captured.err.startswith("disclose: --policy needs agent-action-capsule's ")
    assert _MISSING_BUILDER in captured.err
    assert captured.err.rstrip().endswith("a later agent-action-capsule release is needed")
    assert not out_file.exists()
    assert _ledger_files(ledger_path) == before


def test_policy_api_without_the_aac_builder_raises_disclose_error(three_record_ledger, no_policy_builder):
    ledger_path, caps, payloads = three_record_ledger
    before = _ledger_files(ledger_path)
    with pytest.raises(DiscloseError, match="a later agent-action-capsule release is needed") as err:
        disclose(ledger_path, caps[0]["capsule_id"], policy_text=json.dumps(_POLICY), recipient="customer")
    assert _MISSING_BUILDER in str(err.value)
    assert _ledger_files(ledger_path) == before


def test_policy_api_refuses_before_reading_the_ledger(tmp_path, monkeypatch, no_policy_builder):
    def _unread(*_a, **_k):
        raise AssertionError("the ledger was read before the missing builder was reported")

    monkeypatch.setattr("capsule_emit.ledger.read_ledger", _unread)
    with pytest.raises(DiscloseError, match="a later agent-action-capsule release is needed"):
        disclose(tmp_path / "nope", "x", policy_text=json.dumps(_POLICY), recipient="customer")


def test_policy_argument_errors_still_come_before_the_missing_builder(tmp_path, no_policy_builder):
    with pytest.raises(DiscloseError, match="needs both policy_text and recipient"):
        disclose(tmp_path / "nope", "x", policy_text=json.dumps(_POLICY))
    with pytest.raises(DiscloseError, match="a policy file is the allowlist"):
        disclose(tmp_path / "nope", "x", policy_text=json.dumps(_POLICY), recipient="customer", audience="a")


def test_disclose_without_policy_works_without_the_aac_builder(three_record_ledger, no_policy_builder):
    ledger_path, caps, payloads = three_record_ledger
    d = disclose(
        ledger_path,
        caps[0]["capsule_id"],
        audience="auditor",
        reveal={caps[0]["capsule_id"]: {"agent_input": payloads[0][0], "agent_output": payloads[0][1]}},
    )
    assert d.audience == "auditor"
    assert len(d.record_ids) == 1


# ---------------------------------------------------------------------------
# What the signed disclosure record and the proofs bind (capsule-evidence#802).
# ---------------------------------------------------------------------------


@pytest.fixture
def two_record_disclosure(three_record_ledger):
    ledger_path, caps, payloads = three_record_ledger
    ids = [c["capsule_id"] for c in caps[:2]]
    d = disclose(ledger_path, ",".join(ids), audience="auditor", reveal=_reveal_all(caps[:2], payloads))
    assert verify_disclosure(d) == (True, [])
    return d, ids


def _errors(d):
    ok, errors = verify_disclosure(d)
    assert not ok
    return "\n".join(errors)


def test_verify_disclosure_rejects_a_proof_filed_under_another_id(two_record_disclosure):
    d, (first, second) = two_record_disclosure
    bundles = {first: d.bundles[second], second: d.bundles[second]}
    assert f"{first}: the proof filed under this id is for {second}" in _errors(replace(d, bundles=bundles))


def test_verify_disclosure_rejects_a_removed_payload_field(two_record_disclosure):
    d, (first, _) = two_record_disclosure
    envelope = {**d.envelopes[first], "disclosures": {"agent_input": d.envelopes[first]["disclosures"]["agent_input"]}}
    errors = _errors(replace(d, envelopes={**d.envelopes, first: envelope}))
    assert "do not match the signed disclosure_record.disclosed_fields" in errors


def test_verify_disclosure_rejects_a_rewritten_envelope_capsule(two_record_disclosure):
    d, (first, _) = two_record_disclosure
    envelope = {**d.envelopes[first], "capsule": {**d.envelopes[first]["capsule"], "operator": "someone-else"}}
    errors = _errors(replace(d, envelopes={**d.envelopes, first: envelope}))
    assert f"{first}: the envelope's capsule is not the capsule the proof verifies" in errors


@pytest.mark.parametrize("member", ["bundles", "envelopes"])
def test_verify_disclosure_rejects_an_entry_outside_record_ids(two_record_disclosure, member):
    d, (first, _) = two_record_disclosure
    held = getattr(d, member)
    errors = _errors(replace(d, **{member: {**held, "f" * 64: held[first]}}))
    assert f"{'f' * 64}: in {member} but not in record_ids" in errors


@pytest.mark.parametrize("drop", ["capsule", "envelope"])
def test_verify_disclosure_requires_each_envelope_and_its_capsule(two_record_disclosure, drop):
    d, (first, second) = two_record_disclosure
    envelopes = dict(d.envelopes)
    if drop == "envelope":
        del envelopes[first]
    else:
        envelopes[first] = {k: v for k, v in envelopes[first].items() if k != "capsule"}
    errors = _errors(replace(d, envelopes=envelopes))
    assert f"{first}: the envelope's capsule is not the capsule the proof verifies" in errors


@pytest.mark.parametrize("flat", [False, True])
def test_the_named_command_finds_the_one_record(tmp_path, monkeypatch, flat):
    from capsule_emit.cli import _find_record

    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    ledger = tmp_path / ("ledger.jsonl" if flat else "ledger")
    cid = seal({"n": 1}, action="a", operator="acme", anchor=False, ledger=ledger).capsule_id
    push(ledger)
    disclose(ledger, cid, audience="first", payloads="selected")
    record = disclose(ledger, cid, audience="second", payloads="selected").disclosure_record["capsule_id"]
    command = _find_record(str(ledger), record).replace("capsule-emit", f"{shlex.quote(sys.executable)} -m capsule_emit.cli")
    (line,) = subprocess.run(command, shell=True, capture_output=True, text=True, check=True).stdout.splitlines()
    assert '"audience":"second"' in line.replace(" ", "")
