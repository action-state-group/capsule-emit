# SPDX-License-Identifier: Apache-2.0
"""``disclose`` on a record no checkpoint covers says how to cover it, and
that advice does what it says (#741)."""
from __future__ import annotations

import json
import shlex
import subprocess
import sys

import pytest
from test_disclose import _start_stub_ts

import capsule_emit
from capsule_emit import ledger as ledger_mod
from capsule_emit import seal, witness
from capsule_emit.disclose import DiscloseError, _push_command, _stub_only_notice, disclose, verify_disclosure


@pytest.fixture(autouse=True)
def _fresh_witness_state(monkeypatch):
    monkeypatch.delenv("CAPSULE_ENV", raising=False)
    monkeypatch.delenv("CAPSULE_WITNESS_URL", raising=False)
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    witness._counts.clear()
    witness._armed_at.clear()
    yield
    witness._counts.clear()
    witness._armed_at.clear()


def _seal(ledger, n):
    return seal({"n": n}, action="a", ledger=ledger).capsule["capsule_id"]


def _disclose(ledger, capsule_id):
    return disclose(ledger, capsule_id, audience="auditor", payloads="selected")


def _run_as_printed(command):
    """Run the shell line the refusal printed, with this interpreter."""
    assert command.startswith("python -c ")
    line = shlex.quote(sys.executable) + command[len("python") :]
    done = subprocess.run(["sh", "-c", line], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def _refused_then_ids(ledger):
    """Three records, none covered; the ids and the command the refusal printed."""
    ids = [_seal(ledger, n) for n in range(3)]
    with pytest.raises(DiscloseError) as refused:
        _disclose(ledger, ids[1])
    message = str(refused.value)
    assert "is not yet covered by any checkpoint" in message
    assert "CAPSULE_WITNESS_URL" in message
    assert "unset CAPSULE_WITNESS if it is off or stub" in message
    assert "CAPSULE_WITNESS=stub" in message
    (command,) = [line.strip() for line in message.splitlines() if line.startswith("  python -c ")]
    return ids, command


@pytest.mark.parametrize(
    "folder", ["plain", "with space", "it's quoted", 'say "hi" $HOME `x`'], ids=["plain", "space", "quote", "shell"]
)
def test_a_witness_and_the_printed_command_make_a_disclosure_that_verifies(tmp_path, monkeypatch, folder):
    (tmp_path / folder).mkdir()
    ledger = tmp_path / folder / "ledger.jsonl"
    ids, command = _refused_then_ids(ledger)

    url, _received, stop = _start_stub_ts()
    try:
        monkeypatch.delenv("CAPSULE_WITNESS")
        monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
        _run_as_printed(command)
    finally:
        stop()
    ok, errors = verify_disclosure(_disclose(ledger, ids[1]))
    assert ok, errors


def _stamps(disclosure, capsule_id):
    proof = disclosure.bundles[capsule_id]
    prior = proof.prior_checkpoint.witnesses if proof.prior_checkpoint else []
    return [w.ts_url for w in [*proof.checkpoint.witnesses, *prior]]


def test_the_stub_route_gives_a_self_attested_disclosure_that_verifies(tmp_path, monkeypatch, capsys):
    ledger = tmp_path / "ledger.jsonl"
    ids, command = _refused_then_ids(ledger)

    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    _run_as_printed(command)
    capsys.readouterr()
    disclosure = _disclose(ledger, ids[1])
    said = capsys.readouterr().err

    assert "the only witness stamp on this record was a test stub" in said
    assert "this disclosure is self-attested" in said
    assert _stamps(disclosure, ids[1]) == []
    assert "stub://" not in json.dumps(disclosure.to_dict())
    ok, errors = verify_disclosure(disclosure)
    assert ok, errors


def test_a_real_witness_added_after_the_stub(tmp_path, monkeypatch, capsys):
    """The first record stays on the stub checkpoint and loses its stamp; a
    later one is under the witness's checkpoint, whose prior is the stub's."""
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger = tmp_path / "ledger.jsonl"
    first = _seal(ledger, 0)
    capsule_emit.push(ledger)

    url, _received, stop = _start_stub_ts()
    try:
        monkeypatch.delenv("CAPSULE_WITNESS")
        monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
        second = _seal(ledger, 1)
        capsule_emit.push(ledger)
    finally:
        stop()
    capsys.readouterr()

    old = _disclose(ledger, first)
    assert "self-attested" in capsys.readouterr().err
    assert _stamps(old, first) == []
    assert verify_disclosure(old)[0]

    new = _disclose(ledger, second)  # only its prior checkpoint had the stub
    said = capsys.readouterr().err
    assert "left a test stub witness stamp" in said
    assert "self-attested" not in said
    assert _stamps(new, second) == [url]
    assert verify_disclosure(new)[0]

    both = _disclose(ledger, f"{first},{second}")
    said = capsys.readouterr().err
    assert "the only witness stamp on 1 of the 2 records was a test stub" in said
    assert f"that record is self-attested here: {first}." in said
    assert verify_disclosure(both)[0]


def _witnessed_then_edit_stamps(ledger, monkeypatch, edit):
    """A record under a real witness's checkpoint, whose stamp list is then
    rewritten by ``edit`` (the stamps are outside the checkpoint's signature)."""
    capsule_id = _seal(ledger, 0)
    url, _received, stop = _start_stub_ts()
    try:
        monkeypatch.delenv("CAPSULE_WITNESS")
        monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
        capsule_emit.push(ledger)
    finally:
        stop()
    lines = ledger.read_text().splitlines()
    entry = json.loads(lines[-1])
    assert entry["kind"] == ledger_mod.CHECKPOINT_STAMP_KIND
    entry["checkpoint"]["witnesses"] = edit(entry["checkpoint"]["witnesses"])
    lines[-1] = json.dumps(entry)
    ledger.write_text("\n".join(lines) + "\n")
    return capsule_id, url


STUB_STAMP = {
    "ts_url": "stub://local",
    "entry_hash": "0" * 64,
    "receipt_b64": "e30=",
    "leaf_index": -1,
    "tree_size": -1,
    "is_stub": True,
}


def test_only_the_stub_stamp_is_left_out_beside_a_real_one(tmp_path, monkeypatch, capsys):
    ledger = tmp_path / "ledger.jsonl"
    capsule_id, url = _witnessed_then_edit_stamps(ledger, monkeypatch, lambda w: [*w, STUB_STAMP])
    capsys.readouterr()
    disclosure = _disclose(ledger, capsule_id)
    said = capsys.readouterr().err
    assert "left a test stub witness stamp" in said
    assert "self-attested" not in said
    assert _stamps(disclosure, capsule_id) == [url]
    assert verify_disclosure(disclosure)[0]


@pytest.mark.parametrize(
    "change",
    [{"receipt_b64": "e30="}, {"receipt_b64": "e30=", "is_stub": True}],
    ids=["bad receipt", "bad receipt that calls itself a stub"],
)
def test_a_real_stamp_that_fails_is_never_left_out(tmp_path, monkeypatch, change):
    ledger = tmp_path / "ledger.jsonl"
    capsule_id, url = _witnessed_then_edit_stamps(ledger, monkeypatch, lambda w: [{**w[0], **change}])
    disclosure = _disclose(ledger, capsule_id)
    assert _stamps(disclosure, capsule_id) == [url]
    ok, errors = verify_disclosure(disclosure)
    assert not ok
    assert any("INVALID" in e for e in errors)


def test_another_bundle_failure_has_no_hint(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger = tmp_path / "ledger.jsonl"
    _seal(ledger, 0)
    capsule_emit.push(ledger)
    second = _seal(ledger, 1)
    capsule_emit.push(ledger)

    # Drop the first checkpoint, which the second one names as its prior.
    lines = ledger.read_text().splitlines(keepends=True)
    stamps = [i for i, line in enumerate(lines) if json.loads(line).get("kind") == ledger_mod.CHECKPOINT_STAMP_KIND]
    assert len(stamps) == 2
    del lines[stamps[0]]
    ledger.write_text("".join(lines))

    with pytest.raises(DiscloseError, match="cannot bundle") as refused:
        _disclose(ledger, second)
    assert "capsule_emit.push()" not in str(refused.value)


def test_a_database_url_is_not_echoed_in_the_command():
    command = _push_command("postgres://user:s3cret@db.example/ledger#main")
    assert "s3cret" not in command
    assert "<your database URL>" in command


def test_the_notice_names_the_records_when_only_some_were_stub_only():
    one = _stub_only_notice(["aaa"], 3)
    assert "stamp on 1 of the 3 records was a test stub" in one
    assert "that record is self-attested here: aaa. No witness vouches for it." in one
    two = _stub_only_notice(["aaa", "bbb"], 3)
    assert "stamps on 2 of the 3 records were test stubs" in two
    assert "those records are self-attested here: aaa, bbb. No witness vouches for them." in two
    assert "on all 2 records were test stubs" in _stub_only_notice(["aaa", "bbb"], 2)

