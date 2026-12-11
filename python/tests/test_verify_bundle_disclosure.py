# SPDX-License-Identifier: Apache-2.0
"""``verify --bundle`` takes the file ``disclose --out`` writes
(capsule-evidence#742)."""
from __future__ import annotations

import json

import pytest

import capsule_emit
from capsule_emit.cli import main


@pytest.fixture
def disclosure_file(tmp_path, monkeypatch):
    """A disclosure of one record with its input, built through the CLI."""
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.chdir(tmp_path)
    ledger = tmp_path / "capsule-ledger"
    sealed = capsule_emit.seal({"n": 1}, action="a", ledger=ledger)
    capsule_emit.push(ledger)
    reveal = tmp_path / "input.json"
    reveal.write_text('{"n": 1}')
    out = tmp_path / "d.json"
    args = ["disclose", str(ledger), sealed.capsule_id, "--audience", "x", "--payloads", "selected"]
    assert main([*args, "--reveal", f"{sealed.capsule_id}:agent_input={reveal}", "--out", str(out)]) == 0
    return out


def _verify(path, capsys, *extra):
    capsys.readouterr()
    code = main(["verify", "--bundle", str(path), *extra])
    return code, capsys.readouterr().out


def _edit(path, change):
    value = json.loads(path.read_text())
    change(value)
    path.write_text(json.dumps(value))


def test_a_disclosure_file_verifies(disclosure_file, capsys):
    code, out = _verify(disclosure_file, capsys)
    assert code == 0, out
    assert out.strip().splitlines()[-1] == "VALID"


def test_json_output(disclosure_file, capsys):
    code, out = _verify(disclosure_file, capsys, "--json")
    assert code == 0
    report = json.loads(out)
    notices = report.pop("notices")
    assert report == {"kind": "disclosure", "verdict": "VALID", "errors": []}
    assert all(isinstance(n, str) for n in notices)


def test_a_tampered_payload_is_invalid(disclosure_file, capsys):
    def tamper(value):
        (envelope,) = value["envelopes"].values()
        envelope["disclosures"]["agent_input"] = {"n": 2}

    _edit(disclosure_file, tamper)
    code, out = _verify(disclosure_file, capsys)
    assert code == 1
    assert "agent_input payload does not match its committed digest" in out
    assert out.strip().splitlines()[-1] == "INVALID"


def test_a_disclosure_record_of_another_kind_is_invalid(disclosure_file, capsys):
    _edit(disclosure_file, lambda v: v["disclosure_record"].update(kind="checkpoint_stamp"))
    code, out = _verify(disclosure_file, capsys)
    assert code == 1
    assert "disclosure_record.kind is not 'disclosure_record'" in out


def test_an_unrelated_json_file_is_refused(tmp_path, capsys):
    path = tmp_path / "other.json"
    path.write_text('{"hello": 1}')
    code, out = _verify(path, capsys)
    assert code == 1
    assert "not an evidence-bundle/v2 file or a disclosure" in out


@pytest.mark.parametrize("change", [lambda v: v.pop("v"), lambda v: v.update(bundles=[1]), lambda v: v.update(disclosure_record=3)])
def test_a_malformed_disclosure_is_invalid_not_a_traceback(disclosure_file, capsys, change):
    _edit(disclosure_file, change)
    code, out = _verify(disclosure_file, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1] == "INVALID"


@pytest.mark.parametrize("option", [["--require-signature"], ["--witness-directory", "w.json"]])
def test_options_that_do_not_apply_are_refused(disclosure_file, capsys, option):
    code, out = _verify(disclosure_file, capsys, *option)
    assert code == 1
    assert f"{option[0]} does not apply to a disclosure file" in out


def test_a_repeated_member_is_invalid(disclosure_file, capsys):
    text = disclosure_file.read_text()
    assert '"agent_input": {' in text
    disclosure_file.write_text(text.replace('"agent_input": {', '"agent_input": 9, "agent_input": {', 1))
    code, out = _verify(disclosure_file, capsys)
    assert code == 1
    assert "duplicate object key" in out
