# SPDX-License-Identifier: Apache-2.0
"""A position held as ``unsigned_capsule`` or ``entry`` is not verified
evidence: ``evidence`` lists it with that mark and counts it nowhere."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from agent_action_capsule.bundle import decode_fragment
from test_sql_ledger_read import _record
from test_verification_comment import BASE_URL, _ledger

from capsule_emit import ledger
from capsule_emit.cli import main
from capsule_emit.sql_ledger import ENTRY, Record, SqlLedger
from capsule_emit.surface import log
from capsule_emit.verification_comment import VerificationCommentError, build_verification_comment

MARK = "checks_ok  unsigned_capsule, not verified evidence"


@pytest.fixture(autouse=True)
def _no_witness(monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")


def _log(path: Path, data: bytes = b"hello") -> str:
    return log(data, ledger=path).capsule_id


def _evidence(capsys, *argv: str) -> tuple[int, str]:
    rc = main(["evidence", "--base-url", BASE_URL, *argv])
    return rc, capsys.readouterr().out


def _linked(markdown: str) -> dict:
    url = markdown.split("verify viewer](")[1].split(")")[0]
    return decode_fragment(url.split("#", 1)[1])


@pytest.mark.parametrize("source", ["ledger", "from_run"])
def test_a_log_entry_is_marked_and_not_counted(tmp_path, capsys, source):
    path = _ledger(tmp_path)  # tmp_path/ledger.jsonl, so tmp_path is a run directory
    unsigned = _log(path)  # last, so it must not become the bundle's root
    argv = ["--ledger", str(path)] if source == "ledger" else ["--from-run", str(tmp_path)]

    rc, out = _evidence(capsys, *argv)
    assert rc == 0
    assert "2 capsules — chain" in out
    assert "1 record(s) not held as capsule, none verified evidence (1 unsigned_capsule)" in out
    [row] = [line for line in out.splitlines() if f"`{unsigned[:8]}`" in line]
    assert MARK in row
    assert out.count("not verified evidence |") == 1
    assert "this link carries no log proof; 1 record(s) in it are not verified evidence" in out
    bundle = _linked(out)
    assert unsigned in {r["capsule_id"] for r in bundle["records"]}
    assert bundle["root"] != unsigned

    rc, printed = _evidence(capsys, *argv, "--out", str(tmp_path / "o.md"))
    assert rc == 0 and "2/2 capsule(s) VALID" in printed and "(1 unsigned_capsule)" in printed


def test_only_held_apart_records_are_never_called_valid(tmp_path, capsys):
    path = tmp_path / "ledger.jsonl"
    _log(path)
    rc, out = _evidence(capsys, "--ledger", str(path))
    assert rc == 0 and "No verified evidence." in out and MARK in out
    assert "VALID" not in out and "Attestation mode" not in out
    assert "this link carries no log proof and no verified evidence" in out
    rc, printed = _evidence(capsys, "--ledger", str(path), "--out", str(tmp_path / "o.md"))
    assert rc == 0 and "VALID" not in printed and "no verified evidence" in printed


def test_a_capsule_file_without_a_signature_is_held_apart(tmp_path, capsys):
    path = tmp_path / "ledger.jsonl"
    _log(path)
    [record] = ledger.read_ledger(path)
    (tmp_path / "one.json").write_text(json.dumps(record))
    rc, out = _evidence(capsys, str(tmp_path / "one.json"))
    assert rc == 0 and MARK in out and "No verified evidence." in out


def test_a_direct_caller_without_classes_cannot_count_a_log_entry(tmp_path):
    path = _ledger(tmp_path)
    _log(path)
    markdown = build_verification_comment(ledger.read_ledger(path), viewer_link=False)
    assert "2 capsules — chain" in markdown and MARK in markdown
    with pytest.raises(VerificationCommentError, match="one class per capsule"):
        build_verification_comment(ledger.read_ledger(path), viewer_link=False, classes=[None])


@pytest.mark.parametrize("source", ["ledger", "from_run"])
def test_a_class_the_sql_ledger_stored_is_kept(tmp_path, capsys, source):
    lines = ledger.read_ledger(_ledger(tmp_path))
    run = tmp_path / "run"
    run.mkdir()
    with SqlLedger.open(run / "capsule-ledger") as opened:
        parent = _record(lines[0])  # validly signed, stored as an entry
        opened.append(Record(parent.capsule_id, parent.capsule, b"", record_class=ENTRY))
        opened.append(_record(lines[1]))  # its child
        opened.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))
    argv = ["--ledger", str(run / "capsule-ledger")] if source == "ledger" else ["--from-run", str(run)]

    rc, out = _evidence(capsys, *argv)
    assert rc == 0
    assert "1 capsule — " in out
    assert "(2 entry)" in out
    [row] = [line for line in out.splitlines() if f"`{lines[0]['capsule_id'][:8]}`" in line and line.startswith("|")]
    assert "checks_ok  entry, not verified evidence" in row
    assert "`88888888` | entry, not verified evidence |" in out
    assert {r["capsule_id"] for r in _linked(out)["records"]} == {line["capsule_id"] for line in lines}
    assert _linked(out)["root"] == lines[1]["capsule_id"]


def test_a_failing_held_apart_record_still_refuses(tmp_path, capsys):
    path = _ledger(tmp_path)
    _log(path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    rows[-1]["operator"] = "someone-else"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    rc = main(["evidence", "--base-url", BASE_URL, "--ledger", str(path)])
    assert rc == 1 and "refusing" in capsys.readouterr().err


@pytest.mark.parametrize("bad_id", [[], 7])
def test_ledger_view_prints_a_non_string_id_as_held_apart(tmp_path, capsys, bad_id):
    path = _ledger(tmp_path)
    good = ledger.read_ledger(path)[0]["capsule_id"]
    lines = [{"capsule_id": bad_id}, {"capsule_id": "ab" * 32, "chain": {"parent_capsule_id": bad_id}},
             {"chain": {"parent_capsule_id": good}}]
    with open(path, "a") as fh:
        fh.writelines(json.dumps(line) + "\n" for line in lines)

    for argv in (["ledger", "view", str(path)], ["ledger", "view", "--chains", str(path)]):
        assert main(argv) == 0
        out = capsys.readouterr().out
        assert good[:12] in out and "ab" * 6 in out
        assert repr(bad_id) in out and "not verified evidence" in out
    ledger.view(path)
    assert repr(bad_id) in capsys.readouterr().out
    assert main(["ledger", "view", "--json", str(path)]) == 0
    held = [r for r in json.loads(capsys.readouterr().out) if "record_class" in r]
    assert bad_id in [r["record"]["capsule_id"] for r in held if "capsule_id" in r["record"]]


def test_a_given_bundle_lends_no_verdict_to_held_apart_records(tmp_path, capsys):
    path = tmp_path / "ledger.jsonl"
    _log(path)
    from agent_action_capsule.bundle import build_unproven_bundle

    [record] = ledger.read_ledger(path)
    bundle = tmp_path / "b.json"
    bundle.write_text(json.dumps(build_unproven_bundle([record], root=record["capsule_id"])))
    rc, out = _evidence(capsys, "--ledger", str(path), "--bundle", str(bundle))
    assert rc == 0 and "this link carries no verified evidence" in out and "INCOMPLETE" not in out


def test_a_capsule_file_that_is_not_an_object_is_refused(tmp_path, capsys):
    (tmp_path / "list.json").write_text("[]")
    rc = main(["evidence", "--base-url", BASE_URL, str(tmp_path / "list.json")])
    assert rc == 1 and "not a capsule JSON object" in capsys.readouterr().err
