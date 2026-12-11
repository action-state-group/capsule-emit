# SPDX-License-Identifier: Apache-2.0
"""The adopter path as a person walks it (capsule-evidence#611)."""
from __future__ import annotations

from pathlib import Path

import pytest

from capsule_emit import push, seal
from capsule_emit.cli import main

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "ledger.jsonl"
    ids = [
        seal({"n": i}, action="write_order", operator="acme-co", developer="po-agent@v1", ledger=path).capsule_id
        for i in range(2)
    ]
    return path, ids


def _run(argv, capsys):
    try:
        main(argv)
    except SystemExit:
        pass
    return capsys.readouterr().out


def _tamper(path):
    lines = path.read_text().split("\n")
    lines[1] = lines[1].replace("po-agent@v1", "po-agent@v2", 1)
    path.write_text("\n".join(lines))


@pytest.mark.parametrize("doc", ["README.md", "python/README.md", "docs/start-here.md"])
def test_the_first_install_is_into_a_virtual_environment(doc):
    # A stock Mac has no `pip`, and its Python refuses a system install.
    text = (ROOT / doc).read_text()
    first = text.index("pip install capsule-emit")
    assert 0 <= text.find("python3 -m venv .venv && source .venv/bin/activate") < first


def test_ledger_view_marks_a_changed_record_in_words(ledger, capsys):
    path, ids = ledger
    _tamper(path)
    out = _run(["ledger", "view", str(path)], capsys)
    (changed,) = [line for line in out.splitlines() if ids[1][:14] in line]
    assert "✗ changed after sealing" in changed


def test_ledger_view_heads_a_changed_record_as_listed_not_as_none(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "ledger.jsonl"
    cid = seal({"n": 0}, action="write_order", operator="acme-co", developer="po-agent@v1", ledger=path).capsule_id
    path.write_text(path.read_text().replace("po-agent@v1", "po-agent@v2", 1))
    for argv in (["ledger", "view", str(path)], ["ledger", "view", "--chains", str(path)]):
        out = _run(argv, capsys)
        assert "(0 record(s) held as capsule, 1 listed apart)" in out, out
        assert "(0 record(s))" not in out
        assert cid[:12] in out and "1 record(s) not held as capsule" in out


def test_ledger_view_heading_is_unchanged_when_every_record_holds(ledger, capsys):
    path, _ = ledger
    for argv in (["ledger", "view", str(path)], ["ledger", "view", "--chains", str(path)]):
        out = _run(argv, capsys)
        assert "(2 record(s))" in out and "listed apart" not in out


def test_ledger_show_of_an_unknown_id_checks_nothing(ledger, capsys, monkeypatch):
    from capsule_emit import _record_class

    path, _ = ledger

    def refuse(*args, **kwargs):
        raise AssertionError("the ledger is checked only for an id it holds")

    monkeypatch.setattr(_record_class, "verify_store_signed", refuse)
    assert "not found" in _run(["ledger", "show", str(path), "ffffffffffff"], capsys)


def test_ledger_show_says_a_changed_record_fails_verification(ledger, capsys):
    path, ids = ledger
    _tamper(path)
    changed = _run(["ledger", "show", str(path), ids[1][:12]], capsys)
    assert "\u2717 changed after sealing: this record fails verification" in changed
    assert changed.index("fails verification") < changed.index("format_version")
    sound = _run(["ledger", "show", str(path), ids[0][:12]], capsys)
    assert "fails verification" not in sound and "not verified evidence" not in sound


def test_verify_names_the_failed_record_by_position_and_id(ledger, capsys):
    path, ids = ledger
    _tamper(path)
    out = _run(["verify", "--store", str(path)], capsys)
    (failed,) = [line for line in out.splitlines() if line.startswith("  INVALID")]
    assert f"record 2 {ids[1]}: check 2: recomputed" in failed


@pytest.mark.parametrize(
    ("env", "said"),
    [
        ({}, "push() sent nothing: no witness is configured. Set CAPSULE_WITNESS_URL or pass ts_url="),
        ({"CAPSULE_WITNESS": "off"}, "push() sent nothing: witnessing is off."),
    ],
)
def test_push_says_why_it_sent_nothing_on_stderr(ledger, monkeypatch, capsys, env, said):
    monkeypatch.delenv("CAPSULE_WITNESS", raising=False)
    monkeypatch.delenv("CAPSULE_WITNESS_URL", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    capsys.readouterr()
    assert push(ledger[0]) is None
    captured = capsys.readouterr()
    assert said in captured.err and captured.out == ""
    assert len(captured.err.strip().splitlines()) == 1, "said once"


def test_a_checkpoint_refused_for_its_claim_order_is_not_called_a_bad_signature(capsys):
    from capsule_emit.evidence_file import CHECKPOINT_CLAIMS_ORDER_LINE

    pytest.importorskip("cll.checkpoint.index")
    vector = ROOT / "test-vectors" / "evidence-file" / "two-node-provider.json"
    out = _run(["verify", "--bundle", str(vector)], capsys)
    assert CHECKPOINT_CLAIMS_ORDER_LINE in out
    assert "record(s); not tied to any log" in out
    assert "does not match its signature" not in out
