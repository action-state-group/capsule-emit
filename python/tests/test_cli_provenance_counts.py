# SPDX-License-Identifier: Apache-2.0
"""capsule-emit#578: ``status`` and ``verify --store`` count backfilled
records (``provenance_mode.mode == "backfilled"``) apart from contemporaneous
ones, show each record's declared top-level ``provenance`` as its own
dimension, and count a padding leaf in no group."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
from pathlib import Path

import pytest
from agent_action_capsule.canonical import FloatInDigestError, compute_capsule_id
from test_otel_backfill import _effect, _write

from capsule_emit import cli, seal, signing, status
from capsule_emit.builder import build_capsule
from capsule_emit.otel import seal_otlp_file


def _signed(capsule: dict) -> dict:
    """``capsule`` with its ``capsule_id`` over what it now holds and a producer
    signature, so it is held as a capsule. A value no digest takes (NaN, a lone
    surrogate) keeps the old id, and the record is held apart."""
    with contextlib.suppress(FloatInDigestError, UnicodeEncodeError):
        capsule = {**capsule, "capsule_id": compute_capsule_id(capsule)}
    signer = signing.LocalKeypairSigner(Path(tempfile.mkdtemp()) / "key.pem")
    signature, key_id = signing.sign_producer_envelope(signer, capsule["capsule_id"])
    return {**capsule, "signature": signature, "key_id": key_id}


def _append(ledger_path, entry: dict) -> None:
    with open(ledger_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


@pytest.fixture
def mixed_ledger(tmp_path, monkeypatch):
    """Two contemporaneous records sealed at the action, one backfilled from
    an exported trace, one record declaring ``provenance: "collector"``
    and a padding leaf. The backfilled record declares ``collector`` too: seal_otlp_file
    seals from telemetry after the span ended (#545)."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger_path, witness=False)
    report = seal_otlp_file(_write(tmp_path, _effect()), operator="acme", developer="agent@v1", ledger=str(ledger_path))
    assert len(report.sealed) == 1
    _append(ledger_path, _signed(build_capsule(action_id="collected", operator="acme", developer="agent@v1", provenance="collector")))
    _append(ledger_path, {"capsule_id": "0" * 64, "record_type": "padding"})
    return ledger_path


def _sums_match(result: dict) -> None:
    assert sum(result["capsule_count_by_mode"].values()) == result["capsule_count"]
    assert sum(g["count"] for g in result["capsule_count_by_provenance"]) == result["capsule_count"]


def test_status_json_splits_by_mode_and_provenance(mixed_ledger, capsys):
    assert cli.main(["status", str(mixed_ledger), "--offline", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["capsule_count"] == 4  # the padding leaf is no capsule
    assert result["records_awaiting_checkpoint"] == 4
    assert result["capsule_count_by_mode"] == {"contemporaneous": 3, "backfilled": 1, "unrecognized": 0}
    assert result["capsule_count_by_provenance"] == [
        {"provenance": "collector", "declared": True, "is_string": True, "count": 2},
        {"provenance": None, "declared": False, "is_string": False, "count": 2},
    ]
    _sums_match(result)


def test_status_text_shows_the_split(mixed_ledger, capsys):
    assert cli.main(["status", str(mixed_ledger), "--offline"]) == 0
    out = capsys.readouterr().out
    assert (
        "  receipts sealed               4\n"
        "    by provenance mode\n"
        "      contemporaneous           3\n"
        "      backfilled                1\n"
        "    by declared provenance\n"
        '      "collector"               2\n'
        "      not declared              2\n"
    ) in out
    assert "unrecognized" not in out


def test_verify_store_labels_each_line_and_splits_totals(mixed_ledger, capsys):
    assert cli.main(["verify", "--store", str(mixed_ledger)]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    record_lines = [line for line in lines if line.startswith("  VALID") or line.startswith("  INVALID")]
    assert record_lines == [
        "  VALID  [contemporaneous; provenance not declared]",
        "  VALID  [contemporaneous; provenance not declared]",
        '  VALID  [backfilled; provenance "collector"]',
        '  VALID  [contemporaneous; provenance "collector"]',
    ]
    total = lines.index("4/4 VALID")
    assert lines[total + 1 : total + 7] == [
        "by provenance mode:",
        "  contemporaneous: 3/3 VALID",
        "  backfilled: 1/1 VALID",
        "by declared provenance:",
        '  "collector": 2/2 VALID',
        "  not declared: 2/2 VALID",
    ]


def test_verify_store_counts_a_failed_record_in_its_groups(mixed_ledger, capsys):
    lines = mixed_ledger.read_text().splitlines()
    backfilled = json.loads(lines[2])
    assert backfilled["provenance_mode"]["mode"] == "backfilled"
    backfilled["action_id"] = "tampered"
    lines[2] = json.dumps(backfilled)
    mixed_ledger.write_text("\n".join(lines) + "\n")

    assert cli.main(["verify", "--store", str(mixed_ledger)]) == 1
    out = capsys.readouterr().out
    assert '  INVALID  [backfilled; provenance "collector"]  ' in out
    assert "\n3/4 VALID  — 1 INVALID\n" in out
    assert "  contemporaneous: 3/3 VALID\n" in out
    assert "  backfilled: 0/1 VALID  — 1 INVALID\n" in out
    assert '  "collector": 1/2 VALID  — 1 INVALID\n' in out
    assert "  not declared: 2/2 VALID\n" in out


@pytest.mark.parametrize(
    ("provenance_mode", "group"),
    [
        ({"mode": "imported"}, "unrecognized"),
        ("backfilled", "unrecognized"),
        ({}, "unrecognized"),
        ({"mode": "contemporaneous"}, "contemporaneous"),
    ],
)
def test_mode_outside_the_enum_is_counted_apart(tmp_path, capsys, provenance_mode, group):
    ledger_path = tmp_path / "ledger.jsonl"
    record = build_capsule(action_id="a", operator="acme", developer="agent@v1")
    record["provenance_mode"] = provenance_mode
    _append(ledger_path, _signed(record))

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["capsule_count_by_mode"][group] == 1
    _sums_match(result)

    cli.main(["status", str(ledger_path), "--offline"])
    out = capsys.readouterr().out
    label = "unrecognized mode" if group == "unrecognized" else group
    assert f"      {label:<25} 1\n" in out

    cli.main(["verify", "--store", str(ledger_path)])
    assert f"[{label}; provenance not declared]" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("value", "label"),
    [
        ("gate", '"gate"'),
        ("not declared", '"not declared"'),
        ("a\nb", '"a\\nb"'),
        ("a\u2028b", '"a\\u2028b"'),
        ("a\x85b", '"a\\u0085b"'),
        ("\ud800", '"\ufffd"'),
        ("café", '"café"'),
        (None, "null (not a string)"),
        ({"x": 1, "a": "é"}, '{"a":"é","x":1} (not a string)'),
        (["gate"], '["gate"] (not a string)'),
        (float("nan"), "NaN (not a string)"),
    ],
)
def test_declared_provenance_is_shown_as_declared(tmp_path, capsys, value, label):
    ledger_path = tmp_path / "ledger.jsonl"
    record = build_capsule(action_id="a", operator="acme", developer="agent@v1")
    record["provenance"] = value
    _append(ledger_path, _signed(record))
    _append(ledger_path, _signed(build_capsule(action_id="b", operator="acme", developer="agent@v1")))

    result = status.compute_status(str(ledger_path), offline=True)
    is_string = isinstance(value, str)
    shown = value if is_string else label.removesuffix(" (not a string)")
    # A value no digest takes leaves the record held apart: status counts no
    # receipt for it and shows no group of its own.
    held = label.startswith("NaN") or label == '"\ufffd"'
    declared = {"provenance": shown, "declared": True, "is_string": is_string, "count": 1}
    undeclared = {"provenance": None, "declared": False, "is_string": False, "count": 1}
    assert result["capsule_count_by_provenance"] == ([undeclared] if held else [declared, undeclared])
    assert result["held_apart"] == ({"entry": 1} if held else {})
    json.dumps(result, allow_nan=False)  # strict JSON whatever the ledger holds
    _sums_match(result)

    cli.main(["status", str(ledger_path), "--offline"])
    assert (f"      {label:<25} 1\n" in capsys.readouterr().out) is not held

    cli.main(["verify", "--store", str(ledger_path)])
    out = capsys.readouterr().out
    assert f"; provenance {label}]" in out
    assert f"  {label}: " in out
    assert "\n  not declared: 1/1 VALID\n" in out


def test_padding_on_both_sides_of_a_checkpoint(tmp_path, monkeypatch):
    """Padding takes leaf positions but is never awaiting a checkpoint: the
    count past the covered leaves is of capsules only."""
    from test_status import _has_stamp, _wait_for

    monkeypatch.delenv("CAPSULE_WITNESS", raising=False)  # the stamp must be written
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    monkeypatch.setenv("CAPSULE_EMIT_ATEXIT_WITNESS_TIMEOUT", "2.0")
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False, ledger=ledger_path, witness_url="http://127.0.0.1:1")
    assert _wait_for(lambda: _has_stamp(ledger_path), timeout=10.0)
    before = status.compute_status(str(ledger_path), offline=True)
    assert before["latest_checkpoint"]["leaf_count"] == 2

    # The first covered leaf becomes padding; one padding leaf and one capsule
    # follow the checkpoint.
    lines = ledger_path.read_text().splitlines()
    lines[0] = json.dumps({"capsule_id": "0" * 64, "record_type": "padding"})
    ledger_path.write_text("\n".join(lines) + "\n")
    _append(ledger_path, {"capsule_id": "1" * 64, "record_type": "padding"})
    _append(ledger_path, _signed(build_capsule(action_id="late", operator="acme", developer="agent@v1")))

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["capsule_count"] == 2
    assert result["records_awaiting_checkpoint"] == 1
    _sums_match(result)
    out = io.StringIO()
    status.render_status(result, out=out)
    assert "  receipts sealed               2\n" in out.getvalue()
    assert "  awaiting witness              2\n" in out.getvalue()  # the checkpoint is self-attested
    # Were the checkpoint witnessed, the covered capsule (not the padding
    # leaves) would be the one witnessed receipt.
    result["latest_checkpoint"]["grade"] = "witnessed"
    out = io.StringIO()
    status.render_status(result, out=out)
    assert "  witnessed                     1\n" in out.getvalue()
    assert "  awaiting witness              1\n" in out.getvalue()
