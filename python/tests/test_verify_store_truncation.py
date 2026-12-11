# SPDX-License-Identifier: Apache-2.0
"""``verify --store`` and ``bundle`` compare a ledger with the signed
checkpoints it holds (capsule-evidence#796): a record deleted, two swapped or
the tail cut under a checkpoint fails, and a ledger with no checkpoint reads
INCOMPLETE.
"""
from __future__ import annotations

import json
import sqlite3

import pytest
from test_sql_ledger_read import _copy

import capsule_emit
from capsule_emit.artifact.record import ENTRY, Record
from capsule_emit.cli import main
from capsule_emit.ledger import read_ledger_entries
from capsule_emit.sql_ledger import SqlLedger

MISMATCH = "ledger does not match its signed checkpoint: a record was changed, removed or reordered"
MISSING = "records are missing"
UNCHECKED = "INCOMPLETE: no signed checkpoint; deletion and reordering were not checked"


@pytest.fixture(autouse=True)
def stub_witness(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.chdir(tmp_path)


def _seal(ledger, *numbers):
    for n in numbers:
        capsule_emit.seal({"n": n}, action="a", ledger=ledger)


def _build(tmp_path, kind):
    """Records 0 and 1, a checkpoint, records 2 and 3, a checkpoint. Returns
    the ledger's path."""
    if kind == "directory":
        ledger = tmp_path / "capsule-ledger"
    elif kind == "jsonl":
        ledger = tmp_path / "ledger.jsonl"
        # A new flat file is refused; an existing empty one is appended to.
        ledger.touch()
    for pair in ((0, 1), (2, 3)):
        _seal(ledger, *pair)
        capsule_emit.push(ledger)
    return ledger


def _lines_file(ledger):
    return ledger if ledger.is_file() else ledger / "segments" / "seg-000001.jsonl"


def _rewrite(ledger, change):
    path = _lines_file(ledger)
    lines = path.read_text().splitlines()
    path.write_text("".join(line + "\n" for line in change(lines)))
    for index in ledger.parent.glob("**/index.sqlite*"):
        index.unlink()


def _kinds(ledger):
    return [entry.get("kind") for entry in read_ledger_entries(ledger)]


def _verify(ledger, capsys):
    code = main(["verify", "--store", str(ledger)])
    return code, capsys.readouterr().out


def _bundle(ledger, tmp_path, capsys):
    out = tmp_path / "bundle.json"
    code = main(["bundle", str(ledger), "--all", "--out", str(out)])
    capsys.readouterr()
    return code, out.exists()


def delete_second(lines):
    return lines[:1] + lines[2:]


def swap_second_and_third(lines):
    return [lines[0], lines[2], lines[1], *lines[3:]]


def cut_tail(lines):
    """Drop records 2 and 3 and keep both checkpoint stamps."""
    return [*lines[:3], lines[5]]


def break_signature(lines):
    stamp = json.loads(lines[-1])
    cose = stamp["checkpoint_cose"]
    stamp["checkpoint_cose"] = cose[:-2] + ("00" if cose[-2:] != "00" else "01")
    return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]


def not_hex(lines):
    stamp = json.loads(lines[-1])
    stamp["checkpoint_cose"] = "zz"
    return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_an_intact_ledger_with_two_checkpoints_passes(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    assert _kinds(ledger).count("checkpoint_stamp") == 2
    code, out = _verify(ledger, capsys)
    assert code == 0
    last = out.strip().splitlines()[-1]
    assert last.startswith("ledger: the first 5 entries match the signed checkpoint")
    assert "0 record(s) after the newest checkpoint are not covered" in last
    assert _bundle(ledger, tmp_path, capsys) == (0, True)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
@pytest.mark.parametrize(
    "damage,message",
    [
        (delete_second, MISMATCH),
        (swap_second_and_third, MISMATCH),
        (cut_tail, MISSING),
    ],
)
def test_a_damaged_ledger_fails_verify_and_bundle(tmp_path, capsys, kind, damage, message):
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, damage)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {message}")
    assert _bundle(ledger, tmp_path, capsys) == (1, False)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
@pytest.mark.parametrize("damage", [break_signature, not_hex])
def test_a_statement_that_does_not_verify_fails_verify(tmp_path, capsys, kind, damage):
    """``bundle`` passes over it and proves against the earlier checkpoint."""
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, damage)
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert out.strip().splitlines()[-1].startswith(f"ledger: INVALID: {MISMATCH}")
    assert _bundle(ledger, tmp_path, capsys) == (0, True)


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_every_record_deleted_still_names_the_missing_records(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    _rewrite(ledger, lambda lines: [lines[-1]])
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert MISSING in out


@pytest.mark.parametrize("kind", ["directory", "jsonl"])
def test_records_after_the_newest_checkpoint_are_counted(tmp_path, capsys, kind):
    ledger = _build(tmp_path, kind)
    _seal(ledger, 4, 5)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert "2 record(s) after the newest checkpoint are not covered" in out


def test_a_ledger_with_no_checkpoint_reads_incomplete_and_exits_0(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    ledger = tmp_path / "capsule-ledger"
    _seal(ledger, 0, 1)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert out.strip().splitlines()[-1] == f"ledger: {UNCHECKED}; 2 record(s) are not covered"


def test_a_stamp_with_no_statement_reads_incomplete(tmp_path, capsys):
    ledger = _build(tmp_path, "directory")

    def strip(lines):
        out = []
        for line in lines:
            value = json.loads(line)
            value.pop("checkpoint_cose", None)
            out.append(json.dumps(value, separators=(",", ":")))
        return out

    _rewrite(ledger, strip)
    code, out = _verify(ledger, capsys)
    assert code == 0
    assert "INCOMPLETE: 2 checkpoint(s) whose signature cannot be checked here" in out


# -- a SQL ledger -------------------------------------------------------------


def _database(tmp_path, kind):
    """A SQL ledger holding a checkpoint: its own (``native``), or the stamps
    copied from a ledger directory (``imported``)."""
    tmp_path.mkdir(exist_ok=True)
    if kind == "native":
        ledger = tmp_path / "sql"
        SqlLedger.open(ledger).close()
        _seal(ledger, 0, 1, 2, 3)
        assert capsule_emit.push(ledger) is not None
        return ledger
    return _copy(_build(tmp_path, "directory"), tmp_path / "sql")


def _tamper(ledger, tmp_path, change):
    """``change`` applied to a copy of the database's log rows."""
    copy = tmp_path / "tampered"
    copy.mkdir()
    # The backup API, not a file copy: a writer thread may still be removing
    # the write-ahead files.
    source = sqlite3.connect(ledger / "ledger.db")
    connection = sqlite3.connect(copy / "ledger.db")
    source.backup(connection)
    source.close()
    with connection:
        change(connection)
    connection.close()
    return copy


@pytest.mark.parametrize("kind", ["native", "imported"])
def test_an_intact_sql_ledger_passes(tmp_path, capsys, kind):
    ledger = _database(tmp_path, kind)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "entries match the signed checkpoint" in out


def _swap(connection):
    """The first two positions exchange their entries."""
    (first,), (second,) = connection.execute("SELECT value FROM cll_entries WHERE seq IN (1, 2) ORDER BY seq")
    connection.execute("UPDATE cll_entries SET value = x'00' WHERE seq = 1")
    connection.execute("UPDATE cll_entries SET value = ? WHERE seq = 2", (first,))
    connection.execute("UPDATE cll_entries SET value = ? WHERE seq = 1", (second,))


def _delete_second(connection):
    connection.execute("DELETE FROM cll_entries WHERE seq = 2")


def _cut_tail(connection):
    connection.execute("DELETE FROM cll_entries WHERE seq IN (3, 4)")


@pytest.mark.parametrize("kind", ["native", "imported"])
@pytest.mark.parametrize("damage", [_swap, _delete_second, _cut_tail])
def test_a_damaged_sql_ledger_fails_verify_and_bundle(tmp_path, capsys, kind, damage):
    ledger = _tamper(_database(tmp_path, kind), tmp_path, damage)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert "ledger: INVALID" in out
    assert _bundle(ledger, tmp_path, capsys) == (1, False)


def test_an_opaque_entry_that_only_looks_like_a_stamp_is_not_one(tmp_path, capsys):
    ledger = _database(tmp_path, "native")
    line = {"kind": "checkpoint_stamp", "capsule_id": "e" * 64, "checkpoint_cose": "zz"}
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record("e" * 64, json.dumps(line, separators=(",", ":")).encode(), b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "ledger: the first 4 entries match the signed checkpoint" in out, out


def test_sql_positions_with_a_gap_fail(tmp_path, capsys):
    def shift(connection):
        connection.execute("UPDATE cll_entries SET seq = seq + 10 WHERE seq = 4")

    ledger = _tamper(_database(tmp_path, "native"), tmp_path, shift)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out


def test_a_statement_with_no_key_to_check_it_reads_incomplete(tmp_path, capsys):
    """A COSE_Sign1 with no ``kid``: not checked, so neither passed nor failed."""
    ledger = _build(tmp_path, "directory")

    def unsigned(lines):
        out = []
        for line in lines:
            value = json.loads(line)
            if "checkpoint_cose" in value:
                value["checkpoint_cose"] = "d28441a0a04040"
            out.append(json.dumps(value, separators=(",", ":")))
        return out

    _rewrite(ledger, unsigned)
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "INCOMPLETE: 2 checkpoint(s) whose signature cannot be checked here" in out


@pytest.mark.parametrize("change", [{"capsule_id": "f" * 64}, {"mmr_size": "7"}])
def test_an_entry_the_reader_would_not_take_as_a_stamp_is_not_one(tmp_path, capsys, change):
    source = _build(tmp_path, "directory")
    stamp = [e for e in read_ledger_entries(source) if e.get("kind") == "checkpoint_stamp"][-1]
    ledger = _database(tmp_path / "native", "native")
    line = {**stamp, "checkpoint_cose": "zz"}
    row_id = line["capsule_id"]
    if "mmr_size" in change:
        line["checkpoint"] = {**line["checkpoint"], **change}
    else:
        line.update(change)
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record(row_id, json.dumps(line, separators=(",", ":")).encode(), b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "ledger: the first 4 entries match the signed checkpoint" in out, out


def test_an_opaque_entry_under_a_checkpoint_does_not_hide_an_uncovered_record(tmp_path, capsys, monkeypatch):
    ledger = tmp_path / "sql"
    SqlLedger.open(ledger).close()
    _seal(ledger, 0)
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record("e" * 64, b"not json", b"", record_class=ENTRY))
    assert capsule_emit.push(ledger) is not None
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    _seal(ledger, 1)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "1 record(s) after the newest checkpoint are not covered" in out, out


def test_with_an_unchecked_newer_stamp_the_count_names_the_newest_checked_one(tmp_path, capsys):
    ledger = _build(tmp_path, "directory")

    def strip_last(lines):
        stamp = json.loads(lines[-1])
        del stamp["checkpoint_cose"]
        return [*lines[:-1], json.dumps(stamp, separators=(",", ":"))]

    _rewrite(ledger, strip_last)
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "2 record(s) after the newest checked checkpoint are not covered" in out
