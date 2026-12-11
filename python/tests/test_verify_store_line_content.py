# SPDX-License-Identifier: Apache-2.0
"""``verify --store`` checks each bookkeeping line's content against the id it
is filed under (capsule-evidence#806): checkpoint stamps, witness backfills and
disclosure records, in a flat ledger, a ledger directory and a SQL ledger.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from agent_action_capsule.canonical import json_digest
from test_sql_ledger_read import _copy
from test_verify_store_truncation import _build, _lines_file, _rewrite, _seal, _verify

import capsule_emit
from capsule_emit import _record_class, witness
from capsule_emit.artifact.record import ENTRY, Record, storage_checksum
from capsule_emit.canonicalization import compute_capsule_id
from capsule_emit.disclose import disclose
from capsule_emit.ledger import append_to_ledger, read_ledger, read_ledger_entries
from capsule_emit.sql_ledger import SqlLedger

STAMP, BACKFILL, DISCLOSURE = "checkpoint_stamp", "checkpoint_witness_backfill", "disclosure_record"
NAMES = {STAMP: "checkpoint stamp", BACKFILL: "witness backfill", DISCLOSURE: "disclosure record"}
LAYOUTS = ["jsonl", "directory", "sql"]


@pytest.fixture(autouse=True)
def stub_witness(monkeypatch, tmp_path):
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    monkeypatch.chdir(tmp_path)


def _backfill(ledger):
    """A backfill as ``witness`` writes one, for the first checkpoint."""
    stamp = next(e for e in read_ledger_entries(ledger) if e.get("kind") == STAMP)
    cp = SimpleNamespace(entry_digest=lambda: stamp["capsule_id"])
    receipt = {
        "ts_url": "https://witness.invalid",
        "entry_hash": "ab" * 32,
        "receipt_b64": "AAAA",
        "leaf_index": 0,
        "tree_size": 1,
    }
    record = SimpleNamespace(to_dict=lambda: receipt)
    append_to_ledger(witness._backfill_entry(cp, record), ledger)


def _ledger(tmp_path, layout):
    """A ledger holding two checkpoint stamps, a backfill and a disclosure."""
    source = _build(tmp_path, "jsonl" if layout == "jsonl" else "directory")
    _backfill(source)
    disclose(source, read_ledger(source)[0]["capsule_id"], audience="auditor", payloads="selected")
    return _copy(source, tmp_path / "sql") if layout == "sql" else source


def _change(ledger, layout, kind, change):
    """``change(text) -> text`` applied to the stored line of the first entry of
    ``kind``, its id untouched. Returns how ``verify`` should name it."""
    if layout != "sql":
        lines = _lines_file(ledger).read_text().splitlines()
        at = next(i for i, text in enumerate(lines) if json.loads(text).get("kind") == kind)
        _rewrite(ledger, lambda all_: [*all_[:at], change(all_[at]), *all_[at + 1 :]])
        segment = "seg-000001.jsonl " if layout == "directory" else ""
        return f"{segment}line {at + 1}: {NAMES[kind]}"
    entries = read_ledger_entries(ledger)
    at = next(i for i, e in enumerate(entries) if e.get("kind") == kind)
    capsule_id = entries[at]["capsule_id"]
    with SqlLedger.open(ledger, create=False) as opened:
        record = opened.get(capsule_id)
    _set_sql(ledger, replace(record, capsule=change(record.capsule.decode()).encode()))
    return f"position {at + 1}: {NAMES[kind]}"


def _set_sql(ledger, record):
    """Rewrite one stored record in place, with the store's checksum of the
    new bytes, as someone who can write the database could."""
    connection = sqlite3.connect(ledger / "ledger.db")
    with connection:
        changed = connection.execute(
            "UPDATE capsule_store_capsules SET capsule_bytes = ?, record_sha256 = ? WHERE capsule_id = ?",
            (record.capsule, storage_checksum(record), record.capsule_id),
        ).rowcount
    connection.close()
    assert changed == 1


def _edit(edit):
    def change(text):
        value = json.loads(text)
        edit(value)
        return json.dumps(value, separators=(",", ":"))

    return change


EDITS = {
    STAMP: lambda v: v["checkpoint"].update(timestamp="2001-01-01T00:00:00Z"),
    BACKFILL: lambda v: v["witness"].update(ts_url="https://other.invalid"),
    DISCLOSURE: lambda v: v.update(audience="someone else"),
}


@pytest.mark.parametrize("layout", LAYOUTS)
def test_an_honest_ledger_passes_and_says_what_no_id_covers(tmp_path, capsys, layout):
    ledger = _ledger(tmp_path, layout)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "bookkeeping: 4/4 line(s) match their ids" in out, out
    assert "a checkpoint stamp's kind, v and checkpoint_cose" in out
    assert "a witness backfill's members other than checkpoint_entry_digest and witness" in out
    assert "a disclosure record's signature and key_id (its signature is not verified here)" in out
    assert out.strip().splitlines()[-1].startswith("ledger: ")


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("kind", [STAMP, BACKFILL, DISCLOSURE])
def test_changed_content_under_the_same_id_fails(tmp_path, capsys, layout, kind):
    ledger = _ledger(tmp_path, layout)
    where = _change(ledger, layout, kind, _edit(EDITS[kind]))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where}: " in out, out
    assert "bookkeeping: 3/4 line(s) match their ids; 1 INVALID" in out
    # The checkpoint comparison alone would have passed it.
    assert out.strip().splitlines()[-1].startswith("ledger: the first"), out


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("kind", [STAMP, BACKFILL, DISCLOSURE])
@pytest.mark.parametrize(
    "repeat",
    [
        # A second ``kind`` that a lenient reader takes instead of the first.
        lambda text: text[:-1] + ',"kind":"note"}',
        lambda text: text.replace('"v":1', '"v":1,"v":1', 1),
    ],
    ids=["kind", "v"],
)
def test_a_repeated_member_fails(tmp_path, capsys, layout, kind, repeat):
    ledger = _ledger(tmp_path, layout)
    where = _change(ledger, layout, kind, repeat)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where.split(':')[0]}: " in out, out
    assert "does not read one way only" in out


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("declared", [None, "jcs-n"])
def test_removing_the_canonicalization_id_is_caught(tmp_path, capsys, layout, declared):
    ledger = _ledger(tmp_path, layout)

    def edit(value):
        if declared is None:
            del value["canonicalization_id"]
        else:
            value["canonicalization_id"] = declared

    where = _change(ledger, layout, DISCLOSURE, _edit(edit))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where}: its canonicalization_id was removed or changed" in out, out


@pytest.mark.parametrize("layout", ["jsonl", "directory"])
def test_a_disclosure_from_before_jcs_is_not_checked_and_does_not_fail(tmp_path, capsys, layout):
    ledger = _build(tmp_path, layout)
    old = {"kind": DISCLOSURE, "v": 1, "audience": "auditor", "disclosed_capsule_ids": []}
    old["capsule_id"] = "cd" * 32  # computed by jcs-n, which is not recomputed
    append_to_ledger(old, ledger)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "line 7: disclosure record: it declares no id method" in out and "NOT CHECKED" in out, out
    assert "bookkeeping: 2/3 line(s) match their ids; 1 not checked" in out


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize(
    "kind,member",
    [(STAMP, "checkpoint"), (BACKFILL, "witness"), (BACKFILL, "checkpoint_entry_digest"), (DISCLOSURE, "disclosed_capsule_ids")],
)
def test_a_removed_member_fails(tmp_path, capsys, layout, kind, member):
    ledger = _ledger(tmp_path, layout)
    where = _change(ledger, layout, kind, _edit(lambda v: v.pop(member)))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where}: " in out, out


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize(
    "retag",
    [
        {"kind": "archived_segment"},
        {"kind": "unreadable_entry"},
        {"kind": "note", "record_type": "padding"},
    ],
    ids=["archived", "unreadable", "padding"],
)
def test_a_retagged_disclosure_record_does_not_slip_out(tmp_path, capsys, layout, retag):
    ledger = _ledger(tmp_path, layout)
    where = _change(ledger, layout, DISCLOSURE, _edit(lambda v: v.update(retag)))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where.split(':')[0]}: " in out, out


@pytest.mark.parametrize("layout", ["jsonl", "directory"])
@pytest.mark.parametrize("kind", ["archived_segment", "unreadable_entry"])
def test_a_stored_line_cannot_hide_behind_a_kind_only_readers_make(tmp_path, capsys, layout, kind):
    ledger = _build(tmp_path, layout)
    _rewrite(ledger, lambda lines: [_edit(lambda v: v.update(kind=kind))(lines[0]), *lines[1:]])
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"line 1: line: no writer stores a line of kind '{kind}'" in out, out


@pytest.mark.parametrize("layout", ["jsonl", "directory"])
def test_a_ledger_of_bookkeeping_only_still_names_the_bad_line(tmp_path, capsys, layout):
    ledger = _build(tmp_path, layout)
    _rewrite(ledger, lambda lines: [_edit(EDITS[STAMP])(lines[2])])
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1
    assert "checkpoint stamp: its content does not match its id" in out, out


def test_an_opaque_sql_entry_that_only_names_a_kind_is_left_alone(tmp_path, capsys):
    ledger = tmp_path / "sql"
    SqlLedger.open(ledger).close()
    _seal(ledger, 0)
    capsule_emit.push(ledger)
    with SqlLedger.open(ledger, create=False) as opened:
        for n, kind in enumerate((STAMP, BACKFILL, DISCLOSURE)):
            capsule_id = f"{n}e" * 32
            line = json.dumps({"kind": kind, "capsule_id": capsule_id}).encode()
            opened.append(Record(capsule_id, line, b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 0, out
    assert "INVALID" not in out


def test_an_archived_segment_does_not_stop_the_mounted_ones_being_checked(tmp_path, capsys):
    ledger = _ledger(tmp_path, "directory")
    manifest = ledger / "manifest.json"
    value = json.loads(manifest.read_text())
    value["segments"].insert(0, {**value["segments"][0], "name": "seg-000000.jsonl", "mounted": False})
    manifest.write_text(json.dumps(value))
    where = _change(ledger, "directory", DISCLOSURE, _edit(EDITS[DISCLOSURE]))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where}" in out, out


def test_the_disclosure_id_is_the_one_disclose_writes(tmp_path):
    """The check recomputes the writer's id, not another one."""
    ledger = _ledger(tmp_path, "directory")
    record = next(e for e in read_ledger_entries(ledger) if e.get("kind") == DISCLOSURE)
    assert compute_capsule_id(record) == record["capsule_id"]


def _released(tmp_path):
    """A ledger capsule-emit 0.7.0 wrote: records, four checkpoint stamps, a
    witness backfill and a disclosure record with no canonicalization_id."""
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_bytes((Path(__file__).parent / "fixtures" / "ledger_written_by_0_7_0.jsonl").read_bytes())
    return ledger


def test_a_ledger_a_released_version_wrote_still_passes(tmp_path, capsys):
    code, out = _verify(_released(tmp_path), capsys)
    assert code == 0, out
    assert "bookkeeping: 5/6 line(s) match their ids; 1 not checked" in out, out
    assert "disclosure record: it declares no id method" in out


@pytest.mark.parametrize("kind", [STAMP, BACKFILL])
def test_a_changed_line_of_a_released_ledger_fails(tmp_path, capsys, kind):
    ledger = _released(tmp_path)
    where = _change(ledger, "jsonl", kind, _edit(EDITS[kind]))
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert f"INVALID  {where}: its content does not match its id" in out, out


@pytest.mark.parametrize("layout", ["jsonl", "directory"])
def test_a_real_padding_record_passes(tmp_path, capsys, layout):
    ledger = _build(tmp_path, layout)
    body = {"record_type": "padding", "epistemic_type": "producer_claim", "store_nonce": "ab" * 32}
    append_to_ledger({"capsule_id": json_digest(body), **body}, ledger)
    capsys.readouterr()
    _, out = _verify(ledger, capsys)
    assert "padding record:" not in out, out
    assert "bookkeeping: 2/2 line(s) match their ids" in out, out


@pytest.mark.parametrize(
    "members",
    [
        {"kind": "unreadable_entry"},
        {"kind": "archived_segment"},
        {"record_type": "padding", "checkpoint_cose": "00"},
    ],
    ids=["unreadable", "archived", "padding"],
)
def test_a_sql_entry_with_a_reserved_kind_or_a_padding_body_is_checked(tmp_path, capsys, members):
    ledger = tmp_path / "sql"
    SqlLedger.open(ledger).close()
    _seal(ledger, 0)
    line = json.dumps({"capsule_id": "ef" * 32, **members}).encode()
    with SqlLedger.open(ledger, create=False) as opened:
        opened.append(Record("ef" * 32, line, b"", record_class=ENTRY))
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert code == 1, out
    assert "INVALID  position 2: " in out, out


def test_a_bad_line_appended_before_the_records_are_read_is_checked(tmp_path, capsys, monkeypatch):
    """A record counted VALID never follows a bookkeeping line left unchecked."""
    ledger = tmp_path / "sql"
    SqlLedger.open(ledger).close()
    _seal(ledger, 0)
    read = _record_class.listed

    def grow_then_read(*args, **kwargs):
        line = json.dumps({"capsule_id": "ef" * 32, "kind": "unreadable_entry"}).encode()
        with SqlLedger.open(ledger, create=False) as opened:
            opened.append(Record("ef" * 32, line, b"", record_class=ENTRY))
        _seal(ledger, 1)
        return read(*args, **kwargs)

    monkeypatch.setattr(_record_class, "listed", grow_then_read)
    capsys.readouterr()
    code, out = _verify(ledger, capsys)
    assert "2/2 VALID" in out, out
    assert code == 1, out
    assert "INVALID  position 2: " in out
