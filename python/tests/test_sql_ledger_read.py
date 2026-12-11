# SPDX-License-Identifier: Apache-2.0
"""Every ledger reader over a SQL ledger (docs/ledger.md), next to the same
read over a ledger store holding the same entries."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import uuid
from importlib.metadata import distribution
from pathlib import Path

import pytest
from agent_action_capsule.canonical import jcs
from test_disclose import _start_stub_ts

from capsule_emit import ledger, ledger_io, log, push, seal, sql_ledger, sql_ledger_read, witness
from capsule_emit.artifact.record import ENTRY, UNSIGNED_CAPSULE, Record
from capsule_emit.checkpoint import CheckpointRecord
from capsule_emit.cli import main
from capsule_emit.disclose import disclose
from capsule_emit.holds import HoldEngine, HoldStatus
from capsule_emit.ledger_store import LedgerLayoutError
from capsule_emit.record_proof import record_proof, verify_record_proof
from capsule_emit.signing import LocalKeypairSigner
from capsule_emit.sql_ledger import SqlLedger, SqlLedgerError
from capsule_emit.sql_ledger_read import ledger_loader
from capsule_emit.status import compute_status as status


@pytest.fixture(autouse=True)
def _local_witness(monkeypatch):
    base_url, _received, stop = _start_stub_ts()
    monkeypatch.setenv("CAPSULE_WITNESS_URL", base_url)
    for name in ("CAPSULE_WITNESS", "CAPSULE_LEDGER", "CAPSULE_ENV"):
        monkeypatch.delenv(name, raising=False)

    def reset():
        for state in (witness._counts, witness._armed_at, witness._states, witness._dispatch_locks):
            state.clear()

    reset()
    yield
    reset()
    stop()


def _record(line: dict) -> Record:
    """The record class the design gives a line (capsule-emit#633 section 3)."""
    capsule_id = line["capsule_id"]
    compact = lambda value: json.dumps(value, separators=(",", ":")).encode("ascii")  # noqa: E731
    if line.get("kind"):
        return Record(capsule_id, compact(line), b"", record_class=ENTRY)
    if "signature" not in line:
        return Record(capsule_id, compact(line), b"", record_class=UNSIGNED_CAPSULE)
    body = {k: v for k, v in line.items() if k not in ("signature", "key_id")}
    return Record(capsule_id, compact(body), bytes.fromhex(line["signature"]))


def _copy(source: Path, target: Path) -> Path:
    with SqlLedger.open(target) as sql:
        for line in ledger.read_ledger_entries(source):
            sql.append(_record(line))
    return target


def _seal(path, n):
    return seal({"n": n}, action=f"act-{n}", operator="acme", developer="agent@v1", anchor=False, ledger=path)


@pytest.fixture
def pair(tmp_path):
    source = tmp_path / "old" / "capsule-ledger"
    first = _seal(source, 1)
    unsigned = log(b"raw bytes", ledger=source, operator="acme", developer="agent@v1")
    _seal(source, 2)
    push(source)
    disclose(source, first.capsule_id, audience="auditor", payloads="selected")
    _seal(source, 3)
    push(source)
    last = _seal(source, 4)  # past the last checkpoint
    return source, _copy(source, tmp_path / "sql"), first.capsule_id, unsigned.capsule_id, last.capsule_id


def test_the_line_readers_see_the_same_entries(pair):
    source, sql, *_ = pair
    for read in (ledger.read_ledger_entries, ledger.read_positioned_entries, ledger.read_ledger):
        assert read(sql) == read(source)
    assert witness.checkpoint_witness_states(str(sql)) == witness.checkpoint_witness_states(str(source))


def test_the_scan_verbs_see_the_same_records(pair):
    source, sql, *_ = pair
    seen = []
    for path in (source, sql):
        with ledger_io.open_ledger(path) as store:
            seen.append([(r.capsule_id, r.consequential) for r in store.scan(ledger_io.ScanQuery())])
    assert seen[0] == seen[1] and seen[0]


def test_status_and_record_proof_agree(pair):
    source, sql, first, *_ = pair
    old, new = status(source, offline=True), status(sql, offline=True)
    strip = lambda value: json.dumps(value, sort_keys=True, default=str).replace(str(sql), "L").replace(str(source), "L")  # noqa: E731
    assert strip(new) == strip(old)
    proof = record_proof(sql, first)
    assert proof == record_proof(source, first)
    assert verify_record_proof(proof)[0]


@pytest.mark.parametrize("scope", ["--all", "first", "unsigned", "last"])
def test_bundles_are_identical(pair, tmp_path, capsys, scope):
    source, sql, first, unsigned, last = pair
    args = ["--all"] if scope == "--all" else ["--record", {"first": first, "unsigned": unsigned, "last": last}[scope]]
    results = []
    for n, path in enumerate((source, sql)):
        out = tmp_path / f"bundle-{n}.json"
        code = main(["bundle", str(path), *args, "--out", str(out)])
        text = capsys.readouterr()
        body = jcs(json.loads(out.read_bytes())) if code == 0 else None
        results.append((code, body, text.err.replace(str(path), "L"), text.out.replace(str(out), "OUT")))
    assert results[0] == results[1]
    assert results[0][0] == (1 if scope == "last" else 0)


def test_a_published_checkpoint_covers_later_entries(pair, tmp_path):
    _, sql, *_, last = pair
    key = tmp_path / "checkpoint-key.pem"
    with SqlLedger.open(sql) as opened:
        assert opened.publish_checkpoint(LocalKeypairSigner(key), force=True) is not None
    assert main(["bundle", str(sql), "--record", last, "--out", str(tmp_path / "b.json")]) == 0


def test_view_show_and_verify(pair, capsys):
    source, sql, first, *_ = pair
    for command in (["ledger", "view", "--json"], ["ledger", "show"], ["verify", "--store"]):
        outputs = []
        for path in (source, sql):
            argv = [*command, str(path)] + ([first] if command[-1] == "show" else [])
            code = main(argv)
            outputs.append((code, capsys.readouterr().out.replace(str(path), "L")))
        assert outputs[0] == outputs[1], command


def test_a_bad_entry_holds_its_position_and_is_never_a_capsule(tmp_path, caplog):
    with SqlLedger.open(tmp_path / "sql") as sql:
        sql.append(Record("11" * 32, b"not json", b"", record_class=ENTRY))
        sql.append(Record("22" * 32, json.dumps({"capsule_id": "33" * 32}).encode(), b"", record_class=ENTRY))
        stamp = {"capsule_id": "44" * 32, "kind": ledger.CHECKPOINT_STAMP_KIND}
        sql.append(Record("44" * 32, json.dumps(stamp).encode(), b"", record_class=ENTRY))
    path = tmp_path / "sql"
    entries = ledger.read_positioned_entries(path)
    assert [e["kind"] for e in entries] == [ledger.UNREADABLE_ENTRY_KIND] * 3
    assert ledger.read_ledger(path) == []
    assert witness.checkpoint_witness_states(str(path)) == []
    assert "position 2" in caplog.text


def test_export_refuses_what_is_not_one_json_line(tmp_path, capsysbinary):
    path = tmp_path / "sql"
    with SqlLedger.open(path) as sql:
        sql.append(Record("11" * 32, b'{"a":1}', b"", record_class=ENTRY))
        sql.append(Record("22" * 32, b"\xff\n", b"", record_class=ENTRY))
    out = tmp_path / "out.jsonl"
    assert main(["ledger", "export", "--jsonl", str(path), "-o", str(out)]) == 1
    assert b"position 2" in capsysbinary.readouterr().err
    assert not out.exists() and sorted(p.name for p in tmp_path.iterdir()) == ["sql"]
    assert main(["ledger", "export", "--raw", str(path), "-o", str(out)]) == 0
    assert out.read_bytes() == b'{"a":1}\n\xff\n\n'


def test_the_aac_loader_refuses_by_position_and_goes_on(pair, tmp_path):
    _, sql, *_ = pair
    stamp = next(e for e in ledger.read_ledger_entries(sql) if e.get("kind") == ledger.CHECKPOINT_STAMP_KIND)
    forged_stamp = {**stamp, "capsule_id": "55" * 32}  # not its checkpoint's digest
    backfill = {"capsule_id": "66" * 32, "kind": ledger.WITNESS_BACKFILL_KIND,
                "checkpoint_entry_digest": stamp["capsule_id"],
                "witness": {"ts_url": "u", "entry_hash": "e", "receipt_b64": "r", "leaf_index": 0, "tree_size": 1}}
    with SqlLedger.open(sql) as opened:
        count = opened.count()
        for line in (forged_stamp, backfill):
            opened.append(_record(line))
        opened.append(Record("77" * 32, json.dumps({"capsule_id": "77" * 32}).encode(), b"", record_class=ENTRY))
    found = list(ledger_loader(str(sql)))
    assert [f["position"] for f in found] == list(range(1, count + 4))
    assert ["refusal" in f for f in found] == [False] * count + [True, True, False]
    assert found[0]["class"] == "capsule" and json.loads(found[0]["line"])["signature"]
    with pytest.raises(SqlLedgerError):
        list(ledger_loader(str(tmp_path / "nowhere")))
    (entry_point,) = [e for e in distribution("capsule-emit").entry_points if e.group == "agent_action_capsule.ledger_loaders"]
    assert entry_point.load() is ledger_loader


def test_export_refuses_nan(tmp_path, capsys):
    path = tmp_path / "sql"
    with SqlLedger.open(path) as sql:
        sql.append(Record("33" * 32, b"[NaN]", b"", record_class=ENTRY))
    assert main(["ledger", "export", "--jsonl", str(path), "-o", str(tmp_path / "o")]) == 1
    assert "position 1" in capsys.readouterr().err


def test_a_stamp_with_retyped_members_is_not_bookkeeping(pair):
    _, sql, *_ = pair
    stamp = next(e for e in ledger.read_ledger_entries(sql) if e.get("kind") == ledger.CHECKPOINT_STAMP_KIND)
    retyped = {**stamp, "checkpoint": {**stamp["checkpoint"], "mmr_size": str(stamp["checkpoint"]["mmr_size"])}}
    assert sql_ledger._is_bookkeeping(_record(stamp))
    assert not sql_ledger._is_bookkeeping(_record(retyped))
    extra = [{**stamp["checkpoint"]["witnesses"][0], "more": "x"}]
    padded = {**stamp, "checkpoint": {**stamp["checkpoint"], "witnesses": extra}}
    assert not sql_ledger._is_bookkeeping(_record(padded))
    text = _record(stamp).capsule
    repeated = text.replace(b'"ts_url":', b'"ts_url":"x","ts_url":', 1)
    assert repeated != text
    assert not sql_ledger._is_bookkeeping(Record(stamp["capsule_id"], repeated, b"", record_class=ENTRY))


def test_the_loader_goes_on_past_a_missing_record(pair):
    _, sql, first, *_ = pair
    count = len(ledger.read_ledger_entries(sql))
    with sqlite3.connect(sql / "ledger.db") as db:
        db.execute("DELETE FROM capsule_store_capsules WHERE capsule_id = ?", (first,))
    found = list(ledger_loader(str(sql)))
    assert len(found) == count and [f["position"] for f in found if "refusal" in f] == [1]


def test_holds_read_the_default_sql_ledger(pair, tmp_path, monkeypatch):
    _, sql, first, *_ = pair
    sql.rename(tmp_path / "capsule-ledger")
    monkeypatch.chdir(tmp_path)
    assert HoldEngine().hold_status(first)[0] is HoldStatus.ACTIVE


@pytest.mark.parametrize("url", [
    "MYSQL://u:hunter2@h/db#o",
    "  mysql://u:hunter2@h/db#o",
    "mysql://u:pa#hunter2@h/db#o",
    "postgres://u:pa#hunter2@h/db#o",
    "postgresql://u:hunter2@127.0.0.1:1/db#o",
])
def test_a_mistyped_url_is_not_echoed(url, capsys):
    assert main(["verify", "--store", url]) == 1
    assert "hunter2" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("how", ["environment", "url"])
def test_refused_writes_echo_no_url(tmp_path, monkeypatch, how):
    path = tmp_path / "sql"
    with SqlLedger.open(path):
        pass
    monkeypatch.chdir(tmp_path)
    url = "mysql://user:hunter2@127.0.0.1:1/db#orders"
    with pytest.raises(LedgerLayoutError) as refused:
        if how == "environment":
            monkeypatch.setenv("CAPSULE_LEDGER", url)
            _seal(None, 1)
        else:
            _seal(url, 1)
    assert "hunter2" not in str(refused.value)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["sql"]
    assert ledger.read_ledger_entries(path) == []


@pytest.mark.parametrize(
    ("variable", "scheme"),
    [("CAPSULE_STORAGE_TEST_MYSQL", "mysql://root"), ("CAPSULE_STORAGE_TEST_POSTGRES", "postgres://postgres")],
)
def test_a_server_ledger_reads_as_the_ledger_store_does(pair, tmp_path, variable, scheme):
    if not os.environ.get(variable):
        pytest.skip(f"set {variable}")
    source, _, first, *_ = pair
    name = f"t{uuid.uuid4().hex}"
    url = f"{scheme}@{os.environ[variable]}/capsule_storage_test"
    with SqlLedger.open(url, name) as sql:
        for line in ledger.read_ledger_entries(source):
            sql.append(_record(line))
    locator = f"{url}#{name}"
    assert ledger.read_positioned_entries(locator) == ledger.read_positioned_entries(source)
    bundles = []
    for n, path in enumerate((source, locator)):
        out = tmp_path / f"server-bundle-{n}.json"
        assert main(["bundle", str(path), "--record", first, "--out", str(out)]) == 0
        bundles.append(out.read_bytes())
    assert bundles[0] == bundles[1]


def test_an_unreachable_url_is_not_echoed(capsys, tmp_path):
    url = "mysql://user:hunter2@127.0.0.1:1/db#orders"
    assert main(["bundle", url, "--all", "--out", str(tmp_path / "b.json")]) == 1
    assert "hunter2" not in "".join(capsys.readouterr())

def _bad_entries(sql: Path) -> None:
    stamp = next(e for e in ledger.read_ledger_entries(sql) if e.get("kind") == ledger.CHECKPOINT_STAMP_KIND)
    listed = {**stamp["checkpoint"], "witnesses": [{**stamp["checkpoint"]["witnesses"][0], "ts_url": []}]}
    with SqlLedger.open(sql) as opened:
        opened.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))
        forged = {**stamp, "checkpoint": listed, "capsule_id": CheckpointRecord.from_dict(listed).entry_digest()}
        forged.pop("checkpoint_cose")
        opened.append(_record(forged))


def test_bad_entries_stop_no_reader(pair, tmp_path):
    source, sql, first, *_ = pair
    _bad_entries(sql)
    assert witness.checkpoint_witness_states(str(sql)) == witness.checkpoint_witness_states(str(source))
    assert main(["bundle", str(sql), "--record", first, "--out", str(tmp_path / "b.json")]) == 0
    with ledger_io.open_ledger(sql) as store:
        assert first in [r.capsule_id for r in store.scan(ledger_io.ScanQuery())]
    with SqlLedger.open(sql) as opened:  # reads, but the scan index will not take it
        chained = json.dumps({"capsule_id": "99" * 32, "chain": "no"}).encode()
        opened.append(Record("99" * 32, chained, b"", record_class=ENTRY))
        opened.append(Record("aa" * 32, json.dumps({"capsule_id": "aa" * 32}).encode(), b"", record_class=ENTRY))
    with ledger_io.open_ledger(sql) as store:
        assert "aa" * 32 in [r.capsule_id for r in store.scan(ledger_io.ScanQuery())]


def test_the_loader_refuses_a_corrupt_stored_record_and_goes_on(pair):
    _, sql, first, *_ = pair
    count = len(ledger.read_ledger_entries(sql))
    with sqlite3.connect(sql / "ledger.db") as db:
        table = next(n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE name = 'capsule_store_capsules'"))
        db.execute(f"UPDATE {table} SET capsule_bytes = X'00' WHERE capsule_id = ?", (first,))
    found = list(ledger_loader(str(sql)))
    assert len(found) == count and [f["position"] for f in found if "refusal" in f] == [1]


def test_holds_read_and_write_a_sql_ledger(pair):
    _, sql, first, *_ = pair
    engine = HoldEngine(ledger_path=sql)
    assert engine.hold_status(first)[0] is HoldStatus.ACTIVE
    assert engine.release(first).outcome == "allow"
    assert engine.hold_status(first)[0] is HoldStatus.RELEASED


def test_no_output_shows_a_database_url(pair, monkeypatch, capsys, tmp_path):
    _, sql, first, *_ = pair
    url = "mysql://user:hunter2@host/db#orders"
    empty = "mysql://user:hunter2@host/db#empty"
    with SqlLedger.open(tmp_path / "empty"):
        pass
    real = sql_ledger_read.SqlLedger.open

    def opened(locator, name=None, **options):
        return real({"orders": sql, "empty": tmp_path / "empty"}[name], **options)

    monkeypatch.setattr(sql_ledger_read.SqlLedger, "open", opened)
    for target in (url, empty):
        for argv in (
            ["ledger", "view", target],
            ["ledger", "view", "--chains", target],
            ["ledger", "view", "--json", target],
            ["ledger", "show", target, "00" * 32],
            ["verify", "--store", target],
            ["status", "--offline", target],
            ["status", "--offline", "--json", target],
            ["disclose", target, "00" * 32, "--audience", "a", "--out", str(tmp_path / "d.json")],
        ):
            try:
                main(argv)
            except (SystemExit, OSError) as exc:
                assert "hunter2" not in str(exc), argv
            assert "hunter2" not in "".join(capsys.readouterr()), argv


def test_no_mcp_tool_shows_a_database_url(monkeypatch, tmp_path):
    pytest.importorskip("mcp")
    from capsule_emit import server

    with SqlLedger.open(tmp_path / "empty"):
        pass
    real = sql_ledger_read.SqlLedger.open
    monkeypatch.setattr(sql_ledger_read.SqlLedger, "open", lambda _, name=None, **kw: real(tmp_path / "empty", **kw))
    url = "mysql://user:hunter2@host/db#empty"
    for text in (server.capsule_ledger(ledger=url), server.capsule_verify("00" * 32, ledger=url)):
        assert "hunter2" not in str(text)


def test_a_refused_write_shows_no_part_of_a_url(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(LedgerLayoutError) as refused:
        _seal("mysql://u:pa#hunter2@h/db#o", 1)
    assert "hunter2" not in str(refused.value)


def test_an_open_error_names_no_part_of_a_url(capsys):
    assert main(["verify", "--store", "mysql://u:pa#hunter2"]) == 1
    assert "hunter2" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("layout", ["store", "sql"])
def test_only_a_capsule_is_counted_as_valid(pair, capsys, layout):
    source, sql, first, unsigned, _ = pair
    path = str(source if layout == "store" else sql)
    assert main(["verify", "--store", path]) == 0
    out = capsys.readouterr().out
    assert "checks_ok  [contemporaneous; provenance not declared]  unsigned_capsule, not verified evidence" in out
    assert "1 record(s) not held as capsule, none verified evidence (1 unsigned_capsule)" in out
    total = len(ledger.read_ledger(path))
    assert f"{total - 1}/{total - 1} VALID" in out
    for argv in (["ledger", "view", path], ["ledger", "view", "--chains", path]):
        assert main(argv) == 0
        out = capsys.readouterr().out
        assert f"({total} record(s) listed, {total - 1} held as capsule)" in out and out.count("unsigned_capsule, not verified evidence") == 1
    assert main(["ledger", "view", "--json", path]) == 0
    listed = {r.get("record", r)["capsule_id"]: r for r in json.loads(capsys.readouterr().out)}
    assert listed[unsigned]["not_verified_evidence"] == "unsigned_capsule"
    assert listed[unsigned]["record"] == next(r for r in ledger.read_ledger(path) if r["capsule_id"] == unsigned)
    assert "not_verified_evidence" not in listed[first]


def test_a_stored_class_and_a_failed_claim_are_held_apart(pair, capsys, tmp_path):
    source, *_ = pair
    lines = [e for e in ledger.read_ledger(source) if "signature" in e]
    as_entry = tmp_path / "as-entry"
    with SqlLedger.open(as_entry) as opened:
        record = _record(lines[0])  # verifies, but was stored as an entry
        opened.append(Record(record.capsule_id, record.capsule, b"", record_class=ENTRY))
        forged = {**lines[1], "signature": "00" * 8}
        opened.append(Record(forged["capsule_id"], json.dumps(forged).encode(), b"", record_class=ENTRY))
    assert main(["verify", "--store", str(as_entry)]) == 1
    out = capsys.readouterr().out
    assert "0/1 VALID  — 1 INVALID" in out and "(2 entry)" in out


def test_an_unreadable_entry_is_counted(pair, capsys):
    _, sql, *_ = pair
    with SqlLedger.open(sql) as opened:
        opened.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))
    for argv in (["verify", "--store", str(sql)], ["ledger", "view", str(sql)]):
        assert main(argv) == 0
        assert "(1 entry, 1 unsigned_capsule)" in capsys.readouterr().out
    assert main(["ledger", "view", "--chains", str(sql)]) == 0
    assert "(1 entry, 1 unsigned_capsule)" in capsys.readouterr().out
    assert main(["ledger", "view", "--json", str(sql)]) == 0
    held = [r for r in json.loads(capsys.readouterr().out) if "record_class" in r]
    assert [(r["record_class"], r["checks_ok"]) for r in held] == [("unsigned_capsule", True), ("entry", False)]


@pytest.mark.parametrize("layout", ["store", "sql"])
@pytest.mark.parametrize("state", ["empty", "unreadable", "unsigned", "mixed"])
@pytest.mark.parametrize("command", ["verify", "view", "chains", "json"])
def test_every_view_marks_and_counts_what_is_held_apart(tmp_path, capsys, command, state, layout):
    if layout == "store" and state == "unreadable":
        pytest.skip("a ledger store takes no line that is not a record")
    source = tmp_path / "capsule-ledger"
    if state == "mixed":
        _seal(source, 1)
    if state in ("unsigned", "mixed"):
        log(b"a note", ledger=source, operator="acme", developer="agent@v1")
    source.mkdir(exist_ok=True)
    path = source
    if layout == "sql":
        path = _copy(source, tmp_path / "sql")
        if state in ("unreadable", "mixed"):
            with SqlLedger.open(path) as opened:
                opened.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))
    held = {"empty": [], "unreadable": ["entry"], "unsigned": ["unsigned_capsule"], "mixed": ["unsigned_capsule"]}[state]
    if state == "mixed" and layout == "sql":
        held = ["unsigned_capsule", "entry"]
    argv = {
        "verify": ["verify", "--store", str(path)],
        "view": ["ledger", "view", str(path)],
        "chains": ["ledger", "view", "--chains", str(path)],
        "json": ["ledger", "view", "--json", str(path)],
    }[command]
    code = main(argv)
    out = capsys.readouterr().out
    assert code == (1 if command == "verify" and state in ("empty", "unreadable") else 0)
    if command == "json":
        assert [r["record_class"] for r in json.loads(out) if "record_class" in r] == held
        return
    if not held:
        assert "not held as capsule" not in out
        return
    parts = ", ".join(f"{held.count(c)} {c}" for c in sorted(set(held)))
    assert f"{len(held)} record(s) not held as capsule, none verified evidence ({parts})" in out
    if "unsigned_capsule" in held:
        assert "unsigned_capsule, not verified evidence" in out


def test_each_row_shows_its_own_result_when_an_id_repeats(tmp_path, capsys):
    path = tmp_path / "ledger.jsonl"
    record = seal(None, action="a", operator="acme", anchor=False, witness=False, ledger=tmp_path / "source").capsule
    unsigned = {k: v for k, v in record.items() if k not in ("signature", "key_id")}
    bad = {**record, "signature": "00" * (len(record["signature"]) // 2)}
    path.write_text(json.dumps(bad) + "\n" + json.dumps(unsigned) + "\n")
    assert main(["ledger", "view", str(path)]) == 0
    rows = [line for line in capsys.readouterr().out.splitlines() if "not verified evidence" in line and record["capsule_id"][:14] in line]
    assert ["✗" in rows[0], "checks_ok" in rows[1]] == [True, True]
    assert "entry, not verified evidence" in rows[0] and "unsigned_capsule, not verified evidence" in rows[1]
    assert main(["ledger", "view", "--chains", str(path)]) == 0
    node = [line for line in capsys.readouterr().out.splitlines() if line.startswith(record["capsule_id"][:12])]
    assert len(node) == 1 and "not verified evidence" in node[0]


def _held(found):
    return [(p.capsule_id, p.apart, p.record is None) for p in found]


def test_a_listing_describes_one_prefix_of_a_sql_ledger_written_meanwhile(tmp_path, monkeypatch):
    """capsule-emit#715: a record and then an unreadable position are appended
    after the listing's first read of the ledger; the answer is the ledger as
    that read saw it, not a mixture of two lengths."""
    from capsule_emit._record_class import listed

    source = tmp_path / "old" / "capsule-ledger"
    _seal(source, 1)
    log(b"a note", ledger=source, operator="acme", developer="agent@v1")
    path = _copy(source, tmp_path / "sql")
    before = _held(listed(path))
    assert [a for _, a, _ in before] == [None, "unsigned_capsule"]
    _seal(source, 2)
    later = _record(ledger.read_ledger_entries(source)[-1])

    opened, real = [], sql_ledger_read.open_for_read

    @contextlib.contextmanager
    def writing_after_the_first_read(locator, **options):
        opened.append(locator)
        with real(locator, **options) as reader:
            yield reader
        if len(opened) == 1:
            with SqlLedger.open(path) as sql:
                sql.append(later)
                sql.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))

    monkeypatch.setattr(sql_ledger_read, "open_for_read", writing_after_the_first_read)
    assert _held(listed(path)) == before
    assert len(opened) == 1  # the entries and their stored classes come from one scan
    monkeypatch.undo()
    assert [a for _, a, _ in _held(listed(path))] == [None, "unsigned_capsule", None, "entry"]


def test_a_listing_describes_one_prefix_of_a_file_ledger_written_meanwhile(tmp_path, monkeypatch):
    from capsule_emit._record_class import listed

    source = tmp_path / "old" / "capsule-ledger"
    _seal(source, 1)
    _seal(source, 2)
    first, second = ledger.read_ledger_entries(source)
    path = tmp_path / "flat.jsonl"
    path.write_text(json.dumps(first) + "\n", encoding="utf-8")
    before = _held(listed(path))
    assert [a for _, a, _ in before] == [None]

    real, calls = ledger.read_ledger_entries, []

    def writing_after_the_first_read(locator, **options):
        entries = real(locator)
        calls.append(locator)
        if len(calls) == 1:
            marker = {"capsule_id": "88" * 32, "kind": ledger.UNREADABLE_ENTRY_KIND}
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(second) + "\n" + json.dumps(marker) + "\n")
        return entries

    monkeypatch.setattr(ledger, "read_ledger_entries", writing_after_the_first_read)
    assert _held(listed(path)) == before
    monkeypatch.undo()
    assert [a for _, a, _ in _held(listed(path))] == [None, None, "entry"]
