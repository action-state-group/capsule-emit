# SPDX-License-Identifier: Apache-2.0
"""Every ledger reader over a ``ledger.db`` directory (capsule-emit#635), each
through its public entry point and next to the same assertion over today's
default layout, a ledger store. The ``ledger.db`` is written from the store's
own lines (``fixtures/ledger_db/build.py``), so both hold the same ledger."""

from __future__ import annotations

import importlib.util
import json
from dataclasses import dataclass
from pathlib import Path

import pytest
from test_disclose import _start_stub_ts

from capsule_emit import ledger, ledger_db, ledger_io, log, push, seal, signing, witness
from capsule_emit.approval import list_pending
from capsule_emit.cli import main
from capsule_emit.disclose import disclose, verify_disclosure
from capsule_emit.holds import Action, HoldEngine, HoldStatus
from capsule_emit.otel import seal_otlp_file
from capsule_emit.record_proof import record_proof, verify_record_proof

_spec = importlib.util.spec_from_file_location(
    "ledger_db_build", Path(__file__).parent / "fixtures" / "ledger_db" / "build.py"
)
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
LAYOUTS = ("store", "db")


@pytest.fixture(autouse=True)
def _local_witness(monkeypatch):
    base_url, _received, stop = _start_stub_ts()
    monkeypatch.setenv("CAPSULE_WITNESS_URL", base_url)
    monkeypatch.delenv("CAPSULE_WITNESS", raising=False)
    monkeypatch.delenv("CAPSULE_LEDGER", raising=False)
    monkeypatch.delenv("CAPSULE_ENV", raising=False)

    def reset():
        for state in (witness._counts, witness._armed_at, witness._states, witness._dispatch_locks):
            state.clear()

    reset()
    yield
    reset()
    stop()


def _export(path: Path) -> Path:
    def span(span_id, name, method):
        return {
            "traceId": TRACE,
            "spanId": span_id,
            "name": name,
            "startTimeUnixNano": "1546300800000000000",
            "endTimeUnixNano": "1546300802000000000",
            "attributes": [{"key": "http.request.method", "value": {"stringValue": method}}],
            "status": {"code": 1},
        }

    path.write_text(
        json.dumps(
            {
                "resourceSpans": [
                    {
                        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "orders"}}]},
                        "scopeSpans": [{"spans": [span("00f067aa0ba902b7", "write_order", "POST")]}],
                    }
                ]
            }
        )
    )
    return path


def _hold(amount: int) -> Action:
    return Action(
        verb="transfer_funds", operator="acme", developer="agent@v1", action_class="money.transfer",
        amount_minor=amount, currency="EUR",
    )


def _seal(source: Path, n: int, **kwargs):
    return seal({"n": n}, action=f"act-{n}", operator="acme", developer="agent@v1", anchor=False, ledger=source, **kwargs)


@dataclass
class Ledgers:
    store: Path
    db: Path
    export: Path
    signed: str  # a record whose body is in the artifact store
    unsigned: str  # a log() entry, whose body is in emit_leaves
    blocked: str
    reserve: str

    def path(self, layout: str) -> Path:
        return self.store if layout == "store" else self.db


def _make(tmp_path: Path, *, full: bool) -> Ledgers:
    source = tmp_path / "today" / "capsule-ledger"
    first = _seal(source, 1)
    seal({"note": "café ☕"}, action="écrire", operator="acme", developer="agent@v1", anchor=False, ledger=source)
    entry = log(b"raw bytes", ledger=source, operator="acme", developer="agent@v1")
    _seal(source, 2)
    export = _export(tmp_path / "trace.json")
    blocked = reserve = ""
    if full:
        blocked = _seal(source, 3, verdict="blocked", effect={"type": "act-3", "status": "planned"}).capsule_id
        engine = HoldEngine(ledger_path=source, cap_minor={"money.transfer": 1_000})
        reserve = engine.evaluate_and_reserve(_hold(400)).capsule["capsule_id"]
        assert seal_otlp_file(export, operator="acme", developer="agent@v1", ledger=str(source)).sealed
    push(source)
    if full:
        disclose(source, first.capsule_id, audience="auditor", payloads="selected")
        _seal(source, 4)
        push(source)
        _seal(source, 5)  # past the last checkpoint
    db = build.build(source, tmp_path / "db" / "capsule-ledger")
    return Ledgers(source, db, export, first.capsule_id, entry.capsule_id, blocked, reserve)


@pytest.fixture
def ledgers(tmp_path) -> Ledgers:
    return _make(tmp_path, full=True)


@pytest.fixture
def records_only(tmp_path) -> Ledgers:
    """Records in both body places under one checkpoint, before any stamp."""
    return _make(tmp_path, full=False)


def _cli(capsys, *argv) -> tuple[int, str, str]:
    capsys.readouterr()
    code = main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _both(capsys, ledgers: Ledgers, argv) -> str:
    """The same verb over both layouts: same exit status and, with the ledger
    path masked, the same output."""
    results = []
    for layout in LAYOUTS:
        path = ledgers.path(layout)
        code, out, err = _cli(capsys, *argv(path))
        results.append((code, out.replace(str(path), "LEDGER"), err.replace(str(path), "LEDGER")))
    assert results[0] == results[1]
    code, out, _ = results[1]
    assert code == 0, results[1]
    return out


# -- the lines -------------------------------------------------------------------


def test_the_same_lines_in_the_same_order(ledgers):
    assert ledger.read_ledger_entries(ledgers.db) == ledger.read_ledger_entries(ledgers.store)
    assert [leaf.raw for leaf in ledger_db.read_leaves(ledgers.db)] == [
        build.line_bytes(e) for e in ledger.read_ledger_entries(ledgers.store)
    ]
    kinds = [e.get("kind") for e in ledger.read_positioned_entries(ledgers.db)]
    assert {"checkpoint_stamp", "disclosure_record", None} <= set(kinds)


def test_bodies_are_in_both_places(ledgers):
    import sqlite3

    conn = sqlite3.connect(ledgers.db / "ledger.db")
    try:
        in_store = {r[0] for r in conn.execute("SELECT capsule_id FROM capsule_store_capsules")}
        lines = conn.execute("SELECT COUNT(line) FROM emit_leaves").fetchone()[0]
    finally:
        conn.close()
    assert ledgers.signed in in_store and ledgers.unsigned not in in_store
    assert lines >= 5  # the log() entry, the hold, stamps and the disclosure


def test_a_directory_also_holding_an_old_store_is_read_from_ledger_db(ledgers):
    _seal(ledgers.store, 99)  # only the old store gets this one
    build_into = ledgers.store
    conn = build.create(build_into)
    try:
        build.append(conn, ledger.read_ledger_entries(ledgers.db)[0])
    finally:
        conn.close()
    assert (build_into / "manifest.json").is_file()
    assert [e["capsule_id"] for e in ledger.read_ledger_entries(build_into)] == [ledgers.signed]
    with ledger_io.open_ledger(build_into) as store:
        assert [r.capsule_id for r in store.scan()] == [ledgers.signed]


# -- CLI verbs -------------------------------------------------------------------


@pytest.mark.parametrize(
    "extra",
    [(), ("--chains",), ("--json",)],
)
def test_ledger_view(capsys, ledgers, extra):
    out = _both(capsys, ledgers, lambda path: ("ledger", "view", path, *extra))
    assert ledgers.unsigned[:12] in out


def test_ledger_show(capsys, ledgers):
    out = _both(capsys, ledgers, lambda path: ("ledger", "show", path, ledgers.unsigned))
    assert "@ leaf 3" in out


def test_verify_grades_signed_unsigned_and_invalid_as_today(capsys, tmp_path, ledgers):
    out = _both(capsys, ledgers, lambda path: ("verify", "--store", path))
    assert "INVALID" not in out
    # A line whose signature does not verify is kept and graded INVALID.
    bad = dict(_seal(tmp_path / "scratch" / "ledger", 50).capsule)
    bad["signature"] = bad["signature"][:-2] + ("00" if bad["signature"][-2:] != "00" else "01")
    ledger.append_to_ledger(bad, ledgers.store)
    conn = __import__("sqlite3").connect(ledgers.db / "ledger.db", isolation_level=None)
    try:
        build.append(conn, bad)
    finally:
        conn.close()
    results = []
    for layout in LAYOUTS:
        code, out, _ = _cli(capsys, "verify", "--store", ledgers.path(layout))
        results.append((code, out.replace(str(ledgers.path(layout)), "LEDGER")))
    assert results[0] == results[1]
    assert results[1][0] == 1 and results[1][1].count("INVALID  [") == 1


def test_status(capsys, ledgers):
    reports = []
    for layout in LAYOUTS:
        code, out, _ = _cli(capsys, "status", ledgers.path(layout), "--offline", "--json")
        assert code == 0
        report = json.loads(out)
        report.pop("path")
        reports.append(report)
    assert reports[0] == reports[1]
    assert reports[1]["checkpoint_count"] == 2 and reports[1]["records_awaiting_checkpoint"] == 1


def test_permalink(capsys, tmp_path, records_only):
    """``permalink`` takes no ledger: it links the bundle ``bundle`` writes."""
    urls = []
    for layout in LAYOUTS:
        out = tmp_path / f"{layout}.bundle.json"
        assert main(["bundle", str(records_only.path(layout)), "--all", "-o", str(out)]) == 0
        code, stdout, err = _cli(capsys, "permalink", "--bundle", out, "--base-url", "https://verify.example")
        assert code == 0, err
        urls.append(stdout)
    assert urls[0] == urls[1]


def test_evidence(capsys, ledgers):
    from capsule_emit.permalink import load_capsules

    # The verb's ledger name is the directory's; both fixtures use one name.
    assert load_capsules(ledger_path=str(ledgers.db)) == load_capsules(ledger_path=str(ledgers.store))
    _both(capsys, ledgers, lambda path: ("evidence", "--ledger", path, "--base-url", "https://verify.example"))


@pytest.mark.parametrize("layout", LAYOUTS)
def test_record_proof(ledgers, layout):
    for capsule_id in (ledgers.signed, ledgers.unsigned):
        proof = record_proof(ledgers.path(layout), capsule_id)
        ok, errors = verify_record_proof(proof)
        assert ok, errors


@pytest.mark.parametrize("layout", LAYOUTS)
def test_disclose_reads(monkeypatch, ledgers, layout):
    """Writing the disclosure record to a ledger.db waits for its writer
    (capsule-emit#636), so the write is stubbed here; everything read is real."""
    written = []
    monkeypatch.setattr(ledger_db, "refuse_write", lambda path: None)
    monkeypatch.setattr(ledger, "append_to_ledger", lambda record, path, **kw: written.append(record))
    disclosure = disclose(ledgers.path(layout), ledgers.signed, audience="auditor", payloads="selected")
    ok, errors = verify_disclosure(disclosure)
    assert ok, errors
    assert disclosure.record_ids == (ledgers.signed,)
    assert [r["disclosed_capsule_ids"] for r in written] == [[ledgers.signed]]


def test_witness_backlog_and_chain(ledgers):
    url = "https://witness.example"
    backlogs = [witness.checkpoint_witness_backlog(str(ledgers.path(layout)), [url]) for layout in LAYOUTS]
    assert [c.to_dict() for c in backlogs[0][url]] == [c.to_dict() for c in backlogs[1][url]]
    assert len(backlogs[1][url]) == 2
    from capsule_emit.chain_segment import chain_segment, verify_chain_segment

    segments = [chain_segment(ledger.read_positioned_entries(ledgers.path(layout)), last=2) for layout in LAYOUTS]
    assert segments[0] == segments[1]
    assert verify_chain_segment(segments[1]).ok


@pytest.mark.parametrize("layout", LAYOUTS)
def test_server_reads(ledgers, layout):
    pytest.importorskip("mcp")
    from capsule_emit import server

    path = str(ledgers.path(layout))
    assert server.capsule_verify(ledgers.signed, ledger=path) == f"ok=True capsule_id={ledgers.signed}"
    count = len(ledger.read_ledger(ledgers.store))
    assert f"— {count} capsule(s)" in server.capsule_ledger(ledger=path)


def test_server_reads_the_default_ledger(monkeypatch, ledgers):
    pytest.importorskip("mcp")
    from capsule_emit import server

    monkeypatch.chdir(ledgers.db.parent)
    assert server.capsule_verify(ledgers.signed, ledger=None).startswith("ok=True")


@pytest.mark.parametrize("layout", LAYOUTS)
def test_list_pending(ledgers, layout):
    assert [c["capsule_id"] for c in list_pending(ledgers.path(layout))] == [ledgers.blocked]


@pytest.mark.parametrize("layout", LAYOUTS)
def test_holds_exposure(monkeypatch, ledgers, layout):
    """The reserve itself is written by capsule-emit#636; the exposure it is
    decided on is read from the ledger."""
    engine = HoldEngine(ledger_path=ledgers.path(layout), cap_minor={"money.transfer": 1_000})
    monkeypatch.setattr(engine, "_append", lambda capsule: None)
    assert engine.hold_status(ledgers.reserve)[0] == HoldStatus.ACTIVE
    allowed = engine.evaluate_and_reserve(_hold(600))
    assert (allowed.outcome, allowed.aggregate_minor) == ("allow", 1_000)
    denied = engine.evaluate_and_reserve(_hold(601))
    assert (denied.outcome, denied.aggregate_minor) == ("deny", None)
    assert "aggregate 400 + requested 601" in denied.reason


@pytest.mark.parametrize("layout", LAYOUTS)
def test_otel_backfill_skips_what_the_ledger_holds(ledgers, layout):
    path = ledgers.path(layout)
    before = ledger.read_ledger_entries(path)
    report = seal_otlp_file(ledgers.export, operator="acme", developer="agent@v1", ledger=str(path))
    assert report.sealed == () and report.skipped_duplicate == 1
    assert ledger.read_ledger_entries(path) == before


def test_agentgateway_join(capsys, ledgers):
    from capsule_emit.adapters import agentgateway_join

    outputs = []
    for layout in LAYOUTS:
        capsys.readouterr()
        code = agentgateway_join.main(
            ["--ledger", str(ledgers.path(layout)), "--traces", str(ledgers.export), "--json"]
        )
        outputs.append((code, capsys.readouterr().out))
    assert outputs[0] == outputs[1]
    assert outputs[1][0] == 0
    report = json.loads(outputs[1][1])
    assert report["rows"], report


# -- bundle ----------------------------------------------------------------------


def _bundle(capsys, tmp_path, path, *scope):
    out = tmp_path / "bundle.json"
    out.unlink(missing_ok=True)
    code, stdout, err = _cli(capsys, "bundle", path, *scope, "-o", out)
    return code, stdout.replace(str(out), "OUT"), err, json.loads(out.read_text()) if out.exists() else None


@pytest.mark.parametrize("which", ["signed", "unsigned"])
def test_bundle_of_one_record_in_either_body_place(capsys, tmp_path, records_only, which):
    capsule_id = getattr(records_only, which)
    results = [_bundle(capsys, tmp_path, records_only.path(layout), "--record", capsule_id) for layout in LAYOUTS]
    assert results[0] == results[1]
    code, _, err, bundle = results[1]
    assert code == 0, err
    assert capsule_id in json.dumps(bundle["records"])


def test_bundle_of_a_range_over_both_body_places(capsys, tmp_path, records_only):
    scope = ("--since", "2000-01-01T00:00:00Z", "--interval-from", "1")
    results = [_bundle(capsys, tmp_path, records_only.path(layout), *scope) for layout in LAYOUTS]
    assert results[0] == results[1]
    code, stdout, err, bundle = results[1]
    assert code == 0, err
    assert len(bundle["records"]) == 4 and "4 record(s)" in stdout


def test_bundle_range_crossing_a_non_record_leaf_is_refused(capsys, tmp_path, ledgers):
    results = [
        _bundle(capsys, tmp_path, ledgers.path(layout), "--record", ledgers.signed, "--interval-from", "1")
        for layout in LAYOUTS
    ]
    assert results[0] == results[1]
    code, _, err, bundle = results[1]
    assert code == 1 and bundle is None and err.startswith("bundle: ")


def test_bundle_all_names_the_non_record_leaf(capsys, tmp_path, ledgers):
    results = [_bundle(capsys, tmp_path, ledgers.path(layout), "--all") for layout in LAYOUTS]
    assert results[0] == results[1]
    code, stdout, err, _ = results[1]
    assert code == 0, err
    assert "no range: seq" in stdout


def test_bundle_refuses_a_signing_key(capsys, tmp_path, ledgers):
    code, _, err, _ = _bundle(capsys, tmp_path, ledgers.db, "--all", "--signing-key", "k.pem")
    assert code == 1 and "a ledger.db carries its own COSE checkpoints" in err


# -- scan queries ----------------------------------------------------------------


def test_open_ledger_scan(ledgers):
    """``open_ledger`` has no CLI verb; its scan is the public entry."""
    results = []
    for layout in LAYOUTS:
        with ledger_io.open_ledger(ledgers.path(layout)) as store:
            results.append([(r.capsule_id, r.authenticity, r.consequential) for r in store.scan()])
            assert [r.capsule_id for r in store.scan(ledger_io.ScanQuery(counterparty="acme", limit=2))]
    assert results[0] == results[1]
    assert {a for _, a, _ in results[1]} == {"signed", "unsigned"}


def test_open_ledger_keeps_flags_and_correlation_fields(tmp_path, ledgers):
    entry = ledger.read_ledger_entries(ledgers.db)[0]
    root = tmp_path / "flags" / "capsule-ledger"
    conn = build.create(root)
    try:
        build.append(conn, entry, consequential=False)
    finally:
        conn.close()
    (root / "lookup_config.json").write_text(json.dumps({"correlation_fields": ["action_id"]}))
    with ledger_io.open_ledger(root) as store:
        assert [r.consequential for r in store.scan()] == [False]
        assert json.loads((store._root / "lookup_config.json").read_text())["correlation_fields"] == ["action_id"]


# -- one read transaction per answer ---------------------------------------------


def _quiet_cli(*argv):
    assert main([str(a) for a in argv]) == 0


def _record_proof_answer(ledgers):
    record_proof(ledgers.db, ledgers.signed)


def _join(ledgers):
    from capsule_emit.adapters import agentgateway_join

    assert agentgateway_join.main(["--ledger", str(ledgers.db), "--traces", str(ledgers.export)]) == 0


def _server(ledgers):
    pytest.importorskip("mcp")
    from capsule_emit import server

    server.capsule_verify(ledgers.signed, ledger=str(ledgers.db))


def _scan(ledgers):
    with ledger_io.open_ledger(ledgers.db) as store:
        list(store.scan())


def _disclose_answer(ledgers):
    disclose(ledgers.db, ledgers.signed, audience="auditor", payloads="selected")


def _reserve_answer(ledgers):
    HoldEngine(ledger_path=ledgers.db, cap_minor={"money.transfer": 1_000}).evaluate_and_reserve(_hold(1))


ANSWERS = {
    "view": lambda x: _quiet_cli("ledger", "view", x.db),
    "view chains": lambda x: _quiet_cli("ledger", "view", x.db, "--chains"),
    "show": lambda x: _quiet_cli("ledger", "show", x.db, x.signed),
    "verify": lambda x: _quiet_cli("verify", "--store", x.db),
    "status": lambda x: _quiet_cli("status", x.db, "--offline"),
    "evidence": lambda x: _quiet_cli("evidence", "--ledger", x.db, "--base-url", "https://verify.example"),
    "bundle": lambda x: _quiet_cli("bundle", x.db, "--record", x.signed, "-o", x.db.parent / "b.json"),
    "record proof": _record_proof_answer,
    "disclose": _disclose_answer,
    "witness backlog": lambda x: witness.checkpoint_witness_backlog(str(x.db), ["https://witness.example"]),
    "server": _server,
    "list pending": lambda x: list_pending(x.db),
    "hold status": lambda x: HoldEngine(ledger_path=x.db, cap_minor={}).hold_status(x.reserve),
    "hold reserve": _reserve_answer,
    "otel backfill": lambda x: seal_otlp_file(x.export, operator="acme", developer="agent@v1", ledger=str(x.db)),
    "agentgateway join": _join,
    "open_ledger": _scan,
}


@pytest.mark.parametrize("answer", ANSWERS)
def test_one_answer_reads_one_transaction(monkeypatch, ledgers, answer):
    # The two answers that end in a write: the write is out of scope here.
    monkeypatch.setattr(ledger_db, "refuse_write", lambda path: None)
    monkeypatch.setattr(ledger, "append_to_ledger", lambda record, path, **kw: None)
    monkeypatch.setattr(HoldEngine, "_append", lambda self, capsule: None)
    real, opened = ledger_db._read_transaction, []

    def counting(root):
        opened.append(root)
        return real(root)

    monkeypatch.setattr(ledger_db, "_read_transaction", counting)
    ANSWERS[answer](ledgers)
    assert len(opened) == 1


def test_cli_disclose_of_two_records_reads_one_moment(monkeypatch, capsys, ledgers):
    """A checkpoint committed between the two records' proofs is in neither."""
    from capsule_emit import record_proof as record_proof_module

    monkeypatch.setattr(ledger_db, "refuse_write", lambda path: None)
    monkeypatch.setattr(ledger, "append_to_ledger", lambda record, path, **kw: None)
    real, proofs = record_proof_module.record_proof, []
    stamp = [e for e in ledger.read_ledger_entries(ledgers.db) if e.get("kind") == "checkpoint_stamp"][0]
    later = dict(stamp, capsule_id="cd" * 32)

    def appending(path, capsule_id):
        proofs.append(real(path, capsule_id))
        if len(proofs) == 1:
            conn = __import__("sqlite3").connect(ledgers.db / "ledger.db", isolation_level=None)
            try:
                build.append(conn, later)
            finally:
                conn.close()
        return proofs[-1]

    monkeypatch.setattr(record_proof_module, "record_proof", appending)
    before = len(ledger_db.read_leaves(ledgers.db))
    selector = f"{ledgers.signed},{ledgers.unsigned}"
    code, _, err = _cli(
        capsys, "disclose", ledgers.db, selector, "--audience", "auditor", "--payloads", "selected"
    )
    assert code == 0, err
    assert len(ledger_db.read_leaves(ledgers.db)) == before + 1
    assert len(proofs) == 2 and proofs[0].checkpoint.to_dict() == proofs[1].checkpoint.to_dict()


# -- keys ------------------------------------------------------------------------


def test_reading_creates_no_key(ledgers, tmp_path):
    before = sorted(p.name for p in ledgers.db.parent.iterdir())
    list_pending(ledgers.db)
    record_proof(ledgers.db, ledgers.signed)
    assert sorted(p.name for p in ledgers.db.parent.iterdir()) == before
    assert signing  # keys live beside a ledger; reads never resolve one
