# SPDX-License-Identifier: Apache-2.0
"""Acceptance tests for `status` ("status's fetch-fold"):

Net-new ``status`` verb: ladder position (self-attested/witnessed grade,
item 11), checkpoint/stamp lag (records awaiting checkpoint, checkpoints
awaiting a witness stamp), and a read-only witness re-check of the latest
checkpoint's receipt(s) unless ``--offline``.

Covers:
- (a) no ledger / empty ledger reports honestly, doesn't crash
- (b) capsules sealed below cadence: all of them are "awaiting checkpoint",
  zero checkpoints exist
- (c) a self-attested checkpoint (every witness endpoint dead) grades
  self-attested and counts as "awaiting stamp"
- (d) a witnessed checkpoint grades witnessed, is not "awaiting stamp", and
  its receipt is (unless --offline) independently re-checked over the
  network -- a read-only GET, never a re-registration
- (e) ``--offline`` skips the network re-check entirely
- (f) records sealed after the latest checkpoint (including the
  checkpoint's own stamp entry) count as "awaiting checkpoint"
- (g) CLI wiring: ``capsule-emit status`` renders text; ``--json`` renders
  the same data as parseable JSON
- (h) mutation-proof: self-attested vs witnessed fixtures produce different
  rendered output (exact golden renders per state are in test_status_render.py) -- a status that ignored ``grade()`` and always reported
  one value would fail this
"""
from __future__ import annotations

import http.server
import io
import json
import threading
import time

import pytest
from _stub_receipt import (
    TEST_TS_PUBLIC_KEY_PEM,
    build_stub_receipt_b64,
    checkpoint_dict_from_cose,
    checkpoint_entry_hash,
)

from capsule_emit import cli, ledger, log, push, seal, status, witness
from capsule_emit._record_class import listed
from capsule_emit.artifact.record import ENTRY, Record
from capsule_emit.builder import build_capsule
from capsule_emit.signing import LocalKeypairSigner
from capsule_emit.sql_ledger import SqlLedger

# ---------------------------------------------------------------------------
# Hermetic stub Transparency Service -- same shape as
# tests/test_witness_stamp_persistence.py's, duplicated here so this file has
# no cross-file fixture dependency.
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

    def do_GET(self):
        self.send_response(404)
        self.end_headers()


def _start_stub_ts():
    received: list[dict] = []
    handler_cls = type(
        "_BoundStubWitnessTSHandler", (_StubWitnessTSHandler,), {"received": received}
    )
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


@pytest.fixture
def dead_ts():
    """A URL nothing is listening on -- every registration attempt fails."""
    return "http://127.0.0.1:1"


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


def _has_stamp(ledger_path):
    return any(
        e.get("kind") == ledger.CHECKPOINT_STAMP_KIND
        for e in ledger.read_ledger_entries(ledger_path)
    )


# ---------------------------------------------------------------------------
# (a) no ledger / empty ledger
# ---------------------------------------------------------------------------


def test_status_on_missing_ledger_reports_honestly(tmp_path):
    result = status.compute_status(str(tmp_path / "nope.jsonl"), offline=True)
    assert result["capsule_count"] == 0
    assert result["checkpoint_count"] == 0
    assert result["records_awaiting_checkpoint"] == 0
    assert result["checkpoints_awaiting_stamp"] == 0
    assert result["latest_checkpoint"] is None


# ---------------------------------------------------------------------------
# (b) below cadence: no checkpoint yet
# ---------------------------------------------------------------------------


def test_status_below_cadence_all_records_awaiting_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(3):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=ledger_path, witness=False)

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["capsule_count"] == 3
    assert result["checkpoint_count"] == 0
    assert result["records_awaiting_checkpoint"] == 3
    assert result["checkpoints_awaiting_stamp"] == 0
    assert result["latest_checkpoint"] is None


# ---------------------------------------------------------------------------
# (c) self-attested checkpoint (dead witness)
# ---------------------------------------------------------------------------


def test_status_self_attested_checkpoint_is_awaiting_stamp(tmp_path, dead_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    monkeypatch.setenv("CAPSULE_EMIT_ATEXIT_WITNESS_TIMEOUT", "2.0")
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=ledger_path, witness_url=dead_ts)

    assert _wait_for(lambda: _has_stamp(ledger_path), timeout=10.0)

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["checkpoint_count"] == 1
    assert result["checkpoints_awaiting_stamp"] == 1
    cp = result["latest_checkpoint"]
    assert cp["grade"] == "self-attested"
    assert cp["witnesses"] == []
    # The checkpoint's own stamp entry is itself uncovered until the *next*
    # checkpoint -- one record (the stamp) is genuinely awaiting.
    assert result["records_awaiting_checkpoint"] == 0  # the stamp isn't a "capsule" record


# ---------------------------------------------------------------------------
# (d) witnessed checkpoint: grade flips, not awaiting stamp, receipt re-checked
# ---------------------------------------------------------------------------


def test_status_witnessed_checkpoint_grades_witnessed_and_rechecks_online(
    tmp_path, stub_ts, monkeypatch
):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=ledger_path, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1)
    assert _wait_for(lambda: _has_stamp(ledger_path))

    result = status.compute_status(str(ledger_path), offline=False)
    assert result["latest_checkpoint"]["grade"] == "self-attested"  # no key supplied
    assert result["latest_checkpoint"]["grade_keys"] == "none supplied"
    result = status.compute_status(
        str(ledger_path), offline=False, trust_anchor={ts_url: TEST_TS_PUBLIC_KEY_PEM}
    )
    cp = result["latest_checkpoint"]
    assert cp["grade"] == "witnessed"
    assert cp["grade_keys"] == "trust anchor"
    assert result["checkpoints_awaiting_stamp"] == 0
    assert len(cp["witnesses"]) == 1
    assert cp["witnesses"][0]["ts_url"] == ts_url
    # The stub's receipt is not a real COSE receipt, so the independent
    # re-check must come back negative rather than crash -- proving the
    # network call genuinely ran and was actually checked, not rubber-stamped.
    assert cp["witnesses"][0]["confirmed"] is False


# ---------------------------------------------------------------------------
# (e) --offline skips the network re-check entirely
# ---------------------------------------------------------------------------


def test_status_offline_skips_network_recheck(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=ledger_path, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1)
    assert _wait_for(lambda: _has_stamp(ledger_path))

    called = []

    def _boom(*a, **k):
        called.append(True)
        raise AssertionError("verify_receipt_offline must not be called with offline=True")

    monkeypatch.setattr("capsule_emit.checkpoint.verify_receipt_offline", _boom)

    result = status.compute_status(str(ledger_path), offline=True)
    assert not called
    cp = result["latest_checkpoint"]
    assert cp["witnesses"][0]["confirmed"] is None

    out = io.StringIO()
    status.render_status(result, out=out)
    rendered = out.getvalue()
    assert "not re-checked (--offline)" in rendered


# ---------------------------------------------------------------------------
# (f) records sealed after the latest checkpoint count as awaiting
# ---------------------------------------------------------------------------


def test_status_counts_records_sealed_after_the_checkpoint(tmp_path, stub_ts, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    ts_url, received = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=ledger_path, witness_url=ts_url)

    assert _wait_for(lambda: len(received) >= 1)
    assert _wait_for(lambda: _has_stamp(ledger_path))

    # One more capsule, below cadence again -- must not trigger a second
    # checkpoint, so it's genuinely awaiting.
    seal(None, action="action-2", operator="acme", anchor=False,
         ledger=ledger_path, witness=False)

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["checkpoint_count"] == 1
    assert result["capsule_count"] == 3
    assert result["records_awaiting_checkpoint"] == 1


# ---------------------------------------------------------------------------
# (g) CLI wiring
# ---------------------------------------------------------------------------


def test_cli_status_renders_text(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger_path = tmp_path / "ledger.jsonl"
    seal(None, action="action-0", operator="acme", anchor=False,
         ledger=ledger_path, witness=False)

    rc = cli.main(["status", str(ledger_path), "--offline"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "receipts sealed               1" in out
    assert "awaiting witness              1" in out  # no checkpoint yet
    assert "checkpoint" not in out


def test_cli_status_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ledger_path = tmp_path / "ledger.jsonl"
    seal(None, action="action-0", operator="acme", anchor=False,
         ledger=ledger_path, witness=False)

    rc = cli.main(["status", str(ledger_path), "--offline", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["capsule_count"] == 1
    assert parsed["checkpoint_count"] == 0


def test_cli_status_missing_ledger_reports_empty_not_found(tmp_path, capsys):
    rc = cli.main(["status", str(tmp_path / "nope.jsonl"), "--offline"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "empty or not found" in out


# ---------------------------------------------------------------------------
# (h) mutation-proof: self-attested vs witnessed render differently
# ---------------------------------------------------------------------------


def test_status_text_differs_between_self_attested_and_witnessed(
    tmp_path, dead_ts, stub_ts, monkeypatch
):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    monkeypatch.setenv("CAPSULE_EMIT_ATEXIT_WITNESS_TIMEOUT", "2.0")

    self_attested_ledger = tmp_path / "self_attested.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=self_attested_ledger, witness_url=dead_ts)
    assert _wait_for(lambda: _has_stamp(self_attested_ledger), timeout=10.0)

    witness._counts.clear()
    witness._armed_at.clear()
    witness._states.clear()
    witness._dispatch_locks.clear()

    ts_url, received = stub_ts
    witnessed_ledger = tmp_path / "witnessed.jsonl"
    for i in range(2):
        seal(None, action=f"action-{i}", operator="acme", anchor=False,
             ledger=witnessed_ledger, witness_url=ts_url)
    assert _wait_for(lambda: len(received) >= 1)
    assert _wait_for(lambda: _has_stamp(witnessed_ledger))

    self_attested_result = status.compute_status(str(self_attested_ledger), offline=True)
    witnessed_result = status.compute_status(
        str(witnessed_ledger), offline=True, trust_anchor={ts_url: TEST_TS_PUBLIC_KEY_PEM}
    )

    out_a = io.StringIO()
    status.render_status(self_attested_result, out=out_a)
    out_b = io.StringIO()
    status.render_status(witnessed_result, out=out_b)

    # Precise, not just "the strings differ somewhere" -- pins the witnessed
    # line itself, so a mutant that always reports one grade regardless of
    # input (independent of whether a witnesses section is rendered at all)
    # is caught here even if it happens to leave other lines unchanged.
    assert "witnessed                     none confirmed" in out_a.getvalue()
    assert "awaiting witness              2" in out_a.getvalue()
    assert "witnessed                     2" in out_b.getvalue()
    assert "awaiting witness              0" in out_b.getvalue()
    assert out_a.getvalue() != out_b.getvalue()


# ---------------------------------------------------------------------------
# (i) witness identity render — host/kid/operator from the witness's own
#     did.json, never our own brand
# ---------------------------------------------------------------------------


class _DidDocHandler(_StubWitnessTSHandler):
    """The same stub Transparency Service (``POST /checkpoints``) PLUS a
    ``/.well-known/did.json`` GET -- so a full ``seal()`` -> witness ->
    identity-fetch round trip can run against one hermetic server."""

    doc: dict = {}

    def do_GET(self):
        if self.path == "/.well-known/did.json":
            payload = json.dumps(self.doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            super().do_GET()


def _start_did_doc_server(doc: dict):
    handler_cls = type(
        "_BoundDidDocHandler", (_DidDocHandler,), {"doc": doc, "received": []}
    )
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}", srv.shutdown


def test_fetch_witness_identity_parses_kid_tail_and_self_declared_operator():
    base_url, stop = _start_did_doc_server({
        "id": "did:web:example.org",
        "verificationMethod": [{"id": "did:web:example.org#39bb654c9dc0afe1"}],
        "operator": "Example Corp",
    })
    try:
        identity = status._fetch_witness_identity(base_url)
    finally:
        stop()
    assert identity == {"kid_tail": "…9dc0afe1", "operator": "Example Corp"}


def test_fetch_witness_identity_degrades_to_unknown_without_fabricating_our_brand():
    """No did.json (a witness that hasn't shipped this endpoint, or is simply
    down) must degrade to "unknown" -- never fall back to naming us."""
    base_url, stop = _start_did_doc_server({})  # 404s -- doc unused for this path
    try:
        identity = status._fetch_witness_identity(f"{base_url}/nonexistent-base")
    finally:
        stop()
    assert identity == {"kid_tail": None, "operator": "unknown"}


def test_fetch_witness_identity_degrades_to_unknown_when_operator_absent():
    base_url, stop = _start_did_doc_server({
        "id": "did:web:example.org",
        "verificationMethod": [{"id": "did:web:example.org#39bb654c9dc0afe1"}],
    })
    try:
        identity = status._fetch_witness_identity(base_url)
    finally:
        stop()
    assert identity == {"kid_tail": "…9dc0afe1", "operator": "unknown"}


def test_fetch_witness_identity_unreachable_host_degrades_to_unknown(dead_ts):
    identity = status._fetch_witness_identity(dead_ts)
    assert identity == {"kid_tail": None, "operator": "unknown"}


def test_render_status_shows_witness_host_and_operator_never_our_brand(
    tmp_path, monkeypatch
):
    """End-to-end: render_status's witness line must name the host it
    actually talked to and that host's self-declared operator (or
    "unknown") -- never a hard-coded "Agent Action Capsule"/agentactioncapsule
    brand string, since a self-hosted witness is not us."""
    did_url, stop = _start_did_doc_server({
        "id": "did:web:example.org",
        "verificationMethod": [{"id": "did:web:example.org#39bb654c9dc0afe1"}],
        "operator": "Example Corp",
    })
    monkeypatch.setenv("CAPSULE_WITNESS_URL", did_url)
    try:
        monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
        ledger_path = tmp_path / "ledger.jsonl"
        for i in range(2):
            seal(None, action=f"action-{i}", operator="acme", anchor=False,
                 ledger=ledger_path, witness_url=did_url)
        assert _wait_for(lambda: _has_stamp(ledger_path))

        # ts_url pinned to the one witness actually used, so the (unrelated)
        # "witness backlog" section -- which reports lag for CONFIGURED
        # witnesses, not the one(s) a checkpoint actually reached -- doesn't
        # print the real default witness's host into this assertion's way.
        result = status.compute_status(str(ledger_path), offline=False, ts_url=did_url)
        cp = result["latest_checkpoint"]
        assert cp["witnesses"][0]["host"] == did_url.split("//", 1)[1]
        assert cp["witnesses"][0]["kid_tail"] == "…9dc0afe1"
        assert cp["witnesses"][0]["operator"] == "Example Corp"

        out = io.StringIO()
        status.render_status(result, out=out)
        rendered = out.getvalue()
        assert f"witness: {did_url.split('//', 1)[1]}" in rendered
        assert "key …9dc0afe1" in rendered
        assert "operated by: Example Corp" in rendered
        assert "agentactioncapsule" not in rendered.lower()
        assert "agent action capsule" not in rendered.lower()
    finally:
        stop()


# ---------------------------------------------------------------------------
# (i) only records held as capsule are receipts (#716)
# ---------------------------------------------------------------------------


def _unsigned(action: str) -> dict:
    return build_capsule(action_id=action, operator="acme", developer="agent@v1")


def _append_line(ledger_path, entry: dict) -> None:
    with open(ledger_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _summary_line(path, capsys) -> str:
    assert cli.main(["ledger", "view", str(path)]) == 0
    (line,) = [x for x in capsys.readouterr().out.splitlines() if "not held as capsule" in x]
    return line


def test_status_counts_only_capsules_as_receipts(tmp_path, stub_ts, capsys, monkeypatch):
    """Signed capsules, unsigned records, log() entries, bookkeeping and a
    padding leaf, with records held apart on both sides of a checkpoint."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "100")
    ts_url, _ = stub_ts
    ledger_path = tmp_path / "ledger.jsonl"

    def _seal(action):
        seal(None, action=action, operator="acme", anchor=False, ledger=ledger_path, witness=False)

    _seal("action-0")
    log("before", ledger=ledger_path, witness=False)
    # Content changed under its signed id: held as ``entry``.
    _seal("tampered")
    lines = ledger_path.read_text().splitlines()
    lines[-1] = json.dumps({**json.loads(lines[-1]), "operator": "someone else"})
    ledger_path.write_text("\n".join(lines) + "\n")
    _append_line(ledger_path, _unsigned("unsigned-before"))
    assert push(ledger_path, ts_url=ts_url, witness=True) is not None
    _seal("action-1")
    log("after", ledger=ledger_path, witness=False)
    _append_line(ledger_path, {"capsule_id": "0" * 64, "record_type": "padding"})

    result = status.compute_status(str(ledger_path), offline=True)
    assert result["checkpoint_count"] == 1
    assert result["capsule_count"] == 2
    assert result["records_awaiting_checkpoint"] == 1
    assert cli.main(["status", str(ledger_path), "--offline", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["held_apart"] == {"entry": 1, "unsigned_capsule": 3}
    assert sum(result["capsule_count_by_mode"].values()) == 2
    assert sum(g["count"] for g in result["capsule_count_by_provenance"]) == 2

    assert cli.main(["status", str(ledger_path), "--offline"]) == 0
    out = capsys.readouterr().out
    assert "receipts sealed               2\n" in out
    assert f"  {_summary_line(ledger_path, capsys)}\n" in out

    # Graded witnessed, only the capsules under the checkpoint are witnessed.
    result["latest_checkpoint"]["grade"] = "witnessed"
    text = io.StringIO()
    status.render_status(result, out=text)
    assert "witnessed                     1\n" in text.getvalue()
    assert "awaiting witness              1\n" in text.getvalue()


def test_status_with_only_held_apart_records_is_not_empty(tmp_path, capsys):
    ledger_path = tmp_path / "ledger.jsonl"
    log("only", ledger=ledger_path, witness=False)

    assert cli.main(["status", str(ledger_path), "--offline"]) == 0
    out = capsys.readouterr().out
    assert "empty or not found" not in out
    assert "receipts sealed               0\n" in out
    assert "1 record(s) not held as capsule, none verified evidence (1 " in out


def test_status_json_held_apart_is_empty_when_every_record_is_a_capsule(tmp_path, capsys):
    ledger_path = tmp_path / "ledger.jsonl"
    seal(None, action="action-0", operator="acme", anchor=False, ledger=ledger_path, witness=False)

    assert cli.main(["status", str(ledger_path), "--offline", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["held_apart"] == {}
    assert cli.main(["status", str(ledger_path), "--offline"]) == 0
    assert "not held as capsule" not in capsys.readouterr().out


def test_status_on_a_sql_ledger_holds_an_unreadable_entry_apart(tmp_path, capsys):
    path = tmp_path / "sql"
    with SqlLedger.open(path) as opened:
        opened.append(Record("88" * 32, b"not json", b"", record_class=ENTRY))

    assert cli.main(["status", str(path), "--offline"]) == 0
    out = capsys.readouterr().out
    assert "receipts sealed               0\n" in out
    assert "1 record(s) not held as capsule, none verified evidence (1 entry)" in out


def test_status_holds_a_record_with_a_malformed_id_apart(tmp_path, capsys):
    ledger_path = tmp_path / "ledger.jsonl"
    seal(None, action="action-0", operator="acme", anchor=False, ledger=ledger_path, witness=False)
    _append_line(ledger_path, {"capsule_id": []})

    assert cli.main(["status", str(ledger_path), "--offline", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["capsule_count"] == 1
    assert sum(result["held_apart"].values()) == 1


def test_listed_takes_public_keys_from_a_one_shot_iterator(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    signer = LocalKeypairSigner(tmp_path / "key.pem", algorithm="ML-DSA-65")
    ledger_path = tmp_path / "ledger"
    for n in range(2):
        seal({"n": n}, signer=signer, ledger=ledger_path, anchor=False, witness=False)

    found = listed(ledger_path, keys=iter([signer.public_key]))
    assert [(position.apart, position.ok) for position in found] == [(None, True), (None, True)]
