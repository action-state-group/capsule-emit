# SPDX-License-Identifier: Apache-2.0
"""Checkpoints and witness delivery on a SQL ledger (``docs/ledger.md``,
Checkpoints and witnesses), per binding."""
from __future__ import annotations

import http.server
import io
import json
import os
import threading
import time
import warnings
from dataclasses import replace
from pathlib import Path

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM, checkpoint_dict_from_cose
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_sql_ledger import place, run_together, stamps  # noqa: F401 -- fixture
from test_witness_bindings import (
    REKOR_TEST_PUBLIC_KEY_PEM,
    _CllHandler,
    _dir,
    _RekorHandler,
    _row,
    _ScrapiHandler,
    servers,  # noqa: F401 -- fixture
)

from capsule_emit import log, seal, sql_ledger_witness, witness
from capsule_emit import witness_bindings as wb
from capsule_emit.checkpoint import WitnessRecord
from capsule_emit.cli import main
from capsule_emit.ledger import WITNESS_BACKFILL_KIND, read_ledger_entries
from capsule_emit.sql_ledger import SqlLedger
from capsule_emit.sql_ledger_write import record_for
from capsule_emit.witness import WitnessRequiredError, WitnessUnsupportedError

BINDINGS = ("cll", "rekor", "scrapi")


class _Continuity(_CllHandler):
    """Refuses a checkpoint at or behind the one it last accepted."""

    accepted: list = []

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        body = checkpoint_dict_from_cose(raw)
        if self.accepted and body["mmr_size"] <= self.accepted[-1][0]:
            size, root = self.accepted[-1]
            out = json.dumps({"detail": {"error": "behind", "last_accepted_mmr_size": size, "last_accepted_root": root}})
            self.send_response(409)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out.encode())
            return
        self.accepted.append((body["mmr_size"], body["root"]))
        self.rfile = io.BytesIO(raw)
        super().do_POST()


class _Silent(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def do_POST(self):
        time.sleep(3)


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    for name in ("CAPSULE_WITNESS", "CAPSULE_WITNESS_URL", sql_ledger_witness.DIRECTORY_ENV):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    witness._dispatch_locks.clear()


@pytest.fixture
def at(place, monkeypatch):  # noqa: F811
    """The ledger's locator as the writers take it, signing with one key."""
    place.open().close()
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", place.key_path)
    place.writer = place.locator if place.name is None else f"{place.locator}#{place.name}"
    return place


@pytest.fixture
def start(servers, monkeypatch, tmp_path):  # noqa: F811
    """A witness of one binding, listed with its key in the directory."""

    def run(binding="cll", handler=None, trusted=True, **attrs):
        handler = handler or {"cll": _Continuity, "rekor": _RekorHandler, "scrapi": _ScrapiHandler}[binding]
        attrs.setdefault("accepted", [])
        attrs.setdefault("entries", [])
        url = servers(handler, **attrs)
        url = url if binding == "cll" else f"{binding}+{url}"
        assert wb.binding_of(url) == binding
        if trusted:
            pem = REKOR_TEST_PUBLIC_KEY_PEM if binding == "rekor" else TEST_TS_PUBLIC_KEY_PEM
            path = tmp_path / "witnesses.json"
            path.write_text(json.dumps(_dir(_row("w", url, pem))))
            monkeypatch.setenv(sql_ledger_witness.DIRECTORY_ENV, str(path))
        monkeypatch.setenv("CAPSULE_WITNESS_URL", url)
        return url

    return run


def _seal(at, n=0, **kwargs):
    return seal({"n": n}, action="a", operator="acme", developer="d@v1", anchor=False, ledger=at.writer, **kwargs)


def _settle():
    witness._join_pending_at_exit()


def _backfills(at):
    return [e for e in read_ledger_entries(at.writer) if e.get("kind") == WITNESS_BACKFILL_KIND]


def _stamped(at):
    with at.open() as ledger:
        return len(stamps(ledger))


@pytest.mark.parametrize("binding", BINDINGS)
def test_require_witness_returns_with_a_verified_receipt_stored(at, start, binding):
    url = start(binding)
    sealed = _seal(at, require_witness=True)
    assert sealed.witness_outcome == "witness_receipt_obtained"
    assert [b["witness"]["ts_url"] for b in _backfills(at)] == [url]
    assert log(b"x", ledger=at.writer, operator="acme", developer="d@v1", require_witness=True)
    assert len(_backfills(at)) == 2


@pytest.mark.parametrize("binding", BINDINGS)
def test_a_first_append_below_the_cadence_publishes_and_sends_nothing(at, start, binding):
    start(binding)
    assert _seal(at).witness_outcome == "checkpoint_queued"
    _settle()
    assert (_stamped(at), _backfills(at)) == (0, [])


def test_the_cadence_is_counted_from_the_ledger(at, start, monkeypatch):
    start()
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    for n in range(2):
        _seal(at, n)
        _settle()
    assert (_stamped(at), len(_backfills(at))) == (1, 1)


@pytest.mark.parametrize("binding", BINDINGS)
def test_two_deliverers(at, start, binding):
    start(binding)
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    run_together(*[lambda: witness.push(at.writer)] * 2)
    entries = _backfills(at)
    assert entries and len({e["capsule_id"] for e in entries}) == len(entries)


@pytest.mark.parametrize("binding", BINDINGS)
def test_killed_between_acceptance_and_backfill(at, start, monkeypatch, binding):
    start(binding)
    _seal(at, 0, witness=False)

    class Killed(BaseException):
        pass

    def kill(*_a):
        raise Killed

    with monkeypatch.context() as patched:
        patched.setattr(witness, "_backfill_entry", kill)
        with pytest.raises(Killed):
            witness.push(at.writer)
    assert _backfills(at) == []
    _seal(at, 1, witness=False)
    successor = witness.push(at.writer)
    assert successor.witnesses
    digests = [b["checkpoint_entry_digest"] for b in _backfills(at)]
    # A continuity witness never answers for the one it already holds.
    assert len(digests) == (1 if binding == "cll" else 2)
    assert replace(successor, witnesses=[]).entry_digest() in digests


@pytest.mark.parametrize("binding", BINDINGS)
def test_an_unreachable_witness_fails_within_the_deadline(at, start, monkeypatch, binding):
    start(binding, handler=_Silent)
    monkeypatch.setattr(sql_ledger_witness, "REQUIRE_DEADLINE_SECONDS", 0.5)
    began = time.monotonic()
    with warnings.catch_warnings(), pytest.raises(WitnessRequiredError):
        warnings.simplefilter("ignore")
        _seal(at, require_witness=True)
    assert time.monotonic() - began < 2.5
    assert _backfills(at) == []


@pytest.mark.parametrize("binding", BINDINGS)
def test_a_fabricated_backfill_neither_satisfies_nor_blocks(at, start, tmp_path, binding):
    url = start(binding)
    _seal(at, 0, witness=False)
    with at.open() as ledger:
        checkpoint = ledger.publish_checkpoint(at.signer, force=True)
        fake = WitnessRecord(ts_url=url, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
        ledger.append(record_for(witness._backfill_entry(checkpoint, fake)))
    assert witness.push(at.writer) is None  # nothing new, the backlog drains
    real = [b for b in _backfills(at) if b["witness"]["receipt_b64"] != "AAAA"]
    assert [b["checkpoint_entry_digest"] for b in real] == [checkpoint.entry_digest()]

    with at.open() as ledger:
        later = WitnessRecord(ts_url=url, entry_hash="1" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
        ledger.append(record_for(witness._backfill_entry(checkpoint, later)))
    # A fake before and one after the real receipt hide it from no reader.
    [state] = witness.checkpoint_witness_states(at.writer)
    assert state.effective_witnesses[url].receipt_b64 != "AAAA"
    out = str(tmp_path / "bundle.json")
    assert main(["bundle", at.writer, "--all", "-o", out]) == 0
    assert [w["receipt_b64"] != "AAAA" for w in json.loads(Path(out).read_text())["checkpoint"]["witnesses"]] == [True]


@pytest.mark.parametrize("binding", BINDINGS)
def test_the_public_retry_follows_the_same_rules(at, start, binding):
    url = start(binding)
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 1}
    assert witness.retry_pending_witness_stamps(at.writer, sign=at.signer.sign) == {url: 0}


def test_a_stub_retry_sends_nothing(at, start, monkeypatch):
    url = start(handler=_Silent)
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)
    monkeypatch.setattr(witness, "_register_with", lambda *a, **k: pytest.fail(f"sent to {url}"))
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    assert witness.retry_pending_witness_stamps(at.writer) == {}


def test_a_lone_fake_receipt_does_not_count_as_delivered(at, start):
    url = start()
    _seal(at, witness=False)
    with at.open() as ledger:
        checkpoint = ledger.publish_checkpoint(at.signer, force=True)
        fake = WitnessRecord(ts_url=url, entry_hash="0" * 64, receipt_b64="AAAA", leaf_index=0, tree_size=1)
        ledger.append(record_for(witness._backfill_entry(checkpoint, fake)))
    assert witness.checkpoint_witness_backlog(at.writer, [url])[url]


def test_a_failed_backfill_write_is_not_quoted(at, start, monkeypatch):
    start()
    _seal(at, witness=False)
    with at.open() as ledger:
        ledger.publish_checkpoint(at.signer, force=True)

    def refuse(*_a):
        raise OSError("mysql://u:hunter2@h/db")

    monkeypatch.setattr(SqlLedger, "append", refuse)
    with pytest.warns(RuntimeWarning, match="was not stored: OSError") as warned:
        witness.retry_pending_witness_stamps(at.writer)
    assert "hunter2" not in "".join(str(w.message) for w in warned)


def test_a_queued_call_still_reaches_its_witness(at, start, monkeypatch):
    start()
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    release, sent, real = threading.Event(), [], sql_ledger_witness.publish

    def publish(*args, **kwargs):
        release.wait(5)  # before its scan, so it covers both appends
        return real(*args, **kwargs)

    monkeypatch.setattr(sql_ledger_witness, "publish", publish)
    monkeypatch.setattr(sql_ledger_witness, "_trusted", lambda urls: ({}, list(urls)))
    monkeypatch.setattr(sql_ledger_witness, "_deliver", lambda _l, _p, urls, *a, **k: sent.append(urls))
    _seal(at, 0)
    _seal(at, 1, witness_url="http://127.0.0.1:1")
    release.set()
    _settle()
    assert ["http://127.0.0.1:1"] in sent


def test_an_append_during_delivery_is_checked_again(at, start, monkeypatch):
    start()
    release, calls = threading.Event(), []

    def publish(_locator, _signer, urls, **_k):
        calls.append(urls)
        release.wait(5)

    monkeypatch.setattr(sql_ledger_witness, "publish", publish)
    _seal(at, 0)
    _seal(at, 1, witness_url="http://127.0.0.1:1")
    release.set()
    _settle()
    assert len(calls) == 2 and calls[1] == ["http://127.0.0.1:1"]


def test_a_witness_without_a_trusted_key_is_sent_nothing(at, start):
    start(trusted=False, handler=_Silent)
    _seal(at, witness=False)
    with pytest.warns(RuntimeWarning, match=sql_ledger_witness.DIRECTORY_ENV):
        assert witness.push(at.writer) is not None
    assert (_stamped(at), _backfills(at)) == (1, [])


@pytest.mark.parametrize("why", ["off", "no witness", "no key"])
def test_require_witness_that_cannot_be_met_writes_nothing(at, start, monkeypatch, why):
    start(trusted=why != "no key")
    if why == "off":
        monkeypatch.setenv("CAPSULE_WITNESS", "off")
    if why == "no witness":
        monkeypatch.delenv("CAPSULE_WITNESS_URL")
    with pytest.raises(WitnessUnsupportedError):
        _seal(at, require_witness=True)
    assert read_ledger_entries(at.writer) == []


def test_a_receipt_under_another_key_is_not_stored(at, start):
    url = start("rekor")
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    pem = other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    path = Path(os.environ[sql_ledger_witness.DIRECTORY_ENV])
    path.write_text(json.dumps(_dir(_row("w", url, pem))))
    _seal(at, witness=False)
    with pytest.warns(RuntimeWarning, match="does not verify"):
        witness.push(at.writer)
    assert _backfills(at) == []
    with SqlLedger.open(at.locator, at.name, create=False) as ledger:
        assert ledger.count() == 2  # the capsule and its stamp
