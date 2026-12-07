# SPDX-License-Identifier: Apache-2.0
"""examples/seal-server/seal_server.py: its HTTP round trip and listen
address, and it says so when an upgrade would split its
history: its old default was the flat capsule_ledger.jsonl, and it now writes
capsule-ledger/ (capsule-emit#358)."""
from __future__ import annotations

import importlib.util
import itertools
import sys
import warnings
from pathlib import Path

import pytest
from agent_action_capsule.canonical import json_digest

from capsule_emit import ledger_migrate, read_ledger, seal
from capsule_emit.ledger_layout import LedgerDeprecationWarning

pytest.importorskip("fastapi")

_SERVER = Path(__file__).resolve().parents[2] / "examples" / "seal-server" / "seal_server.py"
_names = itertools.count()


def _load():
    spec = importlib.util.spec_from_file_location(f"seal_server_{next(_names)}", _SERVER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # FastAPI resolves the request model's annotations through it
    spec.loader.exec_module(module)
    return module


def _seal(path):
    return seal(None, action="act", operator="acme", anchor=False, witness=False, ledger=path)


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CAPSULE_LEDGER", raising=False)


def test_startup_names_the_import_before_the_first_new_record(tmp_path):
    _seal(tmp_path / "capsule_ledger.jsonl")
    with pytest.warns(LedgerDeprecationWarning, match="capsule-emit ledger import capsule_ledger.jsonl capsule-ledger"):
        _load()


def test_the_first_record_in_a_second_history_warns(tmp_path):
    _seal(tmp_path / "capsule_ledger.jsonl")
    with pytest.warns(LedgerDeprecationWarning):
        server = _load()
    with pytest.warns(LedgerDeprecationWarning, match="history is in two ledgers"):
        server._warn_if_history_splits()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        server._warn_if_history_splits()  # once per process


def test_an_imported_old_ledger_is_one_history(tmp_path):
    _seal(tmp_path / "capsule_ledger.jsonl")
    ledger_migrate.import_ledger(tmp_path / "capsule_ledger.jsonl", tmp_path / "capsule-ledger")
    _seal(tmp_path / "capsule-ledger")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        server = _load()
        server._warn_if_history_splits()


def test_no_old_ledger_or_a_chosen_ledger_is_quiet(tmp_path, monkeypatch):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        _load()._warn_if_history_splits()
    _seal(tmp_path / "capsule_ledger.jsonl")
    monkeypatch.setenv("CAPSULE_LEDGER", "capsule_ledger.jsonl")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        _load()._warn_if_history_splits()


def test_an_empty_old_ledger_is_not_history(tmp_path):
    (tmp_path / "capsule_ledger.jsonl").touch()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        _load()


def test_the_split_check_is_worked_out_once_the_new_ledger_exists(tmp_path, monkeypatch):
    _seal(tmp_path / "capsule_ledger.jsonl")
    ledger_migrate.import_ledger(tmp_path / "capsule_ledger.jsonl", tmp_path / "capsule-ledger")
    server = _load()
    calls = []
    real = server._first_id
    monkeypatch.setattr(server, "_first_id", lambda path: calls.append(path) or real(path))
    for _ in range(3):
        server._warn_if_history_splits()
    assert calls == []  # startup already worked it out; requests never reread a ledger


@pytest.mark.parametrize(("env", "host"), [(None, "127.0.0.1"), ("0.0.0.0", "0.0.0.0")])
def test_listens_on_loopback_unless_told_otherwise(monkeypatch, env, host):
    uvicorn = pytest.importorskip("uvicorn")
    monkeypatch.delenv("CAPSULE_SEAL_HOST", raising=False)
    if env:
        monkeypatch.setenv("CAPSULE_SEAL_HOST", env)
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    _load().main()
    assert seen["host"] == host


def test_a_dispatch_its_outcome_and_a_refusal_over_http(monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    client = TestClient(_load().app)

    def post(**body):
        response = client.post("/seal", json={"action": "pay_invoice", "operator": "acme", **body})
        assert response.status_code == 200, response.text
        return response.json()["capsule_id"]

    may = post(input={"invoice_id": "INV-001"})
    did = post(output={"status": "settled"}, effect_status="confirmed", confirms=may)
    refusal = post(input={"invoice_id": "INV-002"}, verdict="blocked", effect_status="planned")

    records = {r["capsule_id"]: r for r in read_ledger("capsule-ledger")}
    assert records[did]["disposition"]["verdict_class"] == "executed"
    assert records[did]["effect"]["status"] == "confirmed"
    assert records[did]["chain"]["parent_capsule_id"] == may
    assert records[refusal]["disposition"]["verdict_class"] == "blocked"
    for capsule_id in (may, did, refusal):
        result = client.get("/verify", params={"id": capsule_id}).json()
        assert result["ok"] is True, result


def test_the_reveal_notes_digest_recipe_matches_the_record(monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    # RFC 8785 sorts keys by UTF-16 code units, so these two come out in the
    # other order from json.dumps(sort_keys=True).
    value = {"\ue000": 1, "\U0001f600": "é"}
    body = TestClient(_load().app).post("/seal", json={"action": "act", "input": value, "reveal": True}).json()

    assert "json_digest" in body["reveal"]["note"]
    [record] = read_ledger("capsule-ledger")
    digest = record["model_attestation"]["compute_attestation"]["agent_input_digest"]
    assert digest == json_digest(body["reveal"]["input"])
    assert body["reveal"]["output"] is None  # and no digest, as the note says
    assert "agent_output_digest" not in record["model_attestation"]["compute_attestation"]
