# SPDX-License-Identifier: Apache-2.0
"""Suite-wide test setup.

Most tests exercise flat-ledger behaviour, which stays supported for existing
ledgers, by sealing into a fresh ``ledger.jsonl``. Since capsule-emit#358 no
new flat ledger is created and writing one warns, so this lets the suite
create them; ``tests/test_ledger_layout.py`` turns it off to test the rule
itself, and checks the warning explicitly.
"""
from __future__ import annotations

import pytest

from capsule_emit import ledger_layout, signing


@pytest.fixture(autouse=True)
def _flat_ledgers_for_the_suite(monkeypatch):
    monkeypatch.setattr(ledger_layout, "_allow_new_flat", True)
    monkeypatch.setattr(ledger_layout, "_warn_flat_writes", False)


@pytest.fixture(autouse=True)
def _ed25519_keys_for_the_suite(request, monkeypatch):
    """Most tests exercise existing Ed25519 keys, which keep working unchanged.
    A new key is ML-DSA-65; tests marked ``default_algorithm`` keep that."""
    if request.node.get_closest_marker("default_algorithm") is None:
        monkeypatch.setattr(signing, "DEFAULT_ALGORITHM", "EdDSA")


def pytest_configure(config):
    config.addinivalue_line("markers", "default_algorithm: seal with the shipped default algorithm")
