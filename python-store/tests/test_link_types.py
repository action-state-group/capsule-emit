# SPDX-License-Identifier: Apache-2.0
"""The link types draft-mih-agent-evidence-layer-01 added, appended to a book."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

import capsule_emit_store as eb
import pytest


def key(label: str) -> eb.Ed25519Signer:
    return eb.Ed25519Signer(hashlib.sha256(label.encode()).digest())


@pytest.mark.parametrize("link_type", ["amends", "disputes", "resolves"])
def test_a_dash_01_link_is_appended_and_read_back(link_type):
    book = eb.Book("b", "b-operator", signer=key("b signer"), log_id="b-log",
                   log_key=key("b log"), now=lambda: datetime(2026, 10, 1, tzinfo=timezone.utc))
    # The store runs no resolves check: the target need not exist or carry disputes.
    record = book.append(eb.Entry("claim", eb.PRODUCER_CLAIM, links=(eb.Link(link_type, "b" * 64),)))
    assert book.get(record.record_id).header.links == (eb.Link(link_type, "b" * 64),)
