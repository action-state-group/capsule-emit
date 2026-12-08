# SPDX-License-Identifier: Apache-2.0
"""What a ledger locator may look like in output: a database URL carries a
password, so it is shown only by its ledger name."""
from __future__ import annotations

import os


def is_url(locator: str | os.PathLike) -> bool:
    """Anything ``SqlLedger.open`` treats as a database URL, supported or not:
    a mistyped one still holds a password."""
    text = os.fspath(locator)
    return "://" in text or text.lstrip().lower().startswith(("mysql:", "postgres:", "postgresql:"))


def display(locator: str | os.PathLike) -> str:
    text = os.fspath(locator)
    if not is_url(text):
        return text
    if not text.startswith("mysql://"):
        return "a database URL"
    return f"the MySQL ledger {text.partition('#')[2]!r}"
