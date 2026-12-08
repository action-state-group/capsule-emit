# SPDX-License-Identifier: Apache-2.0
"""What a ledger locator may look like in output: a database URL carries a
password, so it is shown only by its ledger name."""
from __future__ import annotations

import os


def is_url(locator: str | os.PathLike) -> bool:
    return os.fspath(locator).startswith("mysql://")


def display(locator: str | os.PathLike) -> str:
    text = os.fspath(locator)
    if not is_url(text):
        return text
    return f"the MySQL ledger {text.partition('#')[2]!r}"
