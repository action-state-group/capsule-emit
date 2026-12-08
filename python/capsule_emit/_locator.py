# SPDX-License-Identifier: Apache-2.0
"""What a ledger locator may look like in output: a database URL carries a
password, so no part of one is shown."""
from __future__ import annotations

import os


def is_url(locator: str | os.PathLike) -> bool:
    """Anything ``SqlLedger.open`` treats as a database URL, supported or not:
    a mistyped one still holds a password."""
    text = os.fspath(locator)
    return "://" in text or text.lstrip().lower().startswith(("mysql:", "postgres:", "postgresql:"))


def display(locator: str | os.PathLike) -> str:
    """A path as it is; of a URL no part at all, since an unencoded character in
    a password can move it into what looks like any other part."""
    text = os.fspath(locator)
    return "a database ledger" if is_url(text) else text
