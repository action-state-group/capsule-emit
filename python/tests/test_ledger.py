# SPDX-License-Identifier: Apache-2.0
"""``capsule_emit.ledger`` reading lines that hold anything."""
from __future__ import annotations

import io
import json

import pytest

from capsule_emit.ledger import show


@pytest.mark.parametrize("bad", [7, None, ["x"], {"a": 1}])
def test_show_passes_over_a_line_whose_capsule_id_is_not_a_string(tmp_path, bad):
    wanted = "ab" * 32
    path = tmp_path / "ledger.jsonl"
    path.write_text("".join(json.dumps({"capsule_id": i, "action_id": "act"}) + "\n" for i in (bad, wanted)))
    out = io.StringIO()
    assert show(path, wanted[:8], out=out)
    assert wanted in out.getvalue()
    assert not show(path, "cd" * 8, out=io.StringIO())
