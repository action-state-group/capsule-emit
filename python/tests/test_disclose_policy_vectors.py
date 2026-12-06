# SPDX-License-Identifier: Apache-2.0
"""``disclose``'s policy mode against agent-action-capsule's disclosure policy
vectors (``vectors/disclosure-policy/``), vendored under ``tests/data`` at
agent-action-capsule dc61a71f (the merge of pull request 796) so a clean checkout needs no
second repository. Each recipient's envelope carries only that recipient's
members; each refusal keeps agent-action-capsule's code."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from capsule_emit.disclose import DiscloseError, _policy_envelope

VECTORS = Path(__file__).parent / "data" / "disclosure-policy"
CASES = [c["name"] for c in json.loads((VECTORS / "vectors.json").read_text())["cases"]]


def test_vendored_vectors_match_their_checksums():
    listed = {}
    for line in (VECTORS / "SHA256SUMS").read_text().splitlines():
        digest, _, name = line.partition("  ")
        listed[name] = digest
    assert listed, "SHA256SUMS lists nothing"
    for name, digest in listed.items():
        assert hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() == digest, name


def test_every_case_directory_is_in_vectors_json():
    on_disk = sorted(p.name for p in VECTORS.iterdir() if p.is_dir())
    assert on_disk == sorted(CASES)


@pytest.mark.parametrize("name", CASES)
def test_policy_vector(name):
    case = json.loads((VECTORS / name / "input.json").read_text())
    expected = json.loads((VECTORS / name / "expected.json").read_text())
    if expected["ok"]:
        envelope = _policy_envelope(case["capsule"], case["record"], case["policy"], case["recipient"])
        members = sorted(envelope["disclosures"])
        assert members == expected["members"]
        for member in members:
            assert envelope["disclosures"][member] == case["record"][member]
        assert envelope["capsule"] == case["capsule"]
    else:
        with pytest.raises(DiscloseError) as err:
            _policy_envelope(case["capsule"], case["record"], case["policy"], case["recipient"])
        assert str(err.value).partition(":")[0] == expected["error_code"]
