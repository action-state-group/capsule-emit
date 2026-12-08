# SPDX-License-Identifier: Apache-2.0
"""The evidence ID is SHA-256 over RFC 8785 (the CPB ``jcs`` token).

Expected digests are the RFC 8785 outputs of an outside vector set built from
this directory's positive vector (ogasurfproject-jpg/horizon-shield,
workers/a2a-task-evidence/canon-v0, discussed on a2aproject/A2A#2576). Each
case is one place a local JSON serializer parts from RFC 8785: non-ASCII
text, a number written ``1.0``, and member order above U+FFFF.

Not collected by the repo's main pytest run, like ``test_flow.py``::

    pytest examples/a2a-task-evidence/test_canonicalization.py -v
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from evidence_extension import canonical_json_digest  # noqa: E402

PUBLISHED_ID = "44539bedef5152e23a0771755a894080d5de9df37301dbbaba1269825a519c0e"
NON_ASCII_ID = "fe45cf907225c0cf15518b79eac251dab8e917cf8b3e780c9713c2f1dd54f087"


def _payload() -> dict:
    vector = json.loads((HERE / "vectors" / "positive_vector.json").read_text())
    return copy.deepcopy(vector["evidenceBundle"]["taskEvidencePayload"])


def test_published_vector_id_is_unchanged() -> None:
    # ASCII only, integers only: RFC 8785 and the earlier sorted-key form agree.
    assert canonical_json_digest(_payload()) == PUBLISHED_ID


def test_non_ascii_artifact_name() -> None:  # TE-01
    p = _payload()
    p["nonEvidenceArtifacts"][0]["name"] = "見積書"
    assert canonical_json_digest(p) == NON_ASCII_ID


def test_sequence_written_as_float() -> None:  # TE-02
    p = _payload()
    p["transcript"][0]["sequence"] = 0.0
    assert canonical_json_digest(p) == PUBLISHED_ID


def test_both_changes() -> None:  # TE-03
    p = _payload()
    p["nonEvidenceArtifacts"][0]["name"] = "見積書"
    p["transcript"][0]["sequence"] = 0.0
    assert canonical_json_digest(p) == NON_ASCII_ID


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"artifact":"見積書"}', "5f7b075bacacc96a2768a31970d7d4f9e07d9656c8f04099965776e8ea369751"),  # M-01
        ('{"seq":1.0}', "b41e95c43f388d561b146326d84e3a6b9e31c4ef32ab97c04774c31aada3246a"),  # M-02
        ('{"\\ue001":1,"\\ud800\\udc00":2}', "86792e5838a61710708bd0b22e2904eb7b9c4c5a236f833296a1409aea13f46e"),  # M-03
    ],
    ids=["M-01-non-ascii", "M-02-number-1.0", "M-03-utf16-member-order"],
)
def test_minimal_inputs(text: str, expected: str) -> None:
    assert canonical_json_digest(json.loads(text)) == expected
