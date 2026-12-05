# SPDX-License-Identifier: Apache-2.0
"""Reading a sealed ``org.agentactioncapsule.otel`` block (capsule-emit#582).

``block_problems`` must return the same codes as the Go reference
(``capsuleexporter.BlockProblems``) for every case in
``test-vectors/otel/malformed/expected.json``, accept every block the
producers seal, and ``capsule-emit verify --store`` must warn on each
malformed block without changing a verdict or the exit status.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from capsule_emit.cli import main as cli_main
from capsule_emit.otel.block import BLOCK_PROBLEM_CODES, block_problems, build_otel_block

MALFORMED_DIR = Path(__file__).resolve().parents[2] / "test-vectors" / "otel" / "malformed"
EXPECTED = json.loads((MALFORMED_DIR / "expected.json").read_text(encoding="utf-8"))
BLOCK_PATH = ("model_attestation", "compute_attestation", "org.agentactioncapsule.otel")
WARNING = (
    "  warning  {name}: trace context (org.agentactioncapsule.otel block) is malformed ({codes}); "
    "it is not used, and the verdict above is unchanged"
)


def _records() -> list[dict]:
    lines = (MALFORMED_DIR / "records.ndjson").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


@pytest.mark.parametrize("case", EXPECTED["blocks"], ids=lambda c: c["name"])
def test_blocks_match_the_go_reference(case):
    assert block_problems(case["block"]) == case["problems"]


@pytest.mark.parametrize("case", EXPECTED["records"], ids=lambda c: c["name"])
def test_signed_records_match_the_go_reference(case):
    value: object = _records()[case["line"] - 1]
    for key in BLOCK_PATH:
        assert isinstance(value, dict)
        value = value[key]
    assert block_problems(value) == case["problems"]


def test_every_code_is_pinned_and_known():
    seen = {code for case in EXPECTED["blocks"] + EXPECTED["records"] for code in case["problems"]}
    assert seen == BLOCK_PROBLEM_CODES


@pytest.mark.parametrize("clear", [False, True])
def test_producer_blocks_have_no_problems(clear):
    block = build_otel_block(
        "execute_tool refund",
        trace_id="4BF92F3577B34DA6A3CE929D0E0E4736",  # the builder normalizes case
        span_id="00f067aa0ba902b7",
        parent_span_id="b7ad6b7169203331",
        trace_flags="01",
        tracestate="congo=t61rcWkgMzE",
        attributes={
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.response.id": "r",
            "gen_ai.workflow.name": "w",
            "gen_ai.input.messages": "never",
        },
        resource_attributes={"service.name": "orders", "host.name": "h"},
        clear_trace_context=clear,
        admit_conditional=frozenset({"gen_ai.workflow.name"}),
    )
    assert block_problems(block) == []


def test_trailing_newline_is_not_forgiven():
    # Python's ``$`` matches before a final newline; the reader uses fullmatch.
    assert block_problems({"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736\n", "span_id": "00f067aa0ba902b7"}) == [
        "trace_id_malformed"
    ]
    assert block_problems(
        {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "trace_flags": "01\n"}
    ) == ["trace_flags_malformed"]


def test_verify_store_warns_and_keeps_every_verdict(capsys):
    assert cli_main(["verify", "--store", str(MALFORMED_DIR / "records.ndjson")]) == 0
    out = capsys.readouterr().out
    want = []
    for case in EXPECTED["records"]:
        want.append('  VALID  [contemporaneous; provenance "collector"]')
        if case["problems"]:
            want.append(WARNING.format(name=case["capsule_id"], codes=", ".join(case["problems"])))
    assert out.startswith("\n".join(want) + "\n\n8/8 VALID\n")
    for value in ("congo=", "4BF92F", "0ba902bz", "be brief"):
        assert value not in out


def test_verify_store_names_a_record_without_a_capsule_id_by_position(tmp_path, capsys):
    """A failed record's ledger text is never printed: a capsule id that is
    not 64 lowercase hex is replaced by the record's position."""
    records = _records()
    tampered = records[4]
    assert "tracestate" in tampered["model_attestation"]["compute_attestation"]["org.agentactioncapsule.otel"]
    tampered["capsule_id"] = "bad\nid"
    path = tmp_path / "ledger.jsonl"
    path.write_text(json.dumps(records[0]) + "\n" + json.dumps(tampered) + "\n", encoding="utf-8")
    assert cli_main(["verify", "--store", str(path)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].startswith("  INVALID  ")
    assert lines[2] == WARNING.format(name="record 2", codes="tracestate_in_clear")
    assert "1/2 VALID  — 1 INVALID" in lines


def test_shared_vector_blocks_have_no_problems():
    """Every block the Go reference seals for test-vectors/otel, under every
    option set, reads back with no problems."""
    shared = json.loads((MALFORMED_DIR.parent / "expected.json").read_text(encoding="utf-8"))
    blocks = [span["block"] for config in shared["configs"] for span in config["spans"] if "block" in span]
    assert blocks
    for block in blocks:
        assert block_problems(block) == []
