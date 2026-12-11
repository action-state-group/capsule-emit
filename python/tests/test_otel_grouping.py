# SPDX-License-Identifier: Apache-2.0
"""``verify --store`` groups records by OTel span digest as the Go
``capsule-verify-records`` does, over the same vectors
(``test-vectors/otel/grouping``)."""
from __future__ import annotations

import json
import re
from pathlib import Path

from capsule_emit.cli import main
from capsule_emit.otel_grouping import SpanGroups

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors" / "otel" / "grouping"
_GROUP = re.compile(r"  trace ([0-9a-f]{64}) span ([0-9a-f]{64}): (\d+) records?")


def _run(argv: list[str], capsys) -> str:
    try:
        main(argv)
    except SystemExit:
        pass
    return capsys.readouterr().out


def _listed(out: str) -> list[tuple[str, str, list[str]]]:
    groups: list[tuple[str, str, list[str]]] = []
    lines = out.split("\nby span (", 1)[1].splitlines()[1:]
    for line in lines:
        match = _GROUP.fullmatch(line)
        if match:
            groups.append((match[1], match[2], []))
        elif line.startswith("    "):
            groups[-1][2].append(line.split()[0])
        else:
            break
    return groups


def test_one_ledger_of_the_vectors_groups_as_the_go_tool_does(tmp_path, capsys):
    expected = json.loads((VECTORS / "expected.json").read_text())
    lines = [line for name in expected["inputs"] for line in (VECTORS / name).read_text().splitlines()]
    ledger = tmp_path / "ledger.jsonl"
    ledger.write_text("".join(f"{line}\n" for line in lines))
    names = {r["capsule_id"]: r["action_id"].split("/", 1)[1] for r in map(json.loads, lines)}
    keys = [arg for key in expected["trusted_keys"] for arg in ("--public-key-file", str(VECTORS / key))]

    out = _run(["verify", "--store", str(ledger), *keys], capsys)

    got = [(trace, span, [names[cid] for cid in members]) for trace, span, members in _listed(out)]
    assert got == [(g["trace_digest"], g["span_digest"], g["members"]) for g in expected["groups"]]
    assert (
        "not grouped: 1 failed verification, 1 signed by no key given with --public-key-file, "
        "1 with malformed trace context, 1 with no trace context"
    ) in out


def _record(trace: str, span: str) -> dict:
    block = {"trace_id": trace, "span_id": span}
    return {"model_attestation": {"compute_attestation": {"org.agentactioncapsule.otel": block}}}


def test_a_ledger_where_no_span_has_two_records_lists_nothing():
    spans = SpanGroups()
    spans.add({}, "a")
    spans.add_failed()
    assert spans.lines() == []


def test_a_malformed_block_is_never_grouped():
    spans = SpanGroups()
    spans.add(_record("not-an-id", "x"), "a")
    spans.add(_record("not-an-id", "x"), "b")
    assert spans.groups() == []


def test_a_key_id_in_upper_case_hex_is_the_same_key():
    key = bytes(range(32))
    spans = SpanGroups([key])
    record = {**_record("a" * 64, "b" * 64), "key_id": key.hex().upper()}
    spans.add(record, "a")
    spans.add({**record, "key_id": key.hex()}, "b")
    assert [members for _, members in spans.groups()] == [["a", "b"]]
