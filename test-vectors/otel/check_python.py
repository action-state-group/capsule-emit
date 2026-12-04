# SPDX-License-Identifier: Apache-2.0
"""Run the Python port against the shared OTel vectors.

The Go Collector component (go/otelcollector/capsuleexporter) is the
reference; it generates expected.json. This runner seals fixture.json with
the Python ``seal_otlp_file`` under each option set in expected.json and
checks, for every config:

- the set of sealed spans equals the set the reference classifies EFFECT
  (no extra, missing or duplicate record);
- each record's block sits at
  ``model_attestation.compute_attestation["org.agentactioncapsule.otel"]``
  and equals the reference block field by field and value by value.

Both producers' records are also scanned for every never-enters sentinel in
the fixture (and the one the example sends in an OTLP ``baggage`` header),
in clear and as its SHA-256: none may appear.

With ``--records FILE`` it also checks a JSON Lines file the Collector wrote
for the "default" config the same way, matching records by the block's
``span_id``. Exit status 0 means every check passed.

Usage: python test-vectors/otel/check_python.py [--records collector.jsonl]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
BLOCK_PATH = ("model_attestation", "compute_attestation", "org.agentactioncapsule.otel")


def block_of(record: dict) -> object:
    value: object = record
    for key in BLOCK_PATH:
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    return value


#: The value the example's OTLP request sends in its ``baggage`` header.
BAGGAGE_SENTINEL = "SENTINEL-baggage"


def sentinels(fixture: Path) -> list[str]:
    found: list[str] = [BAGGAGE_SENTINEL]

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str) and value.startswith("SENTINEL-"):
            found.append(value)

    doc = json.loads(fixture.read_text(encoding="utf-8"))
    for rs in doc["resourceSpans"]:
        walk((rs.get("resource") or {}).get("attributes"))
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                walk(span.get("attributes"))
    return found


def leaks(label: str, blob: str, marks: list[str]) -> list[str]:
    problems = []
    for mark in marks:
        if mark in blob:
            problems.append(f"{label}: never-enters value {mark!r} appears in clear")
        if hashlib.sha256(mark.encode("utf-8")).hexdigest() in blob:
            problems.append(f"{label}: never-enters value {mark!r} appears as its SHA-256")
    return problems


def expected_effects(config: dict) -> dict[str, dict]:
    """Reference EFFECT spans keyed by the source_ref digest the Python
    backfill writes: SHA-256 over the raw trace id and span id bytes."""
    out = {}
    for span in config["spans"]:
        if span["classification"] == "EFFECT":
            ref = hashlib.sha256(bytes.fromhex(span["trace_id"]) + bytes.fromhex(span["span_id"])).hexdigest()
            out[ref] = span
    return out


def diff_block(name: str, got: object, want: dict) -> list[str]:
    if got is None:
        return [f"{name}: no block at {'.'.join(BLOCK_PATH)}"]
    if got == want:
        return []
    problems = []
    if not isinstance(got, dict):
        return [f"{name}: block is {type(got).__name__}, not an object"]
    for key in sorted(set(got) | set(want)):
        if got.get(key) != want.get(key):
            problems.append(f"{name}: block[{key!r}] = {json.dumps(got.get(key))}, reference {json.dumps(want.get(key))}")
    return problems


def check_python(vectors: dict) -> list[str]:
    from capsule_emit.ledger import read_ledger
    from capsule_emit.otel import seal_otlp_file

    problems: list[str] = []
    fixture = HERE / vectors["fixture"]
    marks = sentinels(fixture)
    for config in vectors["configs"]:
        options = dict(config["options"])
        if "admit_conditional" in options:
            options["admit_conditional"] = frozenset(options["admit_conditional"])
        want = expected_effects(config)
        with tempfile.TemporaryDirectory() as tmp:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                report = seal_otlp_file(
                    fixture, operator="vectors", developer="vectors", ledger=os.path.join(tmp, "ledger"), **options
                )
            records = list(read_ledger(os.path.join(tmp, "ledger")))
        label = f"python[{config['name']}]"
        problems += leaks(label, json.dumps(records), marks)
        if report.failed:
            problems.append(f"{label}: {report.failed} effect span(s) failed to seal")
        seen: dict[str, int] = {}
        for record in records:
            ref = ((record.get("provenance_mode") or {}).get("source_ref") or {}).get("digest")
            seen[ref] = seen.get(ref, 0) + 1
            span = want.get(ref)
            if span is None:
                problems.append(f"{label}: sealed a span the reference does not (source_ref {ref})")
                continue
            problems += diff_block(f"{label} {span['name']!r}", block_of(record), span["block"])
        for ref, span in want.items():
            if seen.get(ref, 0) != 1:
                problems.append(f"{label}: {span['name']!r} sealed {seen.get(ref, 0)} times, reference 1")
    return problems


def check_records(vectors: dict, path: Path) -> list[str]:
    """Collector output for the "default" config: one record per reference
    EFFECT span, matched by the block's (digested) span_id."""
    config = next(c for c in vectors["configs"] if c["name"] == "default")
    want = {span["block"]["span_id"]: span for span in config["spans"] if span["classification"] == "EFFECT"}
    problems: list[str] = []
    seen: dict[str, int] = {}
    text = path.read_text(encoding="utf-8")
    problems += leaks("collector", text, sentinels(HERE / vectors["fixture"]))
    for line in text.splitlines():
        record = json.loads(line)
        if record.get("provenance") != "collector":
            problems.append(f"collector: record {record.get('capsule_id')} has provenance {record.get('provenance')!r}")
        block = block_of(record)
        key = block.get("span_id") if isinstance(block, dict) else None
        seen[key] = seen.get(key, 0) + 1
        span = want.get(key)
        if span is None:
            problems.append(f"collector: sealed a span the reference does not (block span_id {key})")
            continue
        problems += diff_block(f"collector {span['name']!r}", block, span["block"])
    for key, span in want.items():
        if seen.get(key, 0) != 1:
            problems.append(f"collector: {span['name']!r} sealed {seen.get(key, 0)} times, reference 1")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--records", type=Path, help="Collector JSON Lines output to check against the reference")
    parser.add_argument("--skip-python", action="store_true", help="check only --records")
    args = parser.parse_args()
    vectors = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    if not args.skip_python:
        problems += check_python(vectors)
    if args.records is not None:
        problems += check_records(vectors, args.records)
    for problem in problems:
        print(f"PARITY FAIL: {problem}")
    if not problems:
        print("otel parity: OK")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
