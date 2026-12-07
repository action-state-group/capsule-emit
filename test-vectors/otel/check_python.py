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

The live ``CapsuleOTelSpanExporter`` is run too, over SDK spans built from
the same fixture (attributes an SDK span cannot hold, maps and bytes, are
left out; the reference drops them as well), and checked the same way, with
one documented difference: the SDK keeps no raw ``tracestate`` bytes, so the
exporter digests the SDK's serialization (``TraceState.to_header()``). For a
fixture span whose ``traceState`` is not already in that form, the expected
``tracestate_digest`` is SHA-256 of the serialization (absent when the SDK
reads the value as no members at all), and the runner checks
that it differs from the reference's digest of the raw value (so the case is
really exercised); ``seal_otlp_file`` and the Collector must equal the raw
digest.

Each record's own members are checked too, beside the block (#545): a
telemetry tap sees that a span ended and its status, never the effect's
response, so the record must carry no ``effect`` member (-05 section 5.3, the
confirmed-effect invariant), top-level ``provenance`` ``"collector"``, the
span status committed as ``agent_output_digest`` (SHA-256 of
``{"status":"OK"}`` or ``{"status":"ERROR"}``; OTLP UNSET and OK both commit
OK), and ``compute_attestation.runtime`` naming the producer. That is the
Collector's ``otel-collector`` for the reference and ``otel`` for both Python
paths: a stated difference, since ``otel-collector`` names the Collector
component and neither the SDK exporter nor ``seal_otlp_file`` is it
(``RUNTIME`` below). This applies to ``seal_otlp_file``, to the live exporter
(records read back from its ledger) and to the Collector's records.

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


#: compute_attestation.runtime each producer states. The Python paths keep
#: "otel" on purpose (see the module docstring); the Collector names itself.
RUNTIME = {"python": "otel", "collector": "otel-collector"}


def statuses(fixture: Path) -> dict[tuple[str, str], bool]:
    """(trace_id, span_id) -> whether the fixture span's OTLP status is ERROR."""
    doc = json.loads(fixture.read_text(encoding="utf-8"))
    out: dict[tuple[str, str], bool] = {}
    for rs in doc["resourceSpans"]:
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                code = (span.get("status") or {}).get("code")
                out[(span["traceId"].lower(), span["spanId"].lower())] = code in (2, "STATUS_CODE_ERROR")
    return out


def member_problems(label: str, record: dict, error: bool, producer: str) -> list[str]:
    """The record members beside the block, against the reference's (#545)."""
    problems = []
    if "effect" in record:
        problems.append(f"{label}: record has an effect member {canonical(record['effect'])}, reference has none")
    if record.get("provenance") != "collector":
        problems.append(f"{label}: provenance {record.get('provenance')!r}, reference 'collector'")
    compute = (record.get("model_attestation") or {}).get("compute_attestation") or {}
    if compute.get("runtime") != RUNTIME[producer]:
        problems.append(f"{label}: runtime {compute.get('runtime')!r}, expected {RUNTIME[producer]!r}")
    status = "ERROR" if error else "OK"
    digest = hashlib.sha256(canonical({"status": status}).encode("utf-8")).hexdigest()
    if compute.get("agent_output_digest") != digest:
        problems.append(f"{label}: agent_output_digest {compute.get('agent_output_digest')!r}, reference {digest} (status {status})")
    return problems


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


def canonical(value: object) -> str:
    """Type-exact form for comparison: Python's ``==`` treats ``True`` as
    ``1`` and ``.get()`` a missing key as ``None``; canonical JSON does not."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


_MISSING = object()


def diff_block(name: str, got: object, want: dict) -> list[str]:
    if got is None:
        return [f"{name}: no block at {'.'.join(BLOCK_PATH)}"]
    if not isinstance(got, dict):
        return [f"{name}: block is {type(got).__name__}, not an object"]
    if canonical(got) == canonical(want):
        return []
    problems = []
    for key in sorted(set(got) | set(want)):
        mine, theirs = got.get(key, _MISSING), want.get(key, _MISSING)
        if mine is _MISSING or theirs is _MISSING or canonical(mine) != canonical(theirs):
            show = lambda v: "absent" if v is _MISSING else canonical(v)  # noqa: E731
            problems.append(f"{name}: block[{key!r}] = {show(mine)}, reference {show(theirs)}")
    return problems or [f"{name}: block differs from the reference"]


def self_test() -> None:
    """The comparator tells apart what Python equality conflates."""
    assert diff_block("t", {"a": True}, {"a": 1}), "true vs 1"
    assert diff_block("t", {"s": {"n": 1}}, {"s": {"n": True}}), "nested true vs 1"
    assert diff_block("t", {"a": None}, {}), "null vs absent"
    assert diff_block("t", {}, {"a": None}), "absent vs null"
    assert diff_block("t", {"a": "1"}, {"a": 1}), "string vs number"
    assert not diff_block("t", {"a": [1, "x"], "b": {"c": False}}, {"b": {"c": False}, "a": [1, "x"]})
    assert leaks("t", "x " + hashlib.sha256(b"SENTINEL-a").hexdigest(), ["SENTINEL-a"]), "digest leak"
    assert leaks("t", "SENTINEL-a", ["SENTINEL-a"]), "clear leak"
    ok = hashlib.sha256(b'{"status":"OK"}').hexdigest()
    record = {"provenance": "collector", "model_attestation": {"compute_attestation": {"runtime": "otel", "agent_output_digest": ok}}}
    assert not member_problems("t", record, False, "python")
    assert member_problems("t", record, True, "python"), "status digest"
    assert member_problems("t", record, False, "collector"), "runtime"
    assert member_problems("t", {**record, "effect": {"status": "confirmed"}}, False, "python"), "effect"
    assert member_problems("t", {k: v for k, v in record.items() if k != "provenance"}, False, "python"), "provenance"


def check_python(vectors: dict) -> list[str]:
    from capsule_emit.ledger import read_ledger
    from capsule_emit.otel import seal_otlp_file

    problems: list[str] = []
    fixture = HERE / vectors["fixture"]
    marks = sentinels(fixture)
    error_of = statuses(fixture)
    for config in vectors["configs"]:
        options = dict(config["options"])
        if "admit_conditional" in options:
            options["admit_conditional"] = frozenset(options["admit_conditional"])
        want = expected_effects(config)
        with tempfile.TemporaryDirectory() as tmp:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                report = seal_otlp_file(
                    fixture,
                    operator="vectors",
                    developer="vectors",
                    ledger=os.path.join(tmp, "ledger"),
                    **options,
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
            problems += member_problems(
                f"{label} {span['name']!r}", record, error_of[(span["trace_id"], span["span_id"])], "python"
            )
        for ref, span in want.items():
            if seen.get(ref, 0) != 1:
                problems.append(f"{label}: {span['name']!r} sealed {seen.get(ref, 0)} times, reference 1")
    return problems


def _sdk_value(value: dict) -> object:
    """An OTLP/JSON AnyValue as an SDK attribute value; ``_MISSING`` for one
    the SDK cannot hold (a map, bytes, or an array holding either)."""
    if "stringValue" in value:
        return value["stringValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "intValue" in value:
        return int(value["intValue"])
    if "doubleValue" in value:
        return float(value["doubleValue"])
    if "arrayValue" in value:
        items = [_sdk_value(item) for item in value["arrayValue"].get("values", [])]
        return _MISSING if any(item is _MISSING for item in items) else tuple(items)
    return _MISSING


def _sdk_attributes(items: list | None) -> dict:
    out = {}
    for item in items or []:
        value = _sdk_value(item.get("value", {}))
        if value is not _MISSING:
            out[item["key"]] = value
    return out


def sdk_spans(fixture: Path) -> list:
    """The fixture as OpenTelemetry SDK ``ReadableSpan``s."""
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import ReadableSpan
    from opentelemetry.trace import SpanContext, Status, StatusCode, TraceFlags, TraceState

    doc = json.loads(fixture.read_text(encoding="utf-8"))
    spans = []
    for rs in doc["resourceSpans"]:
        resource = Resource(_sdk_attributes((rs.get("resource") or {}).get("attributes")))
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                trace_id = int(span["traceId"], 16)
                state = TraceState.from_header([span["traceState"]]) if span.get("traceState") else None
                context = SpanContext(
                    trace_id,
                    int(span["spanId"], 16),
                    is_remote=False,
                    trace_flags=TraceFlags(int(span.get("flags", 0)) & 0xFF),
                    trace_state=state,
                )
                parent = None
                if int(span.get("parentSpanId") or "0", 16):
                    parent = SpanContext(trace_id, int(span["parentSpanId"], 16), is_remote=False)
                code = (span.get("status") or {}).get("code", 0)
                spans.append(
                    ReadableSpan(
                        name=span["name"],
                        context=context,
                        parent=parent,
                        resource=resource,
                        attributes=_sdk_attributes(span.get("attributes")),
                        status=Status(
                            StatusCode.ERROR
                            if code == 2
                            else StatusCode.OK
                            if code == 1
                            else StatusCode.UNSET
                        ),
                        start_time=int(span["startTimeUnixNano"]),
                        end_time=int(span["endTimeUnixNano"]),
                    )
                )
    return spans


def sdk_tracestates(fixture: Path) -> dict[tuple[str, str], str]:
    """For each fixture span whose ``traceState`` the SDK re-serializes
    differently, its (trace id, span id) and the SDK's serialization."""
    from opentelemetry.trace import TraceState

    doc = json.loads(fixture.read_text(encoding="utf-8"))
    out = {}
    for rs in doc["resourceSpans"]:
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                raw = span.get("traceState")
                if raw:
                    header = TraceState.from_header([raw]).to_header()
                    if header != raw:
                        out[(span["traceId"].lower(), span["spanId"].lower())] = header
    return out


def sdk_expected(config: dict, reserialized: dict[tuple[str, str], str]) -> tuple[dict, list[str]]:
    """*config* with the SDK exporter's documented tracestate digest in place
    of the reference's raw-value digest, for each re-serialized span."""
    problems: list[str] = []
    spans = []
    for span in config["spans"]:
        header = reserialized.get((span["trace_id"], span["span_id"]))
        if header == "" and span["classification"] == "EFFECT":
            # The SDK parses a list of only empty members as no tracestate.
            block = {k: v for k, v in span["block"].items() if k != "tracestate_digest"}
            span = {**span, "block": block}
        elif header is not None and span["classification"] == "EFFECT":
            sdk_digest = hashlib.sha256(header.encode("utf-8")).hexdigest()
            if span["block"].get("tracestate_digest") == sdk_digest:
                problems.append(
                    f"vectors[{config['name']}] {span['name']!r}: the reference digest equals the SDK "
                    "serialization's, so the raw-value case is not exercised"
                )
            span = {**span, "block": {**span["block"], "tracestate_digest": sdk_digest}}
        spans.append(span)
    return {**config, "spans": spans}, problems


def check_live(vectors: dict) -> list[str]:
    from capsule_emit.ledger import read_ledger
    from capsule_emit.otel import CapsuleOTelSpanExporter

    problems: list[str] = []
    fixture = HERE / vectors["fixture"]
    spans = sdk_spans(fixture)
    reserialized = sdk_tracestates(fixture)
    if not reserialized:
        problems.append("fixture: no span's traceState differs from its SDK serialization")
    for config in vectors["configs"]:
        options = dict(config["options"])
        if "admit_conditional" in options:
            options["admit_conditional"] = frozenset(options["admit_conditional"])
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "ledger")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                CapsuleOTelSpanExporter(
                    operator="vectors", developer="vectors", ledger=ledger, **options
                ).export(spans)
            records = list(read_ledger(ledger)) if os.path.exists(ledger) else []
        expected, mismatch = sdk_expected(config, reserialized)
        problems += mismatch
        problems += match_records(
            f"python-live[{config['name']}]", expected, records, sentinels(fixture), fixture, "python"
        )
    return problems


def match_records(
    label: str, config: dict, records: list, marks: list[str], fixture: Path, producer: str
) -> list[str]:
    """Records matched to the reference EFFECT spans by the block's trace_id
    and span_id (digested or clear, as the config writes them)."""
    want = {
        (span["block"]["trace_id"], span["block"]["span_id"]): span
        for span in config["spans"]
        if span["classification"] == "EFFECT"
    }
    problems = leaks(label, json.dumps(records), marks)
    error_of = statuses(fixture)
    seen: dict[object, int] = {}
    for record in records:
        block = block_of(record)
        key = (block.get("trace_id"), block.get("span_id")) if isinstance(block, dict) else None
        seen[key] = seen.get(key, 0) + 1
        span = want.get(key)
        if span is None:
            problems.append(f"{label}: sealed a span the reference does not (block ids {key})")
            continue
        problems += diff_block(f"{label} {span['name']!r}", block, span["block"])
        problems += member_problems(
            f"{label} {span['name']!r}", record, error_of[(span["trace_id"], span["span_id"])], producer
        )
    for key, span in want.items():
        if seen.get(key, 0) != 1:
            problems.append(f"{label}: {span['name']!r} sealed {seen.get(key, 0)} times, reference 1")
    return problems


def check_records(vectors: dict, path: Path) -> list[str]:
    """Collector output for the "default" config, which must also say it came
    from the telemetry pipeline."""
    config = next(c for c in vectors["configs"] if c["name"] == "default")
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    problems = [
        f"collector: record {r.get('capsule_id')} has provenance {r.get('provenance')!r}"
        for r in records
        if r.get("provenance") != "collector"
    ]
    fixture = HERE / vectors["fixture"]
    return problems + match_records("collector", config, records, sentinels(fixture), fixture, "collector")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--records", type=Path, help="Collector JSON Lines output to check against the reference"
    )
    parser.add_argument("--skip-python", action="store_true", help="check only --records")
    parser.add_argument(
        "--self-test", action="store_true", help="test this runner's comparator and leak scan, then exit"
    )
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("check_python self-test: OK")
        return 0
    vectors = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    if not args.skip_python:
        problems += check_python(vectors)
        problems += check_live(vectors)
    if args.records is not None:
        problems += check_records(vectors, args.records)
    for problem in problems:
        print(f"PARITY FAIL: {problem}")
    if not problems:
        print("otel parity: OK")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
