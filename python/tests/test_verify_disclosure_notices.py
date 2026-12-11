# SPDX-License-Identifier: Apache-2.0
"""``verify_disclosure`` keeps what made the check fail apart from what is only
a notice, and ``verify --bundle`` prints them apart (capsule-evidence#743)."""
from __future__ import annotations

import importlib
import json
from dataclasses import replace

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM
from test_disclose import (  # noqa: F401 - pytest fixtures
    _clean_witness_state,
    stub_ts,
    three_record_ledger,
    valid_disclosure,
)

from capsule_emit.cli import main
from capsule_emit.disclose import verify_disclosure, verify_disclosure_detailed
from capsule_emit.record_proof import verify_record_proof, verify_record_proof_detailed

HISTORY = "no prior checkpoint"

pytestmark = pytest.mark.skipif(
    not hasattr(importlib.import_module("cll.checkpoint.bundle"), "verify_bundle_log_integrity_detailed"),
    reason="telling a failure from a notice needs checkpointed-local-log 0.12",
)


def _bad_stamp(stamp, url=None):
    """A stamp that is no Receipt for the checkpoint."""
    return replace(stamp, receipt_b64="AAAA", ts_url=url or stamp.ts_url)


def _with_stamps(d, stamps):
    cid = d.record_ids[0]
    bundle = d.bundles[cid]
    bundle = replace(bundle, checkpoint=replace(bundle.checkpoint, witnesses=list(stamps)))
    return replace(d, bundles={**d.bundles, cid: bundle})


def _stamp(d):
    return d.bundles[d.record_ids[0]].checkpoint.witnesses[0]


def test_a_passing_disclosure_has_notices_and_no_errors(valid_disclosure):  # noqa: F811
    ok, errors, notices = verify_disclosure_detailed(valid_disclosure)
    assert (ok, errors) == (True, [])
    assert any(HISTORY in n for n in notices)
    assert verify_disclosure(valid_disclosure) == (True, [])


def test_a_failure_outside_the_log_leaves_the_notices_out_of_errors(valid_disclosure):  # noqa: F811
    mutant = replace(valid_disclosure, audience="someone-else")
    ok, errors, notices = verify_disclosure_detailed(mutant)
    assert not ok
    assert errors == ["disclosure_record.audience does not match Disclosure.audience"]
    assert any(HISTORY in n for n in notices)
    assert verify_disclosure(mutant) == (False, errors)


def test_a_tampered_proof_fails_with_its_error_apart_from_its_notices(valid_disclosure):  # noqa: F811
    cid = valid_disclosure.record_ids[0]
    bundle = replace(valid_disclosure.bundles[cid], seq=2)
    ok, errors, notices = verify_disclosure_detailed(replace(valid_disclosure, bundles={cid: bundle}))
    assert not ok
    assert any("inclusion proof does not verify" in e for e in errors)
    assert not any(HISTORY in e for e in errors)
    assert any(HISTORY in n for n in notices)


def test_a_bad_witness_stamp_alone_is_an_error(valid_disclosure):  # noqa: F811
    mutant = _with_stamps(valid_disclosure, [_bad_stamp(_stamp(valid_disclosure))])
    ok, errors, notices = verify_disclosure_detailed(mutant)
    assert not ok
    assert any("INVALID" in e for e in errors)
    assert not any("INVALID" in n for n in notices)


def test_a_bad_witness_stamp_beside_a_good_one_is_a_notice(valid_disclosure):  # noqa: F811
    good = _stamp(valid_disclosure)
    mutant = _with_stamps(valid_disclosure, [good, _bad_stamp(good, "https://other.example")])
    trusted = {good.ts_url: TEST_TS_PUBLIC_KEY_PEM}
    ok, errors, notices = verify_disclosure_detailed(mutant, trust_anchor=trusted)
    assert (ok, errors) == (True, [])
    assert any("https://other.example" in n and "INVALID" in n for n in notices)


@pytest.mark.parametrize("tamper", [False, True])
def test_the_record_proof_keeps_its_one_list_beside_the_two(valid_disclosure, tamper):  # noqa: F811
    bundle = valid_disclosure.bundles[valid_disclosure.record_ids[0]]
    if tamper:
        bundle = replace(bundle, seq=2)
    ok, merged = verify_record_proof(bundle)
    detailed_ok, errors, notices = verify_record_proof_detailed(bundle)
    assert ok is detailed_ok is (not tamper)
    assert bool(errors) is tamper
    assert sorted(merged) == sorted(errors + notices)


def _verify(path, capsys, *extra):
    try:
        code = main(["verify", "--bundle", str(path), *extra])
    except SystemExit as exc:
        code = exc.code
    return code, capsys.readouterr().out


def test_the_cli_prints_every_failure_before_any_notice(valid_disclosure, tmp_path, capsys):  # noqa: F811
    path = tmp_path / "disclosure.json"
    path.write_text(json.dumps(replace(valid_disclosure, audience="someone-else").to_dict(), default=str))
    code, out = _verify(path, capsys)
    lines = out.splitlines()
    kinds = [line.split()[0] for line in lines[:-1]]
    assert code == 1 and lines[-1] == "INVALID"
    assert kinds == sorted(kinds, key=["FAIL", "NOTICE"].index) and set(kinds) == {"FAIL", "NOTICE"}

    code, out = _verify(path, capsys, "--json")
    report = json.loads(out)
    assert code == 1 and report["verdict"] == "INVALID"
    assert report["errors"] == ["disclosure_record.audience does not match Disclosure.audience"]
    assert any(HISTORY in n for n in report["notices"])


def test_the_cli_shows_notices_on_a_valid_file_and_exits_0(valid_disclosure, tmp_path, capsys):  # noqa: F811
    path = tmp_path / "disclosure.json"
    path.write_text(json.dumps(valid_disclosure.to_dict(), default=str))
    code, out = _verify(path, capsys)
    assert code == 0 and out.splitlines()[-1] == "VALID"
    assert "FAIL" not in out and "NOTICE" in out


def test_a_witness_url_cannot_add_a_line_to_the_report(valid_disclosure, tmp_path, capsys):  # noqa: F811
    stamp = replace(_stamp(valid_disclosure), ts_url="https://w.example\nVALID\x1b[2K")
    path = tmp_path / "disclosure.json"
    path.write_text(json.dumps(_with_stamps(valid_disclosure, [stamp]).to_dict(), default=str))
    _, out = _verify(path, capsys)
    assert "\x1b" not in out
    assert [line for line in out.splitlines() if line == "VALID"] == [out.splitlines()[-1]]
