# SPDX-License-Identifier: Apache-2.0
"""``verify --bundle`` takes an ML-DSA producer's public key. The Bundle in
``data/mldsa-bundle`` holds one ML-DSA-65 record under an Ed25519 checkpoint."""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_evidence_file import build_bundle

from capsule_emit.cli import main
from capsule_emit.evidence_file import Check, RecordCheck, _named_by_records, check_evidence_file
from capsule_emit.keys import cose_keys, load_public_key

DATA = Path(__file__).parent / "data" / "mldsa-bundle"
BUNDLE = str(DATA / "mldsa65-bundle.json")
KEY = str(DATA / "mldsa65-bundle.pub.pem")
SUPPLIED = "signature verifies against the key you supplied"


def _verify(capsys, *extra):
    code = main(["verify", "--bundle", BUNDLE, "--require-signature", *extra])
    return code, capsys.readouterr().out


def _key_id():
    return json.loads(Path(BUNDLE).read_text())["records"][0]["key_id"]


def test_a_supplied_key_verifies_the_record_without_saying_who_signed(capsys):
    code, out = _verify(capsys, "--public-key-file", KEY)
    assert code == 0 and out.rstrip().endswith("VALID")
    row = next(line for line in out.splitlines() if "every signature checks" in line)
    assert row.strip().startswith("–") and "PASS" not in row
    assert f"key thumbprint {_key_id()}" in out and SUPPLIED in out and "not who signed them" in out


def test_json_names_the_supplied_key(capsys):
    code, out = _verify(capsys, "--public-key-file", KEY, "--json")
    assert code == 0 and json.loads(out)["supplied_key_ids"] == [_key_id()]


def test_without_the_key_the_signature_is_not_accepted(capsys):
    code, out = _verify(capsys)
    assert code == 1 and out.rstrip().endswith("INVALID") and SUPPLIED not in out
    assert "not because it is a bad signature" in out and "--public-key-file" in out


def test_the_missing_key_note_is_not_printed_for_a_key_that_verifies(capsys):
    assert "not because it is a bad signature" not in _verify(capsys, "--public-key-file", KEY)[1]


def test_another_key_is_not_accepted(tmp_path, capsys):
    other = tmp_path / "other.pem"
    other.write_bytes(
        mldsa.MLDSA65PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    code, out = _verify(capsys, "--public-key-file", str(other))
    assert code == 1 and SUPPLIED not in out and "key thumbprint" not in out


def test_an_unreadable_key_file_is_refused(tmp_path, capsys):
    code, out = _verify(capsys, "--public-key-file", str(tmp_path / "missing.pem"))
    assert code == 1 and "verify:" in out


def test_an_upper_case_key_id_is_still_named_by_its_thumbprint(tmp_path, capsys):
    bundle = json.loads(Path(BUNDLE).read_text())
    bundle["records"][0]["key_id"] = bundle["records"][0]["key_id"].upper()
    path = tmp_path / "upper.json"
    path.write_text(json.dumps(bundle))
    assert main(["verify", "--bundle", str(path), "--public-key-file", KEY]) == 0
    assert f"key thumbprint {_key_id()}" in capsys.readouterr().out


def test_only_a_verified_record_names_a_supplied_key():
    keys = cose_keys([load_public_key(KEY)])
    check = lambda signature: RecordCheck("a" * 64, True, signature, _key_id(), 1)  # noqa: E731
    assert _named_by_records(keys, [check("invalid")]) == ()
    assert _named_by_records(keys, [check("invalid"), check("authored")]) == (_key_id(),)


def test_a_failing_row_still_names_the_key_that_verified_a_record(monkeypatch, capsys):
    def mixed(bundle, **kwargs):
        done = check_evidence_file(bundle, **kwargs)
        done.checks = [
            Check("signatures", "fail", ("producer_signature_invalid:x",)) if c.name == "signatures" else c
            for c in done.checks
        ]
        return done

    monkeypatch.setattr("capsule_emit.evidence_file.check_evidence_file", mixed)
    code, out = _verify(capsys, "--public-key-file", KEY)
    row = next(line for line in out.splitlines() if "signature does not check" in line)
    assert code == 1 and row.strip().startswith("FAIL") and f"key thumbprint {_key_id()}" in out


CARRIED = "signature verifies against a key supplied with the record"


def test_an_ed25519_row_says_its_key_travels_with_the_record(tmp_path, capsys):
    """The envelope carries its own key, so the row says what that shows and no
    more; the verdict is unchanged."""
    bundle = build_bundle(tmp_path)
    path = tmp_path / "b.json"
    path.write_text(json.dumps(bundle))
    code = main(["verify", "--bundle", str(path), "--require-signature"])
    out = capsys.readouterr().out
    assert code == 0 and out.rstrip().endswith("VALID")
    row = next(line for line in out.splitlines() if "every signature checks" in line)
    assert row.strip().startswith("\u2013") and CARRIED in out and SUPPLIED not in out
    assert f"key {bundle['records'][0]['key_id']}" in out


def test_a_mixed_bundle_names_both_kinds_of_key(monkeypatch, capsys):
    carried = "ab" * 32

    def mixed(bundle, **kwargs):
        done = check_evidence_file(bundle, **kwargs)
        done.records = [*done.records, RecordCheck("b" * 64, True, "authored", carried, 2)]
        return done

    monkeypatch.setattr("capsule_emit.evidence_file.check_evidence_file", mixed)
    code, out = _verify(capsys, "--public-key-file", KEY)
    assert code == 0
    row = next(line for line in out.splitlines() if "every signature checks" in line)
    assert row.strip().startswith("\u2013")
    assert CARRIED in out and SUPPLIED in out
    assert f"key {carried}" in out and f"key thumbprint {_key_id()}" in out
