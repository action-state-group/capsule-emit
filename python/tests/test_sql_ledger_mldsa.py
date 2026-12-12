"""ML-DSA records on a SQL ledger (``docs/ledger.md``): signed, verified and
read back with the producer's public key kept beside the record."""
import dataclasses
import json
import warnings

import cbor2
import pytest
from test_holds_expiry import _action
from test_sql_ledger import place  # noqa: F401 -- every backend, in the serial database run

from capsule_emit import seal, signing
from capsule_emit.artifact.record import (
    CAPSULE,
    PRESENT,
    PRODUCER_KEY,
    Artifact,
    ArtifactError,
    InvalidError,
    Record,
    UntrustedSignerError,
)
from capsule_emit.cli import main
from capsule_emit.disclose import disclose
from capsule_emit.holds.engine import HoldEngine
from capsule_emit.ledger import DISCLOSURE_RECORD_KIND, append_to_ledger, read_ledger_entries
from capsule_emit.ledger_store import LedgerWriteError
from capsule_emit.result import append_result
from capsule_emit.sql_ledger import SqlLedger
from capsule_emit.sql_ledger_read import ledger_loader, open_for_read, read_classified, read_rows
from capsule_emit.surface import log
from capsule_emit.verification_comment import build_verification_comment

ALGORITHMS = ["ML-DSA-65", "ML-DSA-87"]


@pytest.fixture
def sql(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "sql"
    with SqlLedger.open(path):
        pass
    return path


def _signer(tmp_path, algorithm="ML-DSA-65", name="key", **options):
    return signing.LocalKeypairSigner(str(tmp_path / name), algorithm=algorithm, **options)


def _forget_keys(path):
    """A reader who was never given the signer's public key: sealing keeps it
    beside the ledger, so the file is taken away."""
    from capsule_emit.keys import public_key_path

    public_key_path(signing._default_key_path(path)).unlink(missing_ok=True)


def _seal(path, signer, n=0, **options):
    return seal(
        {"n": n}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path, signer=signer, **options
    )


def _line(tmp_path, algorithm="ML-DSA-65", name="source"):
    """A signed line and its signer, as sealed into another ledger."""
    signer = _signer(tmp_path, algorithm, name=f"{name}-key")
    return _seal(tmp_path / name, signer).capsule, signer


def _records(path):
    with SqlLedger.open(path, create=False) as ledger:
        return [p.record for p in ledger.entries(0, 100)]


def _names(record):
    return [a.name for a in record.artifacts]


def _bare(line):
    """``line`` as a record without its stored key."""
    body = {k: v for k, v in line.items() if k not in ("signature", "key_id")}
    return Record(
        line["capsule_id"],
        json.dumps(body, separators=(",", ":")).encode(),
        bytes.fromhex(line["signature"]),
        record_class=CAPSULE,
    )


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_sealed_record_reads_back_without_the_key(sql, tmp_path, algorithm):
    sealed = _seal(sql, _signer(tmp_path, algorithm))
    [record] = _records(sql)
    assert record.record_class == CAPSULE and _names(record) == [PRODUCER_KEY]
    assert read_ledger_entries(sql) == [sealed.capsule]
    assert len(sealed.capsule["key_id"]) == 64 and read_classified(sql)[1] == (record.artifacts[0].content,)
    [loaded] = list(ledger_loader(str(sql)))
    assert loaded["class"] == CAPSULE and json.loads(loaded["line"]) == sealed.capsule


def test_a_cnsa2_signer_keeps_its_sha384_key_id(sql, tmp_path):
    sealed = _seal(sql, _signer(tmp_path, "ML-DSA-87", cnsa2=True))
    assert len(sealed.capsule["key_id"]) == 96
    assert read_ledger_entries(sql) == [sealed.capsule]


def test_records_from_both_sides_of_a_rotation_read_back(sql, tmp_path):
    signer = _signer(tmp_path)
    first = _seal(sql, signer, 0)
    signer.rotate()
    second = _seal(sql, signer, 1)
    assert first.capsule["key_id"] != second.capsule["key_id"]
    assert read_ledger_entries(sql) == [first.capsule, second.capsule]


def test_a_rotation_after_signing_still_stores_the_key_that_signed(sql, tmp_path, monkeypatch):
    signer = _signer(tmp_path)
    real = signing.LocalKeypairSigner.sign_envelope_with_key

    def sign_then_rotate(self, payload):
        signed = real(self, payload)
        self.rotate()
        return signed

    monkeypatch.setattr(signing.LocalKeypairSigner, "sign_envelope_with_key", sign_then_rotate)
    sealed = _seal(sql, signer)
    assert sealed.capsule["key_id"] != signer.key_id
    assert read_ledger_entries(sql) == [sealed.capsule]


def test_a_signer_without_an_algorithm_attribute_writes_its_ml_dsa_record(sql, tmp_path, monkeypatch):
    inner = _signer(tmp_path)

    class Minimal:
        key_id = property(lambda self: inner.key_id)
        public_key = property(lambda self: inner.public_key)
        sign = inner.sign
        sign_envelope = inner.sign_envelope

    sealed = _seal(sql, Minimal())
    assert sealed.witness_outcome == "local_sealed"
    assert read_ledger_entries(sql) == [sealed.capsule]


def test_a_signer_with_a_bare_signature_is_not_asked_for_a_public_key(tmp_path):
    class Bare:
        key_id = "ab" * 32

        def sign(self, payload):
            return "ab" * 64, self.key_id

        @property
        def public_key(self):
            raise RuntimeError("not available")

    assert signing.sign_producer_envelope_with_key(Bare(), "cd" * 32) == ("ab" * 64, "ab" * 32, ())


def _public_pem(tmp_path, signer):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    types = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}
    key = types[signer.algorithm].from_public_bytes(signer.public_key)
    path = tmp_path / "public.pem"
    path.write_bytes(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    return path


def _cli(capsys, *arguments):
    code = main([str(a) for a in arguments])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_the_cli_reads_the_stored_key(sql, tmp_path, capsys, algorithm):
    signer = _signer(tmp_path, algorithm)
    sealed = _seal(sql, signer)
    public = _public_pem(tmp_path, signer)
    for extra in ((), ("--public-key-file", public)):
        code, out = _cli(capsys, "verify", "--store", sql, *extra)
        assert code == 0 and "1/1" in out and "not held as capsule" not in out
    code, out = _cli(capsys, "status", sql, "--json", "--offline")
    status = json.loads(out)
    assert code == 0 and status["capsule_count"] == 1 and status["held_apart"] == {}
    code, out = _cli(capsys, "evidence", "--ledger", sql, "--no-viewer-link")
    assert code == 0 and sealed.capsule_id[:8] in out
    code, out = _cli(capsys, "ledger", "view", sql)
    assert code == 0 and "not verified evidence" not in out
    code, out = _cli(capsys, "ledger", "export", "--jsonl", sql)
    assert code == 0


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_bundle_carries_ml_dsa_records_with_their_public_key(sql, tmp_path, capsys, algorithm):
    signer = _signer(tmp_path, algorithm)
    _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(_signer(tmp_path, "EdDSA", name="cp"), force=True)
    public = _public_pem(tmp_path, signer)
    out_file = tmp_path / "b.json"
    code, out = _cli(capsys, "bundle", sql, "--all", "-o", out_file, "--public-key-file", public)
    assert code == 0 and "VALID under strict verification" in out and "INVALID" not in out
    assert f"bundle: key thumbprint {signer.key_id}" in out
    code, out = _cli(capsys, "verify", "--bundle", out_file, "--public-key-file", public, "--require-signature")
    assert code == 0 and out.rstrip().endswith("VALID") and "INVALID" not in out
    # Without the key, or with another one, the signature is not accepted.
    code, out = _cli(capsys, "verify", "--bundle", out_file, "--require-signature")
    assert code == 1 and "producer_signature_" in out and "could not be checked" in out
    other = tmp_path / "other"
    other.mkdir()
    wrong = _public_pem(other, _signer(other, algorithm))
    code, out = _cli(capsys, "verify", "--bundle", out_file, "--public-key-file", wrong, "--require-signature")
    assert code == 1 and "producer_signature_" in out


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_bundle_under_an_ml_dsa_checkpoint_checks_both_signatures(sql, tmp_path, capsys, algorithm):
    signer = _signer(tmp_path, algorithm)
    _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(signer, force=True)
    public = _public_pem(tmp_path, signer)
    out_file = tmp_path / "b.json"
    code, out = _cli(capsys, "bundle", sql, "--all", "-o", out_file, "--public-key-file", public)
    assert code == 0 and "VALID under strict verification" in out and "INVALID" not in out
    code, out = _cli(capsys, "verify", "--bundle", out_file, "--public-key-file", public, "--require-signature")
    assert code == 0 and out.rstrip().endswith("VALID")
    # No key, or another, leaves both the record and the checkpoint unaccepted.
    _forget_keys(sql)
    other = tmp_path / "other"
    other.mkdir()
    wrong = _public_pem(other, _signer(other, algorithm))
    for extra in ((), ("--public-key-file", wrong)):
        code, out = _cli(capsys, "verify", "--bundle", out_file, "--require-signature", *extra)
        assert code == 1 and "producer_signature_" in out, out
        assert "PASS       The log's checkpoint is signed" not in out, out
    code, out = _cli(capsys, "bundle", sql, "--all", "-o", tmp_path / "c.json")
    assert code == 1


def test_a_bundle_without_the_public_key_is_refused(sql, tmp_path, capsys):
    _seal(sql, _signer(tmp_path))
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(_signer(tmp_path, "EdDSA", name="cp"), force=True)
    _forget_keys(sql)
    assert main(["bundle", str(sql), "--all", "-o", str(tmp_path / "b.json")]) == 1
    assert "producer envelope does not verify" in capsys.readouterr().err


def test_a_bundle_of_ed25519_records_ignores_ml_dsa_ones_outside_its_scope(sql, tmp_path, capsys):
    wanted = _seal(sql, _signer(tmp_path, "EdDSA", name="ed"), 0)
    _seal(sql, _signer(tmp_path), 1)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(_signer(tmp_path, "EdDSA", name="cp"), force=True)
    out = tmp_path / "b.json"
    assert main(["bundle", str(sql), "--record", wanted.capsule_id, "-o", str(out)]) == 0, capsys.readouterr().err
    assert out.is_file()


def test_the_viewer_link_decides_by_the_records_not_the_keys(sql, tmp_path):
    ed25519 = _seal(sql, _signer(tmp_path, "EdDSA", name="ed"))
    comment = build_verification_comment(
        [ed25519.capsule], base_url="https://example.test/v", keys=[_signer(tmp_path).public_key]
    )
    assert "https://example.test/v" in comment
    line, signer = _line(tmp_path)
    left_out = build_verification_comment([line], base_url="https://example.test/v", keys=[signer.public_key])
    assert "No viewer link: the verify viewer cannot check ML-DSA" in left_out
    assert "https://example.test/v" not in left_out


def test_verify_reads_a_purged_record_with_the_key_file(sql, tmp_path, capsys):
    signer = _signer(tmp_path)
    sealed = _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger._records.purge(sealed.capsule_id)
    public = _public_pem(tmp_path, signer)
    code, out = _cli(capsys, "verify", "--store", sql, "--public-key-file", public)
    assert code == 0 and "1/1" in out


def test_log_holds_and_a_checkpointless_seal(sql, tmp_path, monkeypatch):
    signer = _signer(tmp_path)
    monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    sealed = _seal(sql, signer)
    logged = log(b"note", ledger=sql, operator="acme", developer="agent@v1", signer=signer)
    assert sealed.witness_outcome == logged.witness_outcome
    engine = HoldEngine(ledger_path=sql, signer=signer, cap_minor={"money.transfer": 10_000_000})
    assert engine.evaluate_and_reserve(_action(amount_minor=1_000, target="acct-1")).outcome == "allow"
    assert [r.record_class for r in _records(sql)] == [CAPSULE, "unsigned_capsule", CAPSULE]
    # An Ed25519 checkpoint signer covers what an ML-DSA signer sealed.
    with SqlLedger.open(sql, create=False) as ledger:
        checkpoint = ledger.publish_checkpoint(_signer(tmp_path, "EdDSA", name="cp"), force=True)
    assert checkpoint.mmr_size > 0


def test_a_disclosure_record_is_written_as_an_entry(sql, tmp_path):
    signer = _signer(tmp_path)
    sealed = _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(_signer(tmp_path, "EdDSA", name="cp"), force=True)
    disclose(sql, sealed.capsule_id, audience="auditor", payloads="selected", signer=signer)
    record = _records(sql)[-1]
    assert record.record_class == "entry" and record.artifacts == []
    assert json.loads(record.capsule)["kind"] == DISCLOSURE_RECORD_KIND


def test_a_disclosure_record_with_a_bad_signature_is_refused(sql, tmp_path):
    line, _ = _line(tmp_path, "EdDSA")
    forged = {
        "kind": DISCLOSURE_RECORD_KIND,
        "capsule_id": "ab" * 32,  # the signature is over another id
        "signature": line["signature"],
        "key_id": line["key_id"],
    }
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger(forged, sql)
    assert _records(sql) == []


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_signed_line_needs_its_key(sql, tmp_path, algorithm):
    line, signer = _line(tmp_path, algorithm)
    with pytest.raises(LedgerWriteError, match="envelope_key_unresolved.*keys="):
        append_to_ledger(line, sql)
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger(line, sql, keys=[_signer(tmp_path, algorithm, name="other").public_key])
    assert _records(sql) == []
    append_to_ledger(line, sql, keys=[signer.public_key])
    append_to_ledger(line, sql, keys=[signer.public_key])
    assert [r.record_class for r in _records(sql)] == [CAPSULE]
    assert read_ledger_entries(sql) == [line]


def _resigned(line, *, protected=None, signature=None):
    tag = cbor2.loads(bytes.fromhex(line["signature"]))
    head, unprotected, payload, sig = tag.value
    value = [head if protected is None else protected, unprotected, payload, sig if signature is None else signature]
    return {**line, "signature": cbor2.dumps(cbor2.CBORTag(18, value)).hex()}


@pytest.mark.parametrize(
    "broken",
    [
        lambda line: _resigned(line, signature=b"s" * 3309),
        lambda line: _resigned(line, protected=cbor2.dumps({1: -49.0}, canonical=True)),
        lambda line: _resigned(line, protected=b"\xff"),  # a header that does not decode
    ],
    ids=["bad-signature", "float-algorithm", "undecodable-header"],
)
def test_an_ml_dsa_envelope_that_does_not_verify_is_refused(sql, tmp_path, broken):
    line, signer = _line(tmp_path)
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger(broken(line), sql, keys=[signer.public_key])
    assert _records(sql) == []


def test_a_wrong_key_id_on_a_verifying_line_is_an_entry_as_for_ed25519(sql, tmp_path):
    line, signer = _line(tmp_path)
    with pytest.warns(UserWarning, match="would not rebuild"):
        append_to_ledger({**line, "key_id": "00" * 32}, sql, keys=[signer.public_key])
    assert [r.record_class for r in _records(sql)] == ["entry"]


def test_a_direct_append_keeps_the_key_the_ledger_was_given(sql, tmp_path):
    line, signer = _line(tmp_path)
    with SqlLedger.open(sql, trusted=[signer.public_key]) as ledger:
        assert ledger.append(_bare(line)).inserted
        assert not ledger.append(_bare(line)).inserted
    [record] = _records(sql)
    assert _names(record) == [PRODUCER_KEY]


def test_a_pinned_ledger_still_refuses_an_untrusted_signer(sql, tmp_path):
    line, signer = _line(tmp_path)
    other = _signer(tmp_path, name="other")
    with SqlLedger.open(sql, trusted=[other.public_key], keys=[signer.public_key]) as ledger:
        with pytest.raises(UntrustedSignerError):
            ledger.append(_bare(line))
        assert ledger.count() == 0


def test_the_reserved_name_is_only_for_the_signature_s_own_key(sql, tmp_path):
    line, signer = _line(tmp_path)
    wrong = Artifact(name=PRODUCER_KEY, state=PRESENT, content=_signer(tmp_path, name="other").public_key)
    ed25519, _ = _line(tmp_path, "EdDSA", name="ed")
    entry = Record("ab" * 32, b"x", b"", record_class="entry")
    with SqlLedger.open(sql, keys=[signer.public_key]) as ledger:
        # A correct key given by the caller does not cover a wrong stored one.
        with pytest.raises(InvalidError, match="is not the key"):
            ledger.append(dataclasses.replace(_bare(line), artifacts=[wrong]))
        with pytest.raises(InvalidError, match="is not the key"):
            ledger.append(dataclasses.replace(_bare(ed25519), artifacts=[wrong]))
        with pytest.raises(InvalidError, match="reserved"):
            ledger.append(dataclasses.replace(entry, artifacts=[wrong]))
        assert ledger.count() == 0


@pytest.mark.parametrize("algorithm", ["EdDSA", "ML-DSA-65"])
def test_the_reserved_name_cannot_be_written_empty(sql, tmp_path, algorithm):
    line, signer = _line(tmp_path, algorithm)
    empty = Artifact(name=PRODUCER_KEY, state="never_retained")
    with SqlLedger.open(sql, keys=[signer.public_key]) as ledger:
        with pytest.raises(InvalidError):
            ledger.append(dataclasses.replace(_bare(line), artifacts=[empty]))
        assert ledger.count() == 0


def test_after_a_purge_a_pinned_ledger_and_key_discovery_still_read(sql, tmp_path):
    first = _signer(tmp_path, name="first")
    second = _signer(tmp_path, name="second")
    purged = _seal(sql, first, 0)
    kept = _seal(sql, second, 1)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger._records.purge(purged.capsule_id)
    with SqlLedger.open(sql, create=False, trusted=[first.public_key, second.public_key]) as ledger:
        assert [json.loads(r.raw) for r in read_rows(ledger)] == [purged.capsule, kept.capsule]
    assert read_classified(sql, keys=[first.public_key])[1] == (second.public_key,)


def test_after_a_purge_the_record_reads_with_the_key_supplied(sql, tmp_path):
    signer = _signer(tmp_path)
    sealed = _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger._records.purge(sealed.capsule_id)
    _forget_keys(sql)
    with SqlLedger.open(sql, create=False) as ledger, pytest.raises(ArtifactError, match="envelope_key_unresolved"):
        ledger.get(sealed.capsule_id)
    with open_for_read(sql, keys=[signer.public_key]) as ledger:
        assert ledger.get(sealed.capsule_id).record_class == CAPSULE


def test_an_evidence_result_signed_with_ml_dsa_is_a_capsule(sql, tmp_path):
    from test_result_append import _record

    signer = _signer(tmp_path)
    for name in ("day-1", "day-2"):
        cited = _record(name)
        append_to_ledger({**json.loads(cited.capsule), "signature": cited.producer_envelope.hex()}, sql)
    original = _record("result")
    envelope, _ = signer.sign_envelope(bytes.fromhex(original.capsule_id))
    result = dataclasses.replace(original, producer_envelope=bytes.fromhex(envelope))
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        assert append_result(result, sql, keys=[signer.public_key]).appended
    assert _records(sql)[-1].record_class == CAPSULE
    assert read_ledger_entries(sql)[-1]["key_id"] == signer.key_id


def test_every_backend_stores_the_key_and_reopens_without_it(place, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    line, signer = _line(tmp_path)
    with place.open(keys=[signer.public_key]) as ledger:
        assert ledger.append(_bare(line)).inserted
    reopened = place.open()
    assert _names(reopened.get(line["capsule_id"])) == [PRODUCER_KEY]


def test_a_second_checkpoint_under_a_key_file_the_ledger_does_not_name(sql, tmp_path):
    signer = _signer(tmp_path, name="elsewhere")
    _seal(sql, signer, 1)
    with SqlLedger.open(sql, create=False) as ledger:
        assert ledger.publish_checkpoint(signer, force=True) is not None
    _seal(sql, signer, 2)
    # A fresh open, as after a restart, continues the chain from the first.
    with SqlLedger.open(sql, create=False) as ledger:
        assert ledger.publish_checkpoint(signer, force=True) is not None


def test_a_stamp_of_a_published_checkpoint_is_not_reported_corrupt(sql, tmp_path, capsys):
    signer = _signer(tmp_path)
    _seal(sql, signer)
    with SqlLedger.open(sql, create=False) as ledger:
        ledger.publish_checkpoint(signer, force=True)
    # The key file is not the ledger's default one: its public key is given.
    code, out = _cli(capsys, "verify", "--store", sql, "--public-key-file", _public_pem(tmp_path, signer))
    assert code == 0 and "INVALID" not in out and "malformed" not in out, out
