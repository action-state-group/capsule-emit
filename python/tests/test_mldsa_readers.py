# SPDX-License-Identifier: Apache-2.0
"""capsule-emit's own readers verify ML-DSA records when the caller supplies
the producer's public key (capsule-emit#630). A supplied key resolves a
signature; only ``trusted`` authorizes."""
from __future__ import annotations

import hashlib
import json

import pytest
from agent_action_capsule import cosekey
from cll.log.memory import MemoryStore
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from scitt_cose.cose_sign1 import sign_sign1
from test_disclose import _clean_witness_state, _stamp_count, _wait_for, stub_ts  # noqa: F401, F811

from capsule_emit import seal
from capsule_emit.artifact.jsonl import JsonlArtifactStore
from capsule_emit.artifact.memory import MemoryArtifactStore
from capsule_emit.artifact.record import (
    PRESENT,
    Artifact,
    InvalidError,
    Record,
    UntrustedSignerError,
    verify,
)
from capsule_emit.cli import main
from capsule_emit.disclose import disclose, verify_disclosure
from capsule_emit.keys import checked_keys, load_public_key
from capsule_emit.legacy_ledger import LegacyLedger, checked_record
from capsule_emit.permalink import check_capsules
from capsule_emit.produce import EnvelopeVerificationError, verify_envelope
from capsule_emit.record_proof import record_proof, verify_record_proof
from capsule_emit.signing import (
    AuthorshipVerdict,
    LocalKeypairSigner,
    verify_capsule_signature_tristate,
    verify_store_signed,
)
from capsule_emit.store_backed_ledger import (
    STATEMENT,
    EnvelopeError,
    Ledger,
    StatementInvalidError,
    check_statement_matches,
    import_flat,
)

NAMESPACE = "mldsa-readers"
VARIANTS = [("ML-DSA-65", False), ("ML-DSA-87", False), ("ML-DSA-87", True)]


@pytest.fixture(autouse=True)
def _cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _signer(tmp_path, algorithm="ML-DSA-65", cnsa2=False, name="key.pem"):
    return LocalKeypairSigner(tmp_path / name, algorithm=algorithm, cnsa2=cnsa2)


def _sealed(signer, amount=1, **kw):
    return seal({"amount": amount}, signer=signer, anchor=False, witness=False, **kw).capsule


def _record(capsule):
    return checked_record(capsule["capsule_id"], capsule, keys=_keys_of(capsule))


_KEYS: dict[str, bytes] = {}


def _keys_of(capsule):
    return (_KEYS[capsule["key_id"]],)


def _remember(signer):
    _KEYS[signer.key_id] = signer.public_key
    return signer


def _statement(signer, capsule_id, key=None):
    pem = (key or signer._private_key).private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return sign_sign1(
        json.dumps({"capsule_id": capsule_id}).encode(),
        alg=signer.algorithm,
        private_key_pem=pem,
        protected={},
        unprotected={},
    )


@pytest.mark.parametrize("algorithm,cnsa2", VARIANTS)
def test_verdict_with_missing_right_wrong_and_tampered_keys(tmp_path, algorithm, cnsa2):
    signer = _signer(tmp_path, algorithm, cnsa2)
    other = _signer(tmp_path, algorithm, cnsa2, name="other.pem")
    capsule = _sealed(signer)
    assert len(bytes.fromhex(capsule["key_id"])) == (48 if cnsa2 else 32)

    def verdict(record, keys):
        return verify_capsule_signature_tristate(record, keys=keys)[0]

    assert verdict(capsule, [signer.public_key]) is AuthorshipVerdict.AUTHORED
    assert verdict(capsule, [other.public_key, signer.public_key]) is AuthorshipVerdict.AUTHORED
    assert verdict(capsule, []) is AuthorshipVerdict.INVALID
    assert verdict(capsule, [other.public_key]) is AuthorshipVerdict.INVALID
    assert verdict({**capsule, "key_id": other.key_id}, [signer.public_key]) is AuthorshipVerdict.INVALID
    envelope = bytes.fromhex(capsule["signature"])
    assert verify_envelope(capsule["capsule_id"], envelope, keys=[signer.public_key]).ok
    with pytest.raises(EnvelopeVerificationError):
        verify_envelope(capsule["capsule_id"], envelope, keys=[other.public_key])
    assert verify_store_signed([capsule], require_signature=True, keys=[signer.public_key])[0].ok
    assert not verify_store_signed([capsule])[0].ok
    assert check_capsules([capsule], keys=[signer.public_key])[0].ok


def test_a_key_that_is_not_an_ed25519_or_mldsa_65_87_key_is_refused(tmp_path):
    capsule = _sealed(_signer(tmp_path))
    with pytest.raises(ValueError):
        verify_capsule_signature_tristate(capsule, keys=[b"\x00" * 1312])  # ML-DSA-44
    with pytest.raises(InvalidError):
        MemoryArtifactStore(NAMESPACE, [b"\x00" * 1312])


def test_without_an_mldsa_backend_nothing_passes(tmp_path, monkeypatch):
    signer = _signer(tmp_path)
    capsule = _sealed(signer)

    def unavailable(*args, **kwargs):
        raise cosekey.BackendUnavailable("no ML-DSA backend")

    monkeypatch.setattr(cosekey, "verify", unavailable)
    verdict, messages = verify_capsule_signature_tristate(capsule, keys=[signer.public_key])
    assert verdict is AuthorshipVerdict.INVALID
    assert "not checked" in messages[0]
    result = verify_store_signed([capsule], require_signature=True, keys=[signer.public_key])[0]
    assert not result.ok
    with pytest.raises(InvalidError, match="not checked"):
        checked_record(capsule["capsule_id"], capsule, keys=(signer.public_key,))


def test_a_record_signed_before_a_rotation_verifies_with_the_old_key(tmp_path):
    signer = _signer(tmp_path)
    first = _sealed(signer, 1)
    old = signer.public_key
    signer.rotate()
    second = _sealed(signer, 2)
    assert all(r.ok for r in verify_store_signed([first, second], keys=[old, signer.public_key]))
    assert [r.ok for r in verify_store_signed([first, second], keys=[signer.public_key])] == [False, True]


def test_artifact_stores_authorize_with_trusted_and_resolve_with_keys(tmp_path):
    signer = _remember(_signer(tmp_path))
    other = _signer(tmp_path, name="other.pem")
    record = _record(_sealed(signer))
    store = JsonlArtifactStore(tmp_path / "artifacts.jsonl", NAMESPACE, [signer.public_key])
    store.init()
    store.put(record)
    reopened = JsonlArtifactStore(tmp_path / "artifacts.jsonl", NAMESPACE, [signer.public_key])
    assert reopened.get(record.capsule_id).producer_envelope == record.producer_envelope

    # A resolving key authorizes nothing.
    untrusting = MemoryArtifactStore(NAMESPACE, [other.public_key], keys=[signer.public_key])
    untrusting.init()
    with pytest.raises(UntrustedSignerError):
        untrusting.put(record)
    anyone = MemoryArtifactStore(NAMESPACE, any_signer=True, keys=[signer.public_key])
    anyone.init()
    anyone.put(record)
    with pytest.raises(InvalidError):
        verify(record, [], any_signer=True)
    with pytest.raises(UntrustedSignerError):
        verify(record, [other.public_key], keys=[signer.public_key])


def _forget_keys(ledger):
    """A reader never given the signer's public key: sealing keeps it beside the
    ledger, so the file is taken away."""
    from capsule_emit import signing
    from capsule_emit.keys import public_key_path

    public_key_path(signing._default_key_path(ledger)).unlink(missing_ok=True)


def test_legacy_ledger_get_and_put(tmp_path):
    signer = _remember(_signer(tmp_path))
    capsule = _sealed(signer, ledger="flat.jsonl")
    _forget_keys("flat.jsonl")
    with pytest.raises(InvalidError):
        LegacyLedger("flat.jsonl").get(capsule["capsule_id"])
    record = LegacyLedger("flat.jsonl", keys=(signer.public_key,)).get(capsule["capsule_id"])
    trusting = LegacyLedger("copy", trusted=[signer.public_key])
    trusting.put(record)
    assert trusting.get(record.capsule_id).producer_envelope == record.producer_envelope


def _stores(trusted):
    artifacts = MemoryArtifactStore(NAMESPACE, trusted)
    artifacts.init()
    return MemoryStore(), artifacts


@pytest.mark.parametrize("algorithm,cnsa2", VARIANTS)
def test_store_backed_ledger_appends_reopens_and_imports(tmp_path, algorithm, cnsa2):
    signer = _remember(_signer(tmp_path, algorithm, cnsa2))
    keys = [signer.public_key]
    capsule = _sealed(signer, ledger="flat.jsonl")
    statement = _statement(signer, capsule["capsule_id"])

    log, artifacts = _stores(keys)
    ledger, _ = Ledger.open_stores(log, artifacts, keys=keys)
    ledger.append(capsule, statement)
    reopened, _ = Ledger.open_stores(log, artifacts, keys=keys)
    assert reopened.lookup(capsule["capsule_id"]).capsule["key_id"] == signer.key_id
    with pytest.raises(EnvelopeError):
        Ledger.open_stores(log, artifacts)  # no key to resolve the record with

    imported, _ = import_flat("flat.jsonl", *_stores(keys), keys=keys)
    assert imported.chain_head == capsule["capsule_id"]


def test_store_backed_ledger_refuses_wrong_statement_and_missing_key(tmp_path):
    signer = _remember(_signer(tmp_path))
    other = _signer(tmp_path, name="other.pem")
    capsule = _sealed(signer)
    wrong = _statement(signer, capsule["capsule_id"], other._private_key)
    keys = [signer.public_key]
    assert check_statement_matches(capsule, capsule["capsule_id"], wrong, keys=keys) is not None
    log, artifacts = _stores(keys)
    ledger, _ = Ledger.open_stores(log, artifacts, keys=keys)
    with pytest.raises(StatementInvalidError):
        ledger.append(capsule, wrong)
    unkeyed, _ = Ledger.open_stores(*_stores(keys), require_statements=False)
    with pytest.raises(EnvelopeError):
        unkeyed.append_record(_record(capsule))


def test_append_record_carries_a_statement(tmp_path):
    signer = _remember(_signer(tmp_path))
    capsule = _sealed(signer)
    base = _record(capsule)
    content = _statement(signer, base.capsule_id)
    attached = Artifact(STATEMENT, PRESENT, "", content, hashlib.sha256(content).hexdigest())
    keys = [signer.public_key]
    ledger, _ = Ledger.open_stores(*_stores(keys), keys=keys)
    _, appended = ledger.append_record(Record(base.capsule_id, base.capsule, base.producer_envelope, [attached]))
    assert appended
    assert ledger.lookup(base.capsule_id).capsule["key_id"] == signer.key_id


def test_record_proof_and_disclosure(tmp_path, stub_ts, monkeypatch):  # noqa: F811
    """The checkpoint here is an Ed25519 producer's: the pinned CLL 0.10 checks
    no ML-DSA checkpoint signature."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    signer = _signer(tmp_path)
    keys = [signer.public_key]
    path = tmp_path / "ledger.jsonl"
    capsule = seal({"amount": 1}, signer=signer, ledger=path, anchor=False, witness=False).capsule
    seal({"amount": 2}, ledger=path, anchor=False, witness_url=stub_ts[0])
    seal({"amount": 3}, ledger=path, anchor=False, witness_url=stub_ts[0])
    assert _wait_for(lambda: _stamp_count(path) >= 1)

    proof = record_proof(path, capsule["capsule_id"])
    ok, errors = verify_record_proof(proof, keys=keys)
    assert ok, errors
    assert not verify_record_proof(proof)[0]
    disclosure = disclose(path, capsule["capsule_id"], audience="auditor", signer=signer, payloads="selected")
    ok, errors = verify_disclosure(disclosure, keys=iter(keys))
    assert ok, errors
    assert not verify_disclosure(disclosure)[0]


def test_cli_verify_takes_public_key_files(tmp_path, capsys):
    signer = _signer(tmp_path)
    _sealed(signer, ledger="ledger")
    _forget_keys("ledger")
    (tmp_path / "pub.pem").write_bytes(
        signer._private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    def run(*argv):
        return main(["verify", "--store", "ledger", "--require-signature", *argv])

    assert run() == 1
    assert "--public-key-file" in capsys.readouterr().out
    assert run("--public-key-file", "pub.pem") == 0
    assert run("--public-key-file", "missing.pem") == 1


def test_import_flat_takes_keys_from_an_iterator(tmp_path):
    signer = _signer(tmp_path)
    capsule = _sealed(signer, ledger="flat.jsonl")
    keys = [signer.public_key]
    imported, _ = import_flat("flat.jsonl", *_stores(keys), keys=iter(keys))
    assert imported.chain_head == capsule["capsule_id"]


def test_reopening_without_the_key_does_not_index_a_record_with_no_key_id(tmp_path):
    signer = _signer(tmp_path)
    _sealed(signer, ledger="flat.jsonl")
    log, artifacts = _stores([signer.public_key])
    import_flat("flat.jsonl", log, artifacts, keys=[signer.public_key])
    with pytest.raises(EnvelopeError, match="does not resolve"):
        Ledger.open_stores(log, artifacts, linear=False, require_statements=False)


def test_a_pem_that_is_not_a_signing_key_is_refused(tmp_path):
    pem = X25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "x25519.pem").write_bytes(pem)
    with pytest.raises(ValueError, match="x25519.pem"):
        load_public_key("x25519.pem")


@pytest.mark.parametrize("key", [1952, None, "a" * 32])
def test_a_key_that_is_not_bytes_is_a_value_error(key):
    with pytest.raises(ValueError, match="bytes"):
        checked_keys([key])


def test_artifact_verify_refuses_a_malformed_resolution_key(tmp_path):
    record = _record(_sealed(_remember(_signer(tmp_path))))
    with pytest.raises(InvalidError):
        verify(record, [], any_signer=True, keys=[b"x"])
