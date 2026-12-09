# SPDX-License-Identifier: Apache-2.0
"""ML-DSA-65 and ML-DSA-87 Producer Envelope signing (opt-in).

Every envelope is checked with agent-action-capsule's verifier, the one the
signing self-checks call. ``AAC_REPO`` (an agent-action-capsule checkout)
additionally runs its official ML-DSA envelope vectors.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import cbor2
import pytest
from agent_action_capsule import cosekey
from agent_action_capsule import producer_envelope as aac
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from capsule_emit import log as ledger_log
from capsule_emit import seal as ledger_seal
from capsule_emit import witness as witness_module
from capsule_emit.ledger import read_ledger
from capsule_emit.produce import (
    BuiltPayload,
    EnvelopeVerificationError,
    Input,
    SealInput,
    SigningIdentity,
    build,
    generate_signing_identity,
    new_mldsa65_signing_identity,
    new_mldsa87_signing_identity,
    seal,
    sign,
)
from capsule_emit.signing import (
    AuthorshipVerdict,
    LocalKeypairSigner,
    _key_id,
    verify_capsule_signature_tristate,
)

# ``capsule_emit.produce.sign`` names the function; this is the module.
produce_sign = sys.modules["capsule_emit.produce.sign"]
FIXTURE = Path(__file__).resolve().parents[2] / "go" / "testdata" / "producer-mldsa" / "envelopes.json"
CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
NAMES = {-49: "ML-DSA-65", -50: "ML-DSA-87"}
CAPSULE_ID = "ab" * 32
VARIANTS = [("ML-DSA-65", False), ("ML-DSA-87", False), ("ML-DSA-87", True)]


def _cose_key(alg: int, public_key: bytes) -> cosekey.Key:
    return cosekey.Key(cosekey.KTY_AKP, alg, 0, public_key)


def _identity(algorithm: str, cnsa2: bool, seed: bytes = b"\x01" * 32) -> SigningIdentity:
    if algorithm == "ML-DSA-65":
        return new_mldsa65_signing_identity(seed)
    return new_mldsa87_signing_identity(seed, cnsa2=cnsa2)


def _built():
    return build(
        Input(
            action_type="fyi",
            operator="operator.example",
            developer="developer.example",
            action_id="act-1",
            timestamp="2026-12-06T00:00:00Z",
        )
    )


def _assert_only_own_key_verifies(capsule_id: str, envelope: bytes, alg: int, public_key: bytes) -> None:
    result = aac.verify_producer_envelope(capsule_id, envelope, [_cose_key(alg, public_key)])
    assert result.ok and result.signature_checked, result.findings
    assert (result.alg, result.public_key) == (alg, public_key)
    other_class = mldsa.MLDSA65PrivateKey if alg == -49 else mldsa.MLDSA87PrivateKey
    other = other_class.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for keys in ([_cose_key(alg, other)], None):
        refused = aac.verify_producer_envelope(capsule_id, envelope, keys)
        assert not refused.ok
        assert [f.code for f in refused.findings] == ["envelope_key_unresolved"]


@pytest.mark.parametrize("algorithm,cnsa2", VARIANTS)
def test_produce_sign_verifies_with_the_aac_verifier(algorithm, cnsa2):
    identity = _identity(algorithm, cnsa2)
    assert NAMES[identity.alg] == algorithm
    assert identity.key_id == cosekey.thumbprint(
        _cose_key(identity.alg, identity.public_key), "sha384" if cnsa2 else "sha256"
    )
    built = _built()
    envelope = sign(built, identity)
    _assert_only_own_key_verifies(built.capsule_id, envelope, identity.alg, identity.public_key)


def test_seal_takes_an_mldsa_identity():
    identity = new_mldsa65_signing_identity(mldsa.MLDSA65PrivateKey.generate())
    result = seal(
        SealInput(
            capsule=Input(
                action_type="fyi",
                operator="operator.example",
                developer="developer.example",
                action_id="act-2",
                timestamp="2026-12-06T00:00:00Z",
            ),
            payload={"ok": True},
            identity=identity,
        )
    )
    _assert_only_own_key_verifies(result.capsule_id, result.envelope, -49, identity.public_key)


def test_ed25519_identity_keeps_the_raw_key_as_kid():
    identity = generate_signing_identity()
    assert identity.alg == -8
    assert identity.key_id == identity.public_key


def test_identity_refusals():
    with pytest.raises(ValueError, match="32 bytes"):
        new_mldsa65_signing_identity(b"short")
    with pytest.raises(TypeError, match="ML-DSA-65"):
        new_mldsa65_signing_identity(mldsa.MLDSA87PrivateKey.generate())
    with pytest.raises(TypeError, match="ML-DSA-87"):
        new_mldsa87_signing_identity("seed")
    with pytest.raises(TypeError, match="private key"):
        SigningIdentity(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(ValueError, match="CNSA 2.0"):
        SigningIdentity(mldsa.MLDSA65PrivateKey.generate(), cnsa2=True)


@pytest.mark.parametrize("entry", ["produce", "local"])
def test_self_check_refuses_an_unchecked_signature(entry, tmp_path, monkeypatch):
    """A runtime that cannot check ML-DSA must not hand out the envelope."""

    def unchecked(capsule_id, data, keys=None):
        return aac.VerificationResult(capsule_id=capsule_id, signature_checked=False)

    monkeypatch.setattr(aac, "verify_producer_envelope", unchecked)
    with pytest.raises(EnvelopeVerificationError):
        if entry == "produce":
            sign(_built(), _identity("ML-DSA-65", False))
        else:
            LocalKeypairSigner(tmp_path / "k.pem", algorithm="ML-DSA-65").sign_envelope(bytes.fromhex(CAPSULE_ID))


@pytest.mark.parametrize("algorithm,cnsa2", VARIANTS)
def test_local_signer_persists_and_signs(algorithm, cnsa2, tmp_path):
    path = tmp_path / "key.pem"
    created = LocalKeypairSigner(path, algorithm=algorithm, cnsa2=cnsa2)
    assert path.stat().st_mode & 0o777 == 0o600
    reloaded = LocalKeypairSigner(path, cnsa2=cnsa2)
    assert (reloaded.algorithm, reloaded.key_id, reloaded.public_key) == (algorithm, created.key_id, created.public_key)

    envelope_hex, key_id = reloaded.sign_envelope(bytes.fromhex(CAPSULE_ID))
    assert key_id == reloaded.key_id
    assert len(bytes.fromhex(key_id)) == (48 if cnsa2 else 32)
    alg = {"ML-DSA-65": -49, "ML-DSA-87": -50}[algorithm]
    _assert_only_own_key_verifies(CAPSULE_ID, bytes.fromhex(envelope_hex), alg, reloaded.public_key)


def test_local_signer_default_stays_ed25519(tmp_path):
    signer = LocalKeypairSigner(tmp_path / "key.pem")
    assert signer.algorithm == "EdDSA"
    assert signer.key_id == signer.public_key.hex()


def test_local_signer_refusals_write_no_key(tmp_path):
    path = tmp_path / "key.pem"
    with pytest.raises(ValueError, match="algorithm must be one of"):
        LocalKeypairSigner(path, algorithm="ML-DSA-44")
    for algorithm in (None, "EdDSA", "ML-DSA-65"):
        with pytest.raises(ValueError, match="CNSA 2.0"):
            LocalKeypairSigner(path, algorithm=algorithm, cnsa2=True)
    assert not path.exists()


def test_local_signer_refuses_a_different_or_unusable_key_file(tmp_path):
    path = tmp_path / "key.pem"
    LocalKeypairSigner(path)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="holds an EdDSA key"):
        LocalKeypairSigner(path, algorithm="ML-DSA-65")
    assert path.read_bytes() == before

    other = tmp_path / "ec.pem"
    other.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    with pytest.raises(ValueError, match="cannot sign a Producer Envelope"):
        LocalKeypairSigner(other)


@pytest.mark.parametrize("algorithm,cnsa2", VARIANTS)
def test_rotation_keeps_the_algorithm_and_profile(algorithm, cnsa2, tmp_path):
    path = tmp_path / "key.pem"
    signer = LocalKeypairSigner(path, algorithm=algorithm, cnsa2=cnsa2)
    old_public, old_key_id = signer.public_key, signer.key_id
    record = signer.rotate()
    assert (record.old_key_id, record.new_key_id) == (old_key_id, signer.key_id)
    assert signer.algorithm == algorithm and signer.key_id != old_key_id
    assert len(bytes.fromhex(signer.key_id)) == (48 if cnsa2 else 32)
    assert LocalKeypairSigner(path, cnsa2=cnsa2).key_id == signer.key_id
    public_class = mldsa.MLDSA65PublicKey if algorithm == "ML-DSA-65" else mldsa.MLDSA87PublicKey
    public_class.from_public_bytes(old_public).verify(
        bytes.fromhex(record.binding_signature), record.new_key_id.encode("ascii")
    )


def test_failed_rotation_leaves_the_signer_on_the_persisted_key(tmp_path, monkeypatch):
    path = tmp_path / "key.pem"
    signer = LocalKeypairSigner(path, algorithm="ML-DSA-65")
    key_id, stored = signer.key_id, path.read_bytes()

    def fail(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk full"):
        signer.rotate()
    assert (signer.key_id, path.read_bytes()) == (key_id, stored)
    assert signer.sign(b"x")[1] == key_id
    assert list(tmp_path.iterdir()) == [path]


def test_concurrent_rotations_form_one_chain(tmp_path):
    signer = LocalKeypairSigner(tmp_path / "key.pem")
    first = signer.key_id
    records = []
    threads = [threading.Thread(target=lambda: records.append(signer.rotate())) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    successor = {record.old_key_id: record.new_key_id for record in records}
    key_id = first
    for _ in range(8):
        key_id = successor.pop(key_id)
    assert not successor and key_id == signer.key_id


def test_mldsa_records_need_the_key_to_verify(tmp_path, monkeypatch):
    """The limitation of capsule-emit's own readers (capsule-emit#630): they
    pass no candidate key. agent-action-capsule accepts the record with it."""
    monkeypatch.chdir(tmp_path)
    signer = LocalKeypairSigner(tmp_path / "key.pem", algorithm="ML-DSA-65")
    capsule = ledger_seal({"amount": 1}, signer=signer, anchor=False, witness=False).capsule
    assert capsule["key_id"] == signer.key_id
    verdict, _ = verify_capsule_signature_tristate(capsule)
    assert verdict is AuthorshipVerdict.INVALID
    assert aac.verify_record_signature(capsule, [_cose_key(-49, signer.public_key)]) == (aac.AUTHORED, [])


@pytest.mark.parametrize("mode", [True, "stub"])
@pytest.mark.parametrize("verb", ["seal", "log"])
def test_required_witness_refuses_mldsa_before_appending(verb, mode, tmp_path, monkeypatch):
    """capsule-emit#630: no ML-DSA checkpoint can be witnessed, so a caller
    that requires a witness gets no record at all."""
    monkeypatch.chdir(tmp_path)
    if mode == "stub":
        monkeypatch.setenv("CAPSULE_WITNESS", "stub")
    signer = LocalKeypairSigner(tmp_path / "key.pem", algorithm="ML-DSA-65")
    call = (lambda **kw: ledger_seal({"amount": 1}, anchor=False, **kw)) if verb == "seal" else (
        lambda **kw: ledger_log(b"line", **kw)
    )
    with pytest.raises(ValueError, match="Nothing was appended"):
        call(
            signer=signer,
            ledger="ledger/",
            witness=None if mode == "stub" else True,
            witness_url="http://127.0.0.1:1",
            require_witness=True,
        )
    assert not Path("ledger").exists() or list(read_ledger("ledger/")) == []


def test_mldsa_checkpoint_is_not_witnessed(tmp_path, monkeypatch):
    """Without require_witness the record is kept; its due checkpoint has no
    COSE form (the key is not Ed25519), so nothing is sent to the witness."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    sent = []
    url = "http://127.0.0.1:1/mldsa-checkpoint"  # this test's own, so other tests' workers do not count
    monkeypatch.setattr(witness_module, "_register_with", lambda cose, to, *args, **kwargs: sent.append(to))
    signer = LocalKeypairSigner(tmp_path / "key.pem", algorithm="ML-DSA-65")
    before = set(threading.enumerate())
    with pytest.warns(RuntimeWarning, match="COSE-wire checkpoint serialization.*Ed25519"):
        ledger_seal(
            {"amount": 1}, signer=signer, ledger="ledger/", anchor=False, witness=True, witness_url=url
        )
        for thread in set(threading.enumerate()) - before:
            thread.join(timeout=30)
    assert url not in sent
    assert len(list(read_ledger("ledger/"))) == 1


def test_required_witness_refusal_comes_before_signing(tmp_path, monkeypatch):
    signer = LocalKeypairSigner(tmp_path / "key.pem", algorithm="ML-DSA-65")
    monkeypatch.setattr(signer, "sign_envelope", lambda payload: pytest.fail("signed a refused record"))
    with pytest.raises(ValueError, match="Nothing was appended"):
        ledger_seal({"amount": 1}, signer=signer, ledger=str(tmp_path / "ledger") + "/", require_witness=True)


def test_best_effort_log_keeps_its_entry_when_the_key_is_unreadable(tmp_path):
    """log() appends an unsigned entry; a broken key file must not lose it."""
    key = tmp_path / "key.pem"
    key.write_text("not a key")
    ledger = str(tmp_path / "ledger") + "/"
    with pytest.raises(ValueError):
        ledger_log(b"line", ledger=ledger, signing_key_path=key, witness=False)
    assert len(list(read_ledger(ledger))) == 1


def _produce_envelope(identity: SigningIdentity, capsule_id: str) -> bytes:
    """``produce.sign`` over a fixed Capsule ID: it signs only a built Capsule,
    so the fixture's ID stands in for one past the Capsule checks."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(produce_sign, "verify_capsule", lambda data: SimpleNamespace(capsule_id=capsule_id))
        return sign(BuiltPayload(capsule_id=capsule_id, value={}, json=b"{}"), identity)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_cross_runtime_bytes_and_verification(case, tmp_path):
    """Python signs the same protected header, payload and Sig_structure as Go
    for one key and Capsule ID, and verifies the envelope Go produced."""
    algorithm = NAMES[case["alg"]]
    identity = _identity(algorithm, case["cnsa2"], bytes.fromhex(case["seed_hex"]))
    assert identity.key_id.hex() == case["kid_hex"]
    path = tmp_path / "key.pem"
    path.write_bytes(identity._private_key_pem())
    ours = bytes.fromhex(
        LocalKeypairSigner(path, cnsa2=case["cnsa2"]).sign_envelope(bytes.fromhex(case["capsule_id"]))[0]
    )
    produced = _produce_envelope(identity, case["capsule_id"])
    for envelope in (ours, produced, bytes.fromhex(case["go_envelope_hex"])):
        protected, unprotected, payload, _signature = cbor2.loads(envelope).value
        assert protected.hex() == case["protected_hex"]
        assert dict(unprotected) == {}
        assert payload.hex() == case["capsule_id"]
        assert cbor2.dumps(["Signature1", protected, b"", payload]).hex() == case["sig_structure_hex"]
        _assert_only_own_key_verifies(case["capsule_id"], envelope, case["alg"], identity.public_key)


def test_official_vectors():
    repository = os.environ.get("AAC_REPO")
    if not repository:
        pytest.skip("AAC_REPO is not set; the Go tests run these vectors in CI")
    corpus = json.loads((Path(repository) / "vectors/pq-mldsa/envelope/vectors.json").read_text(encoding="utf-8"))
    assert len(corpus["cases"]) == corpus["count"]
    derived = 0
    for case in corpus["cases"]:
        envelope = bytes.fromhex(case["envelope"])
        keys = [cosekey.parse(bytes.fromhex(k)) for k in case["keys"]]
        result = aac.verify_producer_envelope(case["capsule_id"], envelope, keys)
        assert result.ok is case["expected"]["ok"], case["name"]
        assert [f.code for f in result.findings] == case["expected"]["finding_codes"], case["name"]
        if result.ok and result.alg != -8:
            # capsule-emit derives the vector's kid from its public key.
            assert _key_id(NAMES[result.alg], result.public_key, cnsa2=len(result.kid) == 48) == result.kid
            derived += 1
    assert derived == 3


@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87"])
def test_a_sql_ledger_refuses_an_mldsa_signer_and_writes_nothing(tmp_path, monkeypatch, algorithm):
    """The store cannot verify ML-DSA yet (capsule-emit#630) and would keep the line as an
    unauthenticated ``entry`` for good, so seal() refuses before signing or appending."""
    from capsule_emit.sql_ledger import SqlLedger

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "sql"
    with SqlLedger.open(path):
        pass
    signer = LocalKeypairSigner(str(tmp_path / "key"), algorithm=algorithm)
    refused = f"{algorithm} signer cannot write a SQL ledger.*capsule-emit#630.*Sign with Ed25519"
    with pytest.raises(ValueError, match=refused):
        ledger_seal(
            {"n": 1}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path, signer=signer
        )
    with pytest.raises(ValueError, match=refused):
        ledger_log(b"note", ledger=path, operator="acme", developer="agent@v1", signer=signer)
    with SqlLedger.open(path, create=False) as ledger:
        assert list(ledger.entries(0, 10)) == []


def test_an_ed25519_signer_and_a_flat_ledger_are_unaffected_by_the_sql_refusal(tmp_path, monkeypatch):
    from capsule_emit.sql_ledger import SqlLedger

    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    path = tmp_path / "sql"
    with SqlLedger.open(path):
        pass
    ed = LocalKeypairSigner(str(tmp_path / "ed"))
    ledger_seal({"n": 1}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path, signer=ed)
    with SqlLedger.open(path, create=False) as ledger:
        assert [p.record.record_class for p in ledger.entries(0, 10)] == ["capsule"]
    mldsa = LocalKeypairSigner(str(tmp_path / "pq"), algorithm="ML-DSA-65")
    flat = tmp_path / "flat.jsonl"
    ledger_seal({"n": 2}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=flat, signer=mldsa)
    assert len(read_ledger(flat)) == 1
