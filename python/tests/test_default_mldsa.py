# SPDX-License-Identifier: Apache-2.0
"""A fresh install, with nothing chosen: records and checkpoints are signed
ML-DSA-65, and capsule-emit's own readers and a witness accept them."""
from __future__ import annotations

import base64
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from _stub_receipt import build_stub_receipt_b64
from cll.checkpoint import verify_checkpoint_cose_offline
from cll.checkpoint.sigprofile import TrustedKey
from test_disclose import _clean_witness_state, _stamp_count, _wait_for  # noqa: F401

from capsule_emit import log, read_ledger, seal
from capsule_emit.cli import main
from capsule_emit.disclose import disclose, verify_disclosure
from capsule_emit.evidence_file import check_evidence_file
from capsule_emit.keys import ledger_public_keys, load_public_keys, public_key_path
from capsule_emit.record_proof import record_proof, verify_record_proof
from capsule_emit.signing import LocalKeypairSigner, verify_store_signed
from capsule_emit.witness import WitnessRequiredError

pytestmark = pytest.mark.default_algorithm


class _Witness(BaseHTTPRequestHandler):
    """Accepts a checkpoint as a witness does for a log it has no key
    registered for: an ML-DSA statement verifies only under the key sent in
    ``Checkpoint-Key``."""

    accepted: list = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        sent = self.headers.get("Checkpoint-Key")
        checked = verify_checkpoint_cose_offline(body)
        if not checked.ok and sent:
            import cbor2

            protected = cbor2.loads(cbor2.loads(body).value[0])
            log_id = protected[15][1]
            key = base64.urlsafe_b64decode(sent + "=" * (-len(sent) % 4))
            checked = verify_checkpoint_cose_offline(body, trusted_keys=[TrustedKey(log_id, protected[1], key)])
        if not checked.ok:
            self.send_response(400)
            self.end_headers()
            return
        type(self).accepted.append((body, sent))
        entry_hash = hashlib.sha256(bytes.fromhex(checked.decoded.to_checkpoint_record().digest())).hexdigest()
        reply = json.dumps({
            "entry_hash": entry_hash, "leaf_index": 0, "tree_size": 1,
            "receipt_b64": build_stub_receipt_b64(entry_hash),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


@pytest.fixture()
def witness_url():
    _Witness.accepted = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Witness)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(autouse=True)
def _cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def _seal(amount, **kw):
    kw.setdefault("witness", False)
    return seal({"amount": amount}, action=f"a{amount}", operator="acme", ledger="ledger/", anchor=False, **kw)


def _cli(capsys, *argv):
    code = main([str(a) for a in argv])
    return code, capsys.readouterr().out


def test_a_default_record_is_ml_dsa_and_the_readers_accept_it(capsys):
    sealed = _seal(1)
    logged = log(b"note", ledger="ledger/", operator="acme", developer="agent@v1")
    (public,) = ledger_public_keys("ledger/")
    assert len(public) == 1952  # ML-DSA-65
    records = [r for r in read_ledger("ledger/") if r["capsule_id"] == sealed.capsule_id]
    assert verify_store_signed(records, keys=[public])[0].ok
    assert not verify_store_signed(records)[0].ok  # a library caller passes the key
    for argv in (("verify", "--store", "ledger/"), ("status", "ledger/", "--offline"),
                 ("ledger", "view", "ledger/"), ("evidence", "--ledger", "ledger/", "--no-viewer-link")):
        code, out = _cli(capsys, *argv)
        # The log() entry is unsigned by design; nothing else is unverified.
        assert code == 0 and "INVALID  [" not in out and "envelope_key_unresolved" not in out, (argv, out)
    assert logged.capsule_id


def test_verify_names_the_key_by_thumbprint(capsys):
    sealed = _seal(1)
    code, out = _cli(capsys, "verify", "--store", "ledger/")
    assert code == 0
    assert f"key thumbprint {sealed.capsule['key_id']}: signature verifies against a key supplied with the record" in out
    assert "not who signed them" in out


def test_records_before_and_after_a_rotation_both_verify(capsys):
    _seal(1)
    LocalKeypairSigner("ledger.signing_key.pem").rotate()
    from capsule_emit import signing

    signing._cache.clear()
    _seal(2)
    assert len(load_public_keys(public_key_path("ledger.signing_key.pem"))) == 2
    code, out = _cli(capsys, "verify", "--store", "ledger/", "--require-signature")
    assert code == 0 and "2/2" in out, out


def test_the_public_key_file_holds_no_private_key():
    _seal(1)
    LocalKeypairSigner("ledger.signing_key.pem").rotate()
    text = public_key_path("ledger.signing_key.pem").read_text()
    assert "PRIVATE" not in text and text.count("BEGIN PUBLIC KEY") == 2


def test_a_checkpoint_is_witnessed_and_proves_a_record(monkeypatch, witness_url):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "2")
    first = _seal(1, witness=True, witness_url=witness_url)
    _seal(2, witness=True, witness_url=witness_url)
    _seal(3, witness=True, witness_url=witness_url)
    assert _wait_for(lambda: _Witness.accepted and _stamp_count("ledger/") >= 1)
    statement, sent = _Witness.accepted[0]
    assert sent and not verify_checkpoint_cose_offline(statement).ok  # ML-DSA, not self-carried

    keys = ledger_public_keys("ledger/")
    proof = record_proof("ledger/", first.capsule_id)
    ok, errors = verify_record_proof(proof, keys=keys)
    assert ok, errors
    assert not verify_record_proof(proof)[0]
    shown = disclose("ledger/", first.capsule_id, audience="auditor", payloads="selected")
    ok, errors = verify_disclosure(shown, keys=keys)
    assert ok, errors


def test_a_required_witness_receipt_is_obtained(witness_url):
    result = _seal(1, witness=True, witness_url=witness_url, require_witness=True)
    assert result.witness_outcome == "witness_receipt_obtained"
    assert _Witness.accepted[0][1]


def test_the_rekor_binding_takes_no_ml_dsa_checkpoint(witness_url):
    """Rekor entries are Ed25519 here. An ML-DSA checkpoint is refused for that
    witness, and a requirement is met only by another witness's receipt."""
    rekor = "rekor+http://127.0.0.1:1"
    with pytest.raises(WitnessRequiredError):
        _seal(1, witness=True, witness_url=rekor, require_witness=True)
    result = _seal(2, witness=True, witness_url=[rekor, witness_url], require_witness=True)
    assert result.witness_outcome == "witness_receipt_obtained"
    assert _Witness.accepted


def _bundle_of_a_default_ledger(tmp_path, capsys, monkeypatch, witness_url):
    """A default (ML-DSA-65) ledger whose checkpoint is ML-DSA too, bundled."""
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    sealed = _seal(1, witness=True, witness_url=witness_url)
    assert _wait_for(lambda: _stamp_count("ledger/") >= 1)
    out = tmp_path / "b.json"
    code = main(["bundle", "ledger/", "--record", sealed.capsule_id, "-o", str(out)])
    return code, out, capsys.readouterr()


def test_a_bundle_of_an_ml_dsa_ledger_checks_record_and_checkpoint(tmp_path, capsys, monkeypatch, witness_url):
    code, out, got = _bundle_of_a_default_ledger(tmp_path, capsys, monkeypatch, witness_url)
    assert code == 0, got.err + got.out
    check = check_evidence_file(json.loads(out.read_text()), keys=ledger_public_keys("ledger/"))
    status = {c.name: c.status for c in check.checks}
    assert status["signatures"] == "pass" and status["checkpoint"] == "pass", status
    assert check.checkpoint_authenticated
    # Without the key neither signature is accepted; a stranger's key neither.
    bare = {c.name: c.status for c in check_evidence_file(json.loads(out.read_text())).checks}
    assert bare["signatures"] != "pass" and bare["checkpoint"] != "pass", bare
    from cryptography.hazmat.primitives.asymmetric import mldsa

    stranger = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    wrong = {c.name: c.status for c in check_evidence_file(json.loads(out.read_text()), keys=(stranger,)).checks}
    assert wrong["signatures"] != "pass" and wrong["checkpoint"] != "pass", wrong
    pub = str(public_key_path("ledger.signing_key.pem"))
    # INCOMPLETE, not VALID: no witness directory is given, so no receipt is checked.
    assert main(["verify", "--bundle", str(out), "--require-signature", "--public-key-file", pub]) == 2
    assert "FAIL" not in capsys.readouterr().out
    assert main(["verify", "--bundle", str(out), "--require-signature"]) == 1


def test_a_checkpoint_after_an_in_process_rotation_names_the_new_key(tmp_path):
    from capsule_emit.witness import _PersistedCheckpointSigner

    signer = LocalKeypairSigner(str(tmp_path / "r.pem"))
    adapted = _PersistedCheckpointSigner(signer)
    before = adapted.key_id
    signer.rotate()
    assert adapted.key_id == signer.key_id != before


def test_rotating_onto_the_public_key_file_is_refused(tmp_path):
    signer = LocalKeypairSigner(str(tmp_path / "a.pem"))
    target = public_key_path(tmp_path / "a.pem")
    before = target.read_bytes()
    with pytest.raises(ValueError, match="public keys"):
        signer.rotate(target)
    assert target.read_bytes() == before


def test_a_malformed_prior_checkpoint_is_a_finding_not_an_exception():
    class _Proof:
        checkpoint = None
        prior_checkpoint = {}

    from capsule_emit.record_proof import _checkpoint_trust_for

    with pytest.raises(AttributeError):
        _checkpoint_trust_for(_Proof(), ())
    # verify_record_proof wraps it: the call never raises.
    ok, errors = verify_record_proof(_Proof())
    assert ok is False and errors


def test_rotating_onto_any_public_key_file_is_refused(tmp_path):
    a = LocalKeypairSigner(str(tmp_path / "a.pem"))
    LocalKeypairSigner(str(tmp_path / "b.pem"))
    target = public_key_path(tmp_path / "b.pem")
    before = target.read_bytes()
    with pytest.raises(ValueError):
        a.rotate(target)
    assert target.read_bytes() == before


def test_rotating_onto_a_public_key_file_by_another_case_is_refused(tmp_path):
    a = LocalKeypairSigner(str(tmp_path / "a.pem"))
    with pytest.raises(ValueError):
        a.rotate(tmp_path / "b.PUB.PEM")


def test_a_symlinked_signing_key_keeps_its_public_keys_where_readers_look(tmp_path, monkeypatch):
    (tmp_path / "keys").mkdir()
    link = tmp_path / "current.pem"
    LocalKeypairSigner(str(tmp_path / "keys" / "actual.pem"))
    link.symlink_to(tmp_path / "keys" / "actual.pem")
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(link))
    from capsule_emit import signing

    signing._cache.clear()
    _seal(1)
    assert public_key_path(link) == public_key_path(tmp_path / "keys" / "actual.pem")
    assert len(ledger_public_keys("ledger/")) == 1


def test_a_custom_key_checkpoint_is_witnessed_and_retried_with_the_keys(witness_url, tmp_path, monkeypatch):
    from capsule_emit.witness import retry_pending_witness_stamps

    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    key = tmp_path / "elsewhere.pem"
    sealed = _seal(1, witness=True, witness_url=witness_url, signing_key_path=str(key))
    assert _wait_for(lambda: _Witness.accepted and _stamp_count("ledger/") >= 1)
    assert _Witness.accepted[0][1], "the public key travels with the checkpoint"
    keys = load_public_keys(public_key_path(key))
    # With no signer in hand, a retry takes the keys it was given.
    assert retry_pending_witness_stamps("ledger/", ts_url=witness_url, keys=keys) is not None
    from capsule_emit.witness import checkpoint_witness_states

    assert checkpoint_witness_states("ledger/", keys=keys)
    assert sealed.capsule_id


def test_rotating_a_key_opened_through_a_symlink_keeps_the_history(tmp_path):
    (tmp_path / "keys").mkdir()
    LocalKeypairSigner(str(tmp_path / "keys" / "actual.pem"))
    link = tmp_path / "current.pem"
    link.symlink_to(tmp_path / "keys" / "actual.pem")
    signer = LocalKeypairSigner(str(link))
    signer.rotate()
    assert link.is_symlink()
    assert len(load_public_keys(public_key_path(link))) == 2


def test_a_retry_given_an_iterator_of_keys_uses_them_for_every_witness(tmp_path):
    from capsule_emit.witness import retry_pending_witness_stamps

    assert retry_pending_witness_stamps("ledger/", ts_url=[], keys=iter(())) is not None


def test_status_and_evidence_take_the_public_key_file_of_a_custom_key(witness_url, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    key = tmp_path / "elsewhere.pem"
    _seal(1, witness=True, witness_url=witness_url, signing_key_path=str(key))
    assert _wait_for(lambda: _Witness.accepted and _stamp_count("ledger/") >= 1)
    pub = str(public_key_path(key))
    code, out = _cli(capsys, "status", "ledger/", "--offline", "--public-key-file", pub)
    assert code == 0 and "no checkpoint" not in out.lower(), out
    code, out = _cli(capsys, "evidence", "--ledger", "ledger/", "--no-viewer-link", "--public-key-file", pub)
    assert code == 0 and "INVALID" not in out, out


def test_a_custom_key_is_found_by_every_reader_without_a_flag(witness_url, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CAPSULE_WITNESS_CADENCE_ENTRIES", "1")
    key = tmp_path / "elsewhere.pem"
    _seal(1, witness=True, witness_url=witness_url, signing_key_path=str(key))
    assert _wait_for(lambda: _Witness.accepted and _stamp_count("ledger/") >= 1)
    # The ledger's own public key file now holds the key that signed on it.
    assert load_public_keys(public_key_path(key))[0] in ledger_public_keys("ledger/")
    for argv in (("verify", "--store", "ledger/"), ("status", "ledger/", "--offline"),
                 ("evidence", "--ledger", "ledger/", "--no-viewer-link"),
                 ("bundle", "ledger/", "--all", "-o", str(tmp_path / "b.json"))):
        code, out = _cli(capsys, *argv)
        assert code == 0 and "INVALID" not in out and "no checkpoint" not in out.lower(), (argv, out)


def test_two_processes_adding_keys_to_one_public_key_file_keep_both(tmp_path):
    import multiprocessing

    from capsule_emit.keys import record_public_key

    signers = [LocalKeypairSigner(str(tmp_path / f"k{i}.pem")) for i in range(6)]
    target = tmp_path / "ledger.signing_key.pem"
    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=record_public_key, args=(target, s._private_key.public_key())) for s in signers]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    held = load_public_keys(public_key_path(target))
    assert {s.public_key for s in signers} <= set(held)


def test_a_rotation_between_resolving_and_signing_shares_the_key_that_signed(tmp_path):
    from capsule_emit import signing

    signer = LocalKeypairSigner(str(tmp_path / "custom.pem"))
    result = seal({"a": 1}, action="a", operator="acme", ledger="ledger/", anchor=False, witness=False, signer=signer)
    before = signer.public_key
    signer.rotate()
    result2 = seal({"a": 2}, action="b", operator="acme", ledger="ledger/", anchor=False, witness=False, signer=signer)
    shared = ledger_public_keys("ledger/")
    assert before in shared and signer.public_key in shared
    assert result.capsule_id != result2.capsule_id
    assert signing  # module imported for the cache


def test_ledger_import_of_a_rotated_ml_dsa_ledger_carries_the_key_history(tmp_path, capsys):
    key = tmp_path / "key.pem"
    signer = LocalKeypairSigner(str(key))
    seal({"a": 1}, action="a", operator="acme", ledger="flat.jsonl", anchor=False, witness=False, signer=signer)
    signer.rotate()
    seal({"a": 2}, action="b", operator="acme", ledger="flat.jsonl", anchor=False, witness=False, signer=signer)
    code, out = _cli(capsys, "ledger", "import", "flat.jsonl", "imported")
    assert code == 0, out
    code, out = _cli(capsys, "verify", "--store", "imported", "--require-signature")
    assert code == 0, out


def test_open_ledger_keeps_a_default_signed_record_signed():
    from capsule_emit.ledger_io import open_ledger

    sealed = _seal(1)
    with open_ledger("ledger/") as store:
        (found,) = [r for r in store.scan() if r.capsule.get("capsule_id") == sealed.capsule_id]
        assert found.authenticity == "signed"


def test_permalink_check_takes_the_public_key_file(tmp_path, capsys):
    sealed = _seal(1)
    capsule = tmp_path / "c.json"
    capsule.write_text(json.dumps(sealed.capsule if isinstance(sealed.capsule, dict) else json.loads(sealed.capsule)))
    pub = str(public_key_path("ledger.signing_key.pem"))
    code, _ = _cli(capsys, "permalink", "--check", str(capsule), "--base-url", "https://v.example")
    refused = capsys.readouterr()
    assert code != 0
    code, out = _cli(capsys, "permalink", "--check", str(capsule), "--base-url", "https://v.example", "--public-key-file", pub)
    assert code == 0 and "VALID" in out, out
    assert refused is not None


def test_every_appended_line_shares_the_key_that_signed_it(tmp_path):
    """A hold, a disclosure and a Result go through append_to_ledger with the key
    that signed: after a rotation between resolving and signing, the ledger's
    public key file still gets the new one."""
    from capsule_emit.ledger import append_to_ledger

    signer = LocalKeypairSigner(str(tmp_path / "custom.pem"))
    signer.rotate()
    append_to_ledger({"kind": "note", "capsule_id": "ab" * 32}, "ledger/", keys=(signer.public_key,))
    assert signer.public_key in ledger_public_keys("ledger/")


def test_import_carries_keys_found_through_the_signing_key_path_variable(tmp_path, monkeypatch, capsys):
    key = tmp_path / "env.pem"
    monkeypatch.setenv("CAPSULE_SIGNING_KEY_PATH", str(key))
    signer = LocalKeypairSigner(str(key))
    seal({"a": 1}, action="a", operator="acme", ledger="flat.jsonl", anchor=False, witness=False, signer=signer)
    signer.rotate()
    from capsule_emit import signing

    signing._cache.clear()
    seal({"a": 2}, action="b", operator="acme", ledger="flat.jsonl", anchor=False, witness=False)
    code, out = _cli(capsys, "ledger", "import", "flat.jsonl", "imported")
    assert code == 0, out
    monkeypatch.delenv("CAPSULE_SIGNING_KEY_PATH")
    code, out = _cli(capsys, "verify", "--store", "imported", "--require-signature")
    assert code == 0, out


def test_append_takes_an_iterator_of_keys_for_a_sql_ledger(tmp_path):
    from capsule_emit.ledger import append_to_ledger

    signer = LocalKeypairSigner(str(tmp_path / "c.pem"))
    seal({"a": 1}, action="a", operator="acme", ledger="sql/", anchor=False, witness=False, signer=signer)
    first = read_ledger("sql/")[0]
    # an identical line appended again, its keys as a one-shot iterator
    append_to_ledger(dict(first), "sql/", keys=iter([signer.public_key]))


def test_a_key_file_that_cannot_be_written_does_not_stop_an_append(tmp_path, monkeypatch):
    import warnings

    from capsule_emit import keys as _keys
    from capsule_emit.ledger import append_to_ledger

    def refuse(*args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(_keys, "record_public_key", refuse)
    signer = LocalKeypairSigner(str(tmp_path / "c.pem"))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        append_to_ledger({"kind": "note", "capsule_id": "cd" * 32}, "ledger/", keys=(signer.public_key,))
