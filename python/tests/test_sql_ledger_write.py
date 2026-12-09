"""Writers over a SQL ledger: each line lands in its record class and reads
back as the same line."""
import json

import cbor2
import pytest
from test_holds_expiry import _action
from test_result_append import _record

from capsule_emit import seal, signing
from capsule_emit.artifact.record import ArtifactError
from capsule_emit.cli import main
from capsule_emit.holds.engine import HoldEngine
from capsule_emit.ledger import DISCLOSURE_RECORD_KIND, append_to_ledger, read_ledger_entries
from capsule_emit.ledger_store import LedgerConflictError, LedgerLayoutError, LedgerWriteError
from capsule_emit.result import ResultRefused, append_result
from capsule_emit.sql_ledger import SqlLedger
from capsule_emit.surface import log
from capsule_emit.witness import WitnessRequiredError

URL = "mysql://user:hunter2@127.0.0.1:1/db#orders"


@pytest.fixture
def sql(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "sql"
    with SqlLedger.open(path):
        pass
    return path


def _classes(path):
    with SqlLedger.open(path, create=False) as ledger:
        return [p.record.record_class for p in ledger.entries(0, 100)]


def _seal(path, n=0, **kwargs):
    return seal({"n": n}, action="a", operator="acme", developer="agent@v1", anchor=False, ledger=path, **kwargs)


def test_seal_and_log_land_in_their_classes_and_verify(sql, capsys):
    sealed = _seal(sql)
    logged = log(b"note", ledger=sql, operator="acme", developer="agent@v1")
    assert _classes(sql) == ["capsule", "unsigned_capsule"]
    assert read_ledger_entries(sql) == [sealed.capsule, logged.capsule]
    assert sealed.witness_outcome == logged.witness_outcome == "local_sealed"
    assert main(["verify", "--store", str(sql)]) == 0
    assert "1/1 VALID" in capsys.readouterr().out


@pytest.mark.parametrize("how", ["environment", "default"])
def test_the_ledger_is_chosen_as_for_any_other(tmp_path, monkeypatch, how):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ("capsule-ledger" if how == "default" else "named")
    with SqlLedger.open(path):
        pass
    if how == "environment":
        monkeypatch.setenv("CAPSULE_LEDGER", str(path))
    _seal(None)
    assert _classes(path) == ["capsule"]


def test_the_same_line_is_written_once_and_another_under_its_id_conflicts(sql):
    capsule = _seal(sql).capsule
    assert append_to_ledger(capsule, sql) == 1
    with pytest.raises(LedgerConflictError):
        append_to_ledger({**capsule, "signature": "00"}, sql)
    assert _classes(sql) == ["capsule"]


class _NotCose:
    def sign(self, payload):
        return "ab" * 64, "cd" * 32


def _bad_signature(written):
    last = int(written["signature"][-2:], 16) ^ 1
    return {**written, "signature": written["signature"][:-2] + f"{last:02x}"}


@pytest.mark.parametrize("line", ["not_cose", "fails_class_1", "unsigned_invalid"])
def test_what_the_store_cannot_hold_as_a_capsule_is_an_entry_with_a_warning(sql, tmp_path, line):
    if line == "not_cose":
        with pytest.warns(UserWarning, match="COSE_Sign1"):
            written = _seal(sql, signer=_NotCose()).capsule
    else:
        written = _seal(tmp_path / "source").capsule
        written = {k: v for k, v in written.items() if k != "operator"}
        if line == "fails_class_1":
            signer = signing.LocalKeypairSigner(tmp_path / "key.pem")
            written["signature"], written["key_id"] = signing.sign_producer_envelope(signer, written["capsule_id"])
        else:
            written = {k: v for k, v in written.items() if k not in ("signature", "key_id")}
        with pytest.warns(UserWarning, match="held as an entry"):
            append_to_ledger(written, sql)
    assert _classes(sql) == ["entry"]
    assert read_ledger_entries(sql) == [written]


def test_bookkeeping_is_an_entry_without_a_warning(sql, tmp_path, recwarn):
    written = _seal(tmp_path / "source").capsule
    written = {"kind": DISCLOSURE_RECORD_KIND, "capsule_id": written["capsule_id"], "note": "x"}
    recwarn.clear()
    append_to_ledger(written, sql)
    assert _classes(sql) == ["entry"]
    assert read_ledger_entries(sql) == [written]
    assert not [w for w in recwarn if "held as an entry" in str(w.message)]


def _resigned(written, *, unprotected=None, protected=None):
    """``written`` with its COSE_Sign1 rebuilt around the same signature bytes."""

    tag = cbor2.loads(bytes.fromhex(written["signature"]))
    head, unprot, payload, sig = tag.value
    rebuilt = cbor2.CBORTag(
        18,
        [cbor2.dumps(protected) if protected is not None else head, unprotected or unprot, payload, sig],
    )
    return {**written, "signature": cbor2.dumps(rebuilt).hex()}


def test_a_cose_sign1_with_an_unprotected_header_that_fails_is_refused(sql, tmp_path):
    written = _resigned(_seal(tmp_path / "source").capsule, unprotected={42: b"note"})
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger(written, sql)
    assert _classes(sql) == []


def test_a_long_custom_signature_is_an_entry_not_a_failed_envelope(sql, tmp_path):
    written = {**_seal(tmp_path / "source").capsule, "signature": "ab" * 4097}
    with pytest.warns(UserWarning, match="COSE_Sign1"):
        append_to_ledger(written, sql)
    assert _classes(sql) == ["entry"]


@pytest.mark.parametrize("alg,size", [(-49, 3309), (-50, 4627)])
def test_an_ml_dsa_envelope_is_left_to_the_content_checks(sql, tmp_path, alg, size):
    from agent_action_capsule.producer_envelope import CONTENT_TYPE

    source = _seal(tmp_path / "source").capsule
    protected = cbor2.dumps({1: alg, 3: CONTENT_TYPE, 4: b"k" * 32})
    sign1 = cbor2.CBORTag(18, [protected, {}, bytes.fromhex(source["capsule_id"]), b"s" * size])
    written = {**source, "signature": cbor2.dumps(sign1).hex()}
    with pytest.warns(UserWarning, match="held as an entry"):
        append_to_ledger(written, sql)
    assert _classes(sql) == ["entry"]


@pytest.mark.parametrize("protected", [{1: -49.0}, {True: -49}, {1: cbor2.CBORTag(55799, -49)}])
def test_a_mistyped_ml_dsa_algorithm_is_not_exempt(sql, tmp_path, protected):

    source = _seal(tmp_path / "source").capsule
    sign1 = cbor2.CBORTag(18, [cbor2.dumps(protected), {}, bytes.fromhex(source["capsule_id"]), b"s" * 64])
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger({**source, "signature": cbor2.dumps(sign1).hex()}, sql)
    assert _classes(sql) == []


def test_a_non_minimal_ml_dsa_envelope_is_held_on_a_verifier_that_cannot_judge_it(sql, tmp_path):
    """Pins the known gap: where the installed verifier does not call an ML-DSA
    envelope malformed (an AAC that cannot verify ML-DSA reports an algorithm
    mismatch for a minimally encoded float -49.0), it is held as an entry with a
    warning, not refused. Refusing it waits for the ML-DSA read paths."""
    from agent_action_capsule.producer_envelope import CONTENT_TYPE, verify_producer_envelope

    source = _seal(tmp_path / "source").capsule
    protected = cbor2.dumps({1: -49.0, 3: CONTENT_TYPE, 4: b"k" * 32}, canonical=True)
    sign1 = cbor2.CBORTag(18, [protected, {}, bytes.fromhex(source["capsule_id"]), b"s" * 3309])
    written = {**source, "signature": cbor2.dumps(sign1).hex()}
    codes = {f.code for f in verify_producer_envelope(source["capsule_id"], bytes.fromhex(written["signature"])).findings}
    if "envelope_malformed" in codes:
        pytest.skip("this verifier calls the envelope malformed, so the writer refuses it")
    with pytest.warns(UserWarning, match="held as an entry"):
        append_to_ledger(written, sql)
    assert _classes(sql) == ["entry"]


def test_a_cose_sign1_with_an_empty_protected_header_is_refused(sql, tmp_path):

    source = _seal(tmp_path / "source").capsule
    sign1 = cbor2.CBORTag(18, [b"", {}, bytes.fromhex(source["capsule_id"]), b"s" * 64])
    with pytest.raises(LedgerWriteError, match="does not verify"):
        append_to_ledger({**source, "signature": cbor2.dumps(sign1).hex()}, sql)
    assert _classes(sql) == []


def test_a_cose_sign1_that_fails_verification_is_refused(sql, tmp_path):
    written = _bad_signature(_seal(tmp_path / "source").capsule)
    with pytest.raises(LedgerWriteError, match="does not verify") as refused:
        append_to_ledger(written, sql)
    assert isinstance(refused.value.__cause__, ArtifactError)
    assert _classes(sql) == []
    assert read_ledger_entries(sql) == []


def test_holds_are_signed_and_held_as_capsules(sql):
    engine = HoldEngine(ledger_path=sql, cap_minor={"money.transfer": 10_000_000})
    reserve = engine.evaluate_and_reserve(_action(amount_minor=1_000, target="acct-1"))
    assert reserve.outcome == "allow"
    assert engine.expire(reserve.capsule["capsule_id"]).outcome == "allow"
    assert _classes(sql) == ["capsule", "capsule"]
    assert read_ledger_entries(sql)[0] == reserve.capsule


@pytest.mark.parametrize("verb", ["seal", "log"])
def test_require_witness_is_refused_before_anything_is_written(sql, tmp_path, verb):
    with pytest.raises(WitnessRequiredError):
        if verb == "seal":
            _seal(sql, require_witness=True)
        else:
            log(b"x", ledger=sql, operator="acme", developer="agent@v1", require_witness=True)
    assert _classes(sql) == []
    assert not (tmp_path / "sql.signing_key.pem").exists()


def test_a_url_ledger_needs_a_configured_signer_and_is_never_echoed(tmp_path, monkeypatch):
    monkeypatch.setenv("CAPSULE_WITNESS", "off")
    monkeypatch.delenv("CAPSULE_SIGNING_KEY_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(LedgerLayoutError) as refused:
        _seal(URL)
    assert "hunter2" not in str(refused.value)
    with pytest.raises(OSError) as unreachable:
        append_to_ledger({"capsule_id": "11" * 32, "kind": "disclosure", "x": json.dumps(1)}, URL)
    assert "hunter2" not in str(unreachable.value)
    assert list(tmp_path.iterdir()) == []


def test_an_evidence_result_is_appended_after_its_citations(sql):
    cited = [_record("day-1"), _record("day-2")]
    result = _record("result")
    with pytest.raises(ResultRefused):
        append_result(result, sql)
    for record in cited:
        append_to_ledger(
            {**json.loads(record.capsule), "signature": record.producer_envelope.hex()}, sql
        )
    first, again = append_result(result, sql), append_result(result, sql)
    assert (first.seq, first.appended, again.appended) == (3, True, False)
    assert _classes(sql)[2] == "capsule"


def test_confirms_links_a_parent_in_the_same_ledger(sql):
    parent = _seal(sql, 1).capsule["capsule_id"]
    child = _seal(sql, 2, confirms=parent).capsule
    assert child["chain"]["parent_capsule_id"] == parent
    foreign = _seal(sql, 3, confirms="99" * 32).capsule
    assert "chain" not in foreign or not foreign["chain"].get("parent_capsule_id")


@pytest.mark.parametrize(
    "line", [{"kind": "checkpoint_stamp", "capsule_id": "22" * 32}, {"capsule_id": "22" * 32, "x": float("nan")}]
)
def test_a_line_that_would_not_read_back_is_refused(sql, line):
    with pytest.raises(OSError):
        append_to_ledger(line, sql)
    assert _classes(sql) == []


def test_no_part_of_a_url_reaches_a_repr_a_warning_or_a_path():
    from capsule_emit.ledger_layout import resolve_ledger

    assert "hunter2" not in repr(resolve_ledger(URL))


def test_the_verification_comment_names_no_part_of_a_database_url(sql, monkeypatch, capsys):
    from capsule_emit import cli, sql_ledger_read

    _seal(sql)
    real = sql_ledger_read.SqlLedger.open
    monkeypatch.setattr(sql_ledger_read.SqlLedger, "open", lambda locator, name=None, **o: real(sql, **o))
    url = "postgres://host/db?password=hunter2#orders"
    cli.main(["evidence", "--ledger", url, "--issue", "https://example.com/i/1", "--no-viewer-link"])
    captured = capsys.readouterr()
    assert "verify --store capsule-ledger" in captured.out
    assert "hunter2" not in captured.out + captured.err
