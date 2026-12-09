# SPDX-License-Identifier: Apache-2.0
"""An ML-DSA-signed Evidence Result: through an open ledger and the CLI."""

from __future__ import annotations

import dataclasses
import json

from cll.log.memory import MemoryStore
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_result_append import _record, store  # noqa: F401

from capsule_emit import cli
from capsule_emit.artifact.memory import MemoryArtifactStore
from capsule_emit.artifact.record import encode_record
from capsule_emit.produce import BuiltPayload, sign
from capsule_emit.result import append_result
from capsule_emit.signing import LocalKeypairSigner
from capsule_emit.store_backed_ledger import Ledger


def _mldsa(tmp_path, name):
    from capsule_emit.produce import new_mldsa65_signing_identity

    key = LocalKeypairSigner(tmp_path / name, algorithm="ML-DSA-65")._private_key
    identity = new_mldsa65_signing_identity(key)
    pem = tmp_path / f"{name}.pub.pem"
    pem.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    return identity, str(pem)


def _signed(name, identity):
    record = _record(name)
    envelope = sign(BuiltPayload(capsule_id=record.capsule_id, value=json.loads(record.capsule), json=record.capsule), identity)
    return dataclasses.replace(record, producer_envelope=envelope)


def test_an_open_ledger_uses_its_own_keys(tmp_path):
    identity, _ = _mldsa(tmp_path, "key.pem")
    artifacts = MemoryArtifactStore("ns", [identity.public_key])
    artifacts.init()
    ledger, _ = Ledger.open_stores(
        MemoryStore(), artifacts, keys=[identity.public_key], linear=False, require_statements=False
    )
    for name in ("day-1", "day-2"):
        ledger.append_record(dataclasses.replace(_signed(name, identity), artifacts=[]))
    result = _signed("result", identity)
    assert append_result(result, ledger).appended
    assert not append_result(result, ledger).appended


def test_cli_append_result_takes_public_key_files(tmp_path, store, capsys):  # noqa: F811
    identity, pem = _mldsa(tmp_path, "key.pem")
    _, other = _mldsa(tmp_path, "other.pem")
    record = tmp_path / "result.json"
    record.write_text(encode_record(_signed("result", identity)), encoding="utf-8")
    argv = ["ledger", "append-result", str(record), "--ledger", str(store)]
    assert cli.main(argv) == 1
    assert cli.main([*argv, "--public-key-file", other]) == 1
    assert cli.main([*argv, "--public-key-file", pem]) == 0, capsys.readouterr().err
