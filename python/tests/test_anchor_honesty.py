# SPDX-License-Identifier: Apache-2.0
"""Acceptance tests for anchored honesty (capsule-emit#43).

``EmitResult.anchored`` MUST NOT be True unless a real ``AnchorResult``
confirmed the submission — it must never be set merely because anchoring was
requested. These tests exercise the three failure/success shapes:

- unreachable endpoint -> anchored stays False (default AND when waited)
- default non-blocking path -> a background failure never crashes and never
  silently reports True; the process-exit case surfaces it via a
  ``RuntimeWarning`` or the submission genuinely lands before exit
- ``anchor_wait`` against a real (stubbed) SCITT TS -> a genuine ``confirmed``
  result

The stubbed TS server implements the two endpoints ``agent_action_capsule``'s
``submit_anchor`` actually calls (``GET /anchor/authority-pubkey``,
``POST /transparency/register-statement``) well enough for a real round trip
to succeed, without writing test data to the live public anchor.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import warnings

import pytest
from _stub_receipt import TEST_TS_PUBLIC_KEY_PEM, build_stub_receipt_b64

from capsule_emit import seal

_WORKTREE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# Hermetic stub SCITT Transparency Service
# ---------------------------------------------------------------------------


def _stub_receipt(entry_hash: str, mode: str) -> tuple[str, str, bytes]:
    """The receipt the stub serves for ``entry_hash`` under ``mode``, plus the
    (leaf entry, public key PEM) pair it DOES verify under, so a test can show
    each negative mode breaks exactly one thing."""
    if mode == "valid":
        return build_stub_receipt_b64(entry_hash), entry_hash, TEST_TS_PUBLIC_KEY_PEM
    if mode == "wrong-entry":
        other_entry = hashlib.sha256(entry_hash.encode()).hexdigest()
        return build_stub_receipt_b64(other_entry), other_entry, TEST_TS_PUBLIC_KEY_PEM
    if mode == "wrong-key":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
        )
        from scitt_cose import build_receipt

        key = Ed25519PrivateKey.generate()
        raw = build_receipt(
            leaf_entry_hex=entry_hash,
            leaf_index=0,
            tree_entries_hex=[entry_hash],
            alg="EdDSA",
            log_private_key_pem=key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
        )
        pub = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(raw).decode(), entry_hash, pub
    raise ValueError(mode)


class _StubTSHandler(http.server.BaseHTTPRequestHandler):
    """Minimal stand-in for capsule-anchor's two submit_anchor()-facing routes."""

    pubkey_hex: str = ""
    received: list[dict] = []  # populated by the class the server was built with
    # "valid": a receipt for the submitted entry under the log key the stub
    # publishes. "wrong-entry": a receipt that is validly signed but covers a
    # different entry. "wrong-key": a receipt for the entry signed by a key the
    # stub does not publish. agent-action-capsule's submit_anchor verifies the
    # receipt (agent-action-capsule#685), so the last two must not confirm.
    receipt_mode: str = "valid"

    def log_message(self, *_args):  # silence stdlib access logging in test output
        pass

    def _send_json(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/anchor/authority-pubkey":
            self._send_json(200, {"pubkey_hex": self.pubkey_hex, "key_id": "test-stub"})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/transparency/register-statement":
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            req = json.loads(raw)
            statement_bytes = base64.b64decode(req["signed_statement_b64"])
            entry_hash = hashlib.sha256(statement_bytes).hexdigest()
            # Record the request before anything that can fail, so a stub
            # error never reads as "the client did not submit".
            entry: dict = {"entry_hash": entry_hash}
            self.received.append(entry)
            receipt_b64, entry["verifies_for_leaf"], entry["verifies_under"] = _stub_receipt(
                entry_hash, self.receipt_mode
            )
            entry["receipt_b64"] = receipt_b64
            self._send_json(200, {"receipt_b64": receipt_b64, "entry_hash": entry_hash})
            entry["served"] = True  # only after the response was written
        else:
            self.send_response(404)
            self.end_headers()


def _start_stub_ts(*, delay: float = 0.0, receipt_mode: str = "valid"):
    """Start a hermetic local stub TS server. Returns (base_url, received_list, stop_fn)."""
    # The log key the stub publishes is the one its receipts are signed with:
    # the raw 32 bytes at the end of the SPKI PEM's DER.
    der = base64.b64decode("".join(TEST_TS_PUBLIC_KEY_PEM.decode().splitlines()[1:-1]))
    pubkey_hex = der[-32:].hex()
    received: list[dict] = []

    handler_cls = type(
        "_BoundStubTSHandler",
        (_StubTSHandler,),
        {"pubkey_hex": pubkey_hex, "received": received, "receipt_mode": receipt_mode},
    )

    if delay:
        _orig_post = handler_cls.do_POST

        def _delayed_post(self):
            import time

            time.sleep(delay)
            _orig_post(self)

        handler_cls.do_POST = _delayed_post

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    return base_url, received, srv.shutdown


@pytest.fixture
def stub_ts():
    base_url, received, stop = _start_stub_ts()
    yield base_url, received
    stop()


@pytest.fixture
def tmp_ledger(tmp_path):
    return tmp_path / "ledger.jsonl"


# ---------------------------------------------------------------------------
# (a) unreachable endpoint -> anchored is False
# ---------------------------------------------------------------------------

_UNREACHABLE = "http://127.0.0.1:1/"  # nothing listens on port 1; connection refused fast


def test_unreachable_endpoint_default_path_never_reports_true(tmp_ledger):
    """The literal acceptance case: seal(anchor=True) against a dead endpoint
    must never report anchored=True, even on the default non-blocking path."""
    result = seal(
        None,
        action="anchor-honesty/unreachable-default",
        operator="o",
        developer="d",
        anchor=True,
        anchor_url=_UNREACHABLE,
        ledger=tmp_ledger,
    )
    assert result.anchored is False
    assert result.anchor_status == "submitted"


def test_unreachable_endpoint_with_wait_reports_real_failure(tmp_ledger):
    """The strong case: anchor_wait blocks for the real outcome, which is a
    genuine AnchorError, not a guess — anchored False + anchor_status 'failed'."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # atexit warning is covered elsewhere
        result = seal(
            None,
            action="anchor-honesty/unreachable-wait",
            operator="o",
            developer="d",
            anchor=True,
            anchor_url=_UNREACHABLE,
            anchor_wait=5.0,
            ledger=tmp_ledger,
        )
    assert result.anchored is False
    assert result.anchor_status == "failed"


# ---------------------------------------------------------------------------
# (c) anchor_wait returns a confirmed result against a stubbed anchor
# ---------------------------------------------------------------------------


def test_anchor_wait_returns_confirmed_result(stub_ts, tmp_ledger):
    base_url, received = stub_ts
    result = seal(
        None,
        action="anchor-honesty/confirmed",
        operator="o",
        developer="d",
        anchor=True,
        anchor_url=base_url,
        anchor_wait=10.0,
        ledger=tmp_ledger,
    )
    assert result.anchored is True
    assert result.anchor_status == "confirmed"
    assert received, "stub TS never received a register-statement POST"


# The commit of agent-action-capsule's python/v0.19.0 tag, the last release whose
# submit_anchor accepts any receipt bytes (agent-action-capsule#685 added the
# check after it, and main reports 0.19.0 until its next release).
_AAC_V0_19_0_COMMIT = "8a9e6a77bfae5b979bb8e2aa6e66ca4f717d7db6"


def _aac_is_release_without_receipt_verification() -> bool:
    """True only for the known builds that predate agent-action-capsule#685: a
    PyPI install (no direct_url.json) of version <= 0.19.0, or a git install
    pinned to the 0.19.0 tag's commit. Everything else, main and any later
    version included, runs the rejection cases, so the skip never depends on the
    behaviour under test."""
    from importlib import metadata

    dist = metadata.distribution("agent-action-capsule")
    # Only the numeric release segment, so a pre-release such as 0.20.0rc1 parses.
    numeric = re.match(r"(\d+)\.(\d+)\.(\d+)", dist.version)
    if tuple(int(n) for n in numeric.groups()) > (0, 19, 0):
        return False
    direct_url = dist.read_text("direct_url.json")
    if direct_url is None:
        return True
    commit = json.loads(direct_url).get("vcs_info", {}).get("commit_id")
    return commit == _AAC_V0_19_0_COMMIT


@pytest.mark.skipif(
    _aac_is_release_without_receipt_verification(),
    reason="agent-action-capsule <= 0.19.0 does not verify receipts (agent-action-capsule#685)",
)
@pytest.mark.parametrize("receipt_mode", ["wrong-entry", "wrong-key"])
def test_anchor_wait_rejects_unverifiable_receipt(receipt_mode, tmp_ledger):
    """A receipt that does not verify for the submitted entry under the
    published log key must not yield a confirmed anchor."""
    base_url, received, stop = _start_stub_ts(receipt_mode=receipt_mode)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result = seal(
                None,
                action=f"anchor-honesty/{receipt_mode}",
                operator="o",
                developer="d",
                anchor=True,
                anchor_url=base_url,
                anchor_wait=10.0,
                ledger=tmp_ledger,
            )
    finally:
        stop()
    # The stub really served a receipt (not a crash in building it), and that
    # receipt does not verify for the submitted entry under the published key.
    assert received, "stub TS never received a register-statement POST"
    entry = received[-1]
    # The handler marks the entry once its response is written; give its
    # thread a moment, since the client can return first.
    for _ in range(50):
        if entry.get("served"):
            break
        time.sleep(0.05)
    assert entry.get("served"), "stub TS never finished serving the receipt"
    from scitt_cose import verify_receipt

    checked = verify_receipt(
        base64.b64decode(entry["receipt_b64"]),
        leaf_entry_hex=entry["entry_hash"],
        log_public_key_pem=TEST_TS_PUBLIC_KEY_PEM,
    )
    assert not checked.ok
    # Control: it is a well-formed receipt that verifies for the one thing
    # that was changed, so the rejection is about that and not a broken stub.
    control = verify_receipt(
        base64.b64decode(entry["receipt_b64"]),
        leaf_entry_hex=entry["verifies_for_leaf"],
        log_public_key_pem=entry["verifies_under"],
    )
    assert control.ok, control.errors
    assert result.anchored is False
    assert result.anchor_status == "failed"


def test_anchor_false_never_submits(stub_ts, tmp_ledger):
    base_url, received = stub_ts
    result = seal(
        None,
        action="anchor-honesty/skipped",
        operator="o",
        developer="d",
        anchor=False,
        anchor_url=base_url,
        ledger=tmp_ledger,
    )
    assert result.anchored is False
    assert result.anchor_status == "skipped"
    assert not received, "anchor=False must not submit anything"


# ---------------------------------------------------------------------------
# (b) process-exit race: submission either lands or produces a warning,
#     never a silent True
# ---------------------------------------------------------------------------

_SUBPROCESS_SCRIPT = """
import sys
import capsule_emit

result = capsule_emit.seal(
    None,
    action="anchor-honesty/subprocess-exit",
    operator="o",
    developer="d",
    anchor=True,
    anchor_url={anchor_url!r},
    ledger={ledger!r},
)
print(f"RESULT capsule_id={{result.capsule_id}} anchored={{result.anchored}} "
      f"anchor_status={{result.anchor_status}}")
# No anchor_wait, no sleep: the process falls off the end here immediately,
# exercising the exact race @thisjody reported. The atexit handler is the
# only thing standing between this and a silently dropped submission.
"""


def _run_subprocess_emit(*, anchor_url: str, ledger_path: str, atexit_timeout: str = "5.0"):
    script = _SUBPROCESS_SCRIPT.format(anchor_url=anchor_url, ledger=ledger_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = _WORKTREE_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    env["CAPSULE_EMIT_ATEXIT_ANCHOR_TIMEOUT"] = atexit_timeout
    return subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def test_subprocess_exit_lands_when_ts_is_slow_but_reachable(stub_ts, tmp_path):
    """The submission is dispatched, the process exits almost immediately, but
    the atexit join keeps the interpreter alive long enough for the slow-but-
    reachable TS to actually receive it — the fix for the exact race filed in
    capsule-emit#43 (real signing-ceremony repro)."""
    base_url, received = stub_ts
    ledger_path = str(tmp_path / "capsule-ledger")

    proc = _run_subprocess_emit(anchor_url=base_url, ledger_path=ledger_path)

    assert "RESULT" in proc.stdout, f"subprocess did not complete: {proc.stderr}"
    assert "anchored=False" in proc.stdout, (
        "the non-blocking path must never claim anchored=True: " + proc.stdout
    )
    assert received, (
        "submission never reached the TS before process exit — the exact "
        f"silent-drop bug from #43. stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )


def test_subprocess_exit_warns_when_endpoint_is_unreachable(tmp_path):
    """When the submission genuinely cannot land (dead endpoint), the process
    must not exit silently claiming success — it must warn."""
    ledger_path = str(tmp_path / "capsule-ledger")

    proc = _run_subprocess_emit(anchor_url=_UNREACHABLE, ledger_path=ledger_path)

    assert "RESULT" in proc.stdout, f"subprocess did not complete: {proc.stderr}"
    assert "anchored=False" in proc.stdout
    assert "RuntimeWarning" in proc.stderr, (
        "an unreachable endpoint must surface a warning at process exit, "
        f"never a silent drop. stderr={proc.stderr!r}"
    )
    assert "failed" in proc.stderr.lower()


# ---------------------------------------------------------------------------
# (d) _pending_anchors must not leak forever on the default non-blocking path
# ---------------------------------------------------------------------------


def test_track_pending_anchor_sweeps_completed_entries():
    """Every emit(anchor=True) on the default (non-anchor_wait) path registers
    a future in the module-level _pending_anchors dict, and nothing else ever
    untracks it on that path — only anchor_wait's blocking branch and the
    atexit handler do. A long-running process (e.g. seal_server.py) that never
    calls anchor_wait would accumulate one entry per emit() forever.

    _track_pending_anchor sweeps already-.done() entries out of the dict on
    every new submission, so completed futures (success OR failure — .done()
    goes True on both paths inside async_anchor's worker thread) get reclaimed
    without needing a blocking wait or an on_result callback."""
    from agent_action_capsule.anchor import AnchorError, AnchorFuture

    from capsule_emit import core

    core._pending_anchors.clear()
    try:
        f1 = AnchorFuture()
        f2 = AnchorFuture()
        f3 = AnchorFuture()

        core._track_pending_anchor("cap-1", f1, None)
        core._track_pending_anchor("cap-2", f2, None)
        assert set(core._pending_anchors) == {"cap-1", "cap-2"}

        # cap-1's submission completes (failure path — .done() goes True the
        # same way a success would, exercising the case on_result misses).
        f1._set(AnchorError(capsule_id="cap-1", error="boom", ts_url="http://x"))
        assert f1.done()
        assert not f2.done()

        # Tracking a third anchor must sweep the completed cap-1 entry, but
        # leave the still-pending cap-2 entry alone.
        core._track_pending_anchor("cap-3", f3, None)

        assert set(core._pending_anchors) == {"cap-2", "cap-3"}, (
            f"expected cap-1 (done) swept and cap-2 (pending) retained, "
            f"got {set(core._pending_anchors)}"
        )
    finally:
        core._pending_anchors.clear()
