# SPDX-License-Identifier: Apache-2.0
"""Default-on CLL checkpoint/witness wiring for ``capsule_emit.core.emit()``.

Since 0.5.0 the checkpoint/witness differentiator (``capsule_emit.checkpoint``)
is wired into the default ``emit()`` path instead of requiring a caller to
``import capsule_emit.checkpoint`` by hand. This module is that wiring, and it
is deliberately split from ``capsule_emit.checkpoint`` itself so the split
stays honest:

- **This module** is imported unconditionally by ``capsule_emit.core`` (it is
  stdlib-only at module scope -- no MMR, no network, no ``checkpoint``
  subpackage import). Its job is the *lazy, per-ledger* decision of whether a
  checkpoint is due yet.
- **``capsule_emit.checkpoint``** (the MMR/CLL core) is imported from inside
  this module's functions ONLY once that decision comes back "yes" -- so a
  caller who emits once and exits, or whose ledger never crosses the cadence
  threshold, never pays for an MMR that never does anything. This is what
  keeps ``tests/test_checkpoint_layer0_cost.py`` green while the default is
  now ON: that test asserts ``capsule_emit.checkpoint`` is absent from
  ``sys.modules`` after import-time only, and import-time is exactly what
  this split protects.

**What "due" means.** Every ``emit()`` call increments an in-process,
per-ledger-path counter (an int; no I/O). Once ``cadence_entries`` calls have
accumulated since the last checkpoint for that ledger -- **or**
``cadence_seconds`` has elapsed since the first unwitnessed entry after the
last checkpoint, whichever comes first -- the actual checkpoint build (an MMR
sync + peaks + signature -- all local, no network) and its TS registration
(the only network call, and the only thing that leaves the process) are
dispatched on a daemon thread -- async, fire-and-forget, exactly like the
already-default per-emit anchor. The counter (and the age clock) reset
synchronously, before the thread is dispatched, specifically so a burst of
``emit()`` calls crossing the boundary while the worker is still running never
pack the queue with redundant checkpoint attempts.

**The age leg only ever fires when there is unwitnessed work.** There is no
background timer or polling thread -- age is checked lazily, only inside
``maybe_checkpoint``, which itself only ever runs right after a real
``emit()`` appended a new entry. An idle log (no ``emit()`` calls) never
calls this function at all, so it is silent by construction: it is
structurally impossible for the age leg to fire a checkpoint with zero
unwitnessed entries. The checkpoint-stamp entries this module persists (see
``_persist_checkpoint_stamp``) reinforce this rather than undermine it: they
are written directly through ``ledger.append_to_ledger``, never through
``core.emit()``/``maybe_checkpoint``, so persisting a stamp never advances the
counter *or* resets the age clock -- exactly like it never advances the
entry-count cadence today.

**Checkpoint-only, never capsule content.** What crosses the wire (since the
single-host witness ruling, 2026-08-27) is the checkpoint itself -- a signed
snapshot of your log's SHAPE: its size, a root hash, a timestamp, and the
signing key's id (``CheckpointRecord.to_dict()``, POSTed to the witness's
``/checkpoints`` route -- see ``capsule_emit.checkpoint.emit.register_checkpoint``)
-- so the witness can verify the checkpoint's own signature before ever
counter-signing it, rather than blindly stamping an opaque value. No capsule
content, no capsule_id list, no ledger path, and no per-record digest, ever
leaves the process this way; the checkpoint's own fields are the only thing
sent, and ``/register`` (the separate, explicit opt-in per-record digest
route) is never touched by this default path -- pinned by a no-egress CI
test (``tests/test_witness_no_egress_to_register.py``).

**Signing (checkpoint layer only -- this is NOT capsule content signing).**
No extra key management is required to get the default path working: since
0.5.0's checkpoint-signer precondition, a checkpoint is signed by the SAME
persisted Ed25519 identity that signs capsule content -- resolved via
``capsule_emit.signing.resolve_signer`` with the identical precedence
``seal()`` uses (an explicit ``signer=`` object, else ``signing_key_path=``,
else ``CAPSULE_SIGNING_KEY_PATH``, else a key file next to the ledger). A
checkpoint signed in one process therefore verifies in a later one -- the
persisted key survives a restart, unlike this module's old default,
:class:`_AutoSigner` (ephemeral, in-process HMAC-SHA256, regenerated every
process -- retired from the default path because a checkpoint signed with it
could never be verified again once that process exited). ``_AutoSigner``
stays defined for direct, explicit use (e.g. a test double that wants a
signer with zero filesystem footprint); nothing in the default ``emit()``
path reaches for it anymore. **The checkpoint signer only ever signs MMR
checkpoint digests, never capsule content** -- see
:class:`_PersistedCheckpointSigner`, the thin adapter that lets a
``capsule_emit.signing.Signer`` (atomic ``sign(bytes) -> (signature,
key_id)``) satisfy the checkpoint layer's own ``Signer`` protocol (a static
``key_id`` attribute plus ``sign(digest_hex) -> str``). The two call sites
remain independent modules for the same reason as before: this one still
works with nothing configured even though capsule-level signing now always
runs -- they merely resolve to the same key by default now, instead of two
unrelated ones.

**Off switch.** ``witness=False`` (on ``seal()``/``received()``) or the
``CAPSULE_WITNESS=off`` env var (checked only when the ``witness`` kwarg is
left at its default, ``None`` -- an explicit ``True``/``False`` always wins).

**Multiple witnesses.** ``witness_url=`` (and ``CAPSULE_WITNESS_URL``) accept
either a single endpoint or several -- a list, or a comma-separated string
(the env var is string-only, so that's its multi-value shape). Every checkpoint
that comes due is registered with *each* endpoint independently; one endpoint
failing never blocks the others (see ``_build_and_register``). Registering
with more than one independently-operated Transparency Service is what climbs
from the *witnessed (single witness)* tier to the *multi-witness,
equivocation-resistant* tier -- see ``docs/checkpoint.md``.

**First-use notice.** Printed once per process, to stderr, at the first
``maybe_checkpoint()`` call where witnessing is enabled -- before the first
byte ever leaves the process, independent of whether a checkpoint is
actually due yet (the cadence counter may not cross its threshold for a
long time, or ever, in a short-lived process). States what will be sent (a
signed checkpoint of your log -- never capsule content), where
(the resolved endpoint(s)), and how to turn it off. Printed exactly once per
process regardless of how many ledgers or checkpoints follow (see
``_print_first_use_notice_once``).

**Witness outage: durable, per-witness retry -- not a drop.** A checkpoint
that fails to register with a witness is still persisted (as a
self-attested ``CHECKPOINT_STAMP_KIND`` entry, above) -- so it already
survives a restart, but nothing retried it. This module closes that gap
with a durable backlog that is the ledger itself, not a separate in-memory
or side-file queue:

- Every checkpoint stamp already on disk that a given witness URL has not
  yet confirmed (checked against that stamp's own ``witnesses`` list, plus
  any later backfill -- see below) is, by definition, that witness's
  pending backlog. :func:`checkpoint_witness_backlog` computes it fresh
  from the ledger on every call -- same precedent as ``MmrLedger.sync()``'s
  full rescan (the retroactive-witnessing rule: "no persisted cursor spanning an off period ...
  this already holds structurally"). There is nothing to lose on restart
  because there is nothing kept only in memory: the pending set is a pure
  function of what is already durably on disk, so it cannot desync from a
  mutable cursor file, and it cannot grow the process's own memory
  footprint -- it grows (bounded, one entry per outage-era checkpoint) only
  in the same durable ledger every stamp already lives in.
- :func:`retry_pending_witness_stamps` drains each configured witness's
  backlog independently -- **a per-witness cursor**, oldest pending
  checkpoint first, stopping at that witness's first failure this call (it
  is presumably still down; the next call resumes from the same point,
  since nothing is marked done until a backfill entry is durably
  persisted). One witness being down never blocks another's drain -- each
  URL's loop is independent, mirroring the existing any-one-endpoint-down
  fan-out isolation in :func:`_build_and_register`.
- A late success cannot rewrite the original (already-leaved) checkpoint
  stamp, so it is persisted as its own small ``WITNESS_BACKFILL_KIND``
  entry citing the checkpoint's ``entry_digest`` -- see
  :func:`_persist_witness_backfill`.
- ``_build_and_register`` calls :func:`retry_pending_witness_stamps` before
  handling the checkpoint newly due this cycle, so the backlog is what
  drains on the very next real ``emit()``/``seal()`` after a witness
  returns -- consistent with this module's existing "no background timer,
  driven only by real writes" design (see the "due" section above). An
  operator who wants to force a drain without waiting on the next emit can
  call :func:`retry_pending_witness_stamps` directly.
- ``capsule_emit.status.compute_status`` folds backfills into its grade and
  lag numbers, so a checkpoint that was self-attested during an outage and
  later backfilled is honestly reported as witnessed once the backfill
  lands -- never stuck showing "awaiting stamp" forever, and never shown as
  witnessed before a stamp genuinely arrives.
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import signing as _signing
from .checkpoint_keys import checkpoint_trust, is_ml_dsa_statement
from .keys import ledger_public_keys, signer_public_keys

__all__ = [
    "maybe_checkpoint",
    "push",
    "require_witness_receipt",
    "witness_enabled",
    "witness_mode",
    "witness_is_stub",
    "refuse_stub_in_production",
    "StubWitnessInProductionError",
    "WitnessRequiredError",
    "WITNESS_ENV_VAR",
    "WITNESS_URL_ENV_VAR",
    "CADENCE_ENV_VAR",
    "DEFAULT_CADENCE_ENTRIES",
    "AGE_CADENCE_ENV_VAR",
    "DEFAULT_CADENCE_SECONDS",
    "CAPSULE_ENV_VAR",
    "resolved_witness_urls",
    "CheckpointWitnessState",
    "StampVerification",
    "verify_witness_stamp_tristate_keyed",
    "stamp_verdict",
    "checkpoint_witness_states",
    "verified_witnesses",
    "checkpoint_witness_backlog",
    "retry_pending_witness_stamps",
]

#: Explicit ``witness=`` always wins; this env var is consulted only when the
#: caller leaves ``witness`` at its default (``None``). Any of these values
#: (case-insensitive) turns witnessing off; ``"stub"`` arms the in-process
#: stub witness (see :func:`witness_mode`); anything else -- including unset
#: -- leaves it on, matching the anchor's already-default-ON posture.
WITNESS_ENV_VAR = "CAPSULE_WITNESS"
_OFF_VALUES = {"off", "0", "false", "no"}
_STUB_VALUES = {"stub"}

#: Deployment-posture env var. Only ever consulted to
#: refuse ``CAPSULE_WITNESS=stub`` at startup -- it names no other behavior
#: here. Case-insensitive; only the literal value below is production.
CAPSULE_ENV_VAR = "CAPSULE_ENV"
_PRODUCTION_ENV_VALUES = {"production"}


class StubWitnessInProductionError(RuntimeError):
    """Raised when ``CAPSULE_WITNESS=stub`` and ``CAPSULE_ENV=production`` are
    both set. The stub witness proves nothing beyond self-attested (frozen
    surface §1a.4) -- shipping to production on it must never happen
    silently, so this is a hard, synchronous refusal, not a warning."""


class WitnessRequiredError(RuntimeError):
    """Raised by :func:`require_witness_receipt` (and therefore by
    ``_emit_capsule(require_witness=True)``) when a witness receipt could not
    be synchronously confirmed for the ledger -- witnessing is disabled, or
    every configured Transparency Service was unreachable or failed to
    register the checkpoint covering the just-sealed capsule.

    A profile that sets ``require_witness=True`` is asking for the fail-closed
    posture named above (per
    JamesCarnley's projnanda/nandatown#217 review): "if a profile requires a
    witness, its absence must remain explicit." This exception is that
    explicitness -- the alternative (returning a normal, ok-looking
    ``EmitResult`` when no witness actually confirmed) would silently degrade
    to a local-only capsule, exactly what this profile exists to prevent."""

#: Overrides the default TS URL for the witness path specifically (mirrors
#: ``AAC_ANCHOR_URL`` for the anchor path). ``emit(..., witness_url=...)``
#: takes precedence over this. Accepts one URL, or several as a
#: comma-separated string -- each due checkpoint is registered with every
#: endpoint named. See :func:`_parse_witness_urls`.
WITNESS_URL_ENV_VAR = "CAPSULE_WITNESS_URL"

#: How many ``emit()`` calls (for the same ledger path) accumulate before a
#: checkpoint is built and registered. Matches
#: ``capsule_emit.checkpoint.CheckpointConfig``'s own default so there is one
#: default cadence, not two numbers to reconcile in docs.
CADENCE_ENV_VAR = "CAPSULE_WITNESS_CADENCE_ENTRIES"
DEFAULT_CADENCE_ENTRIES = 100

#: How many seconds may elapse since the first unwitnessed entry after the
#: last checkpoint before one comes due on age alone -- the other leg of
#: "100 entries or 15 minutes, whichever first". Only
#: ever consulted when at least one unwitnessed entry exists (see the module
#: docstring's "due" section) -- an idle log never trips this.
AGE_CADENCE_ENV_VAR = "CAPSULE_WITNESS_CADENCE_SECONDS"
DEFAULT_CADENCE_SECONDS = 900

#: How long the atexit handler waits, in total, for outstanding witness
#: threads before giving up and warning. Overridable for tests.
_ATEXIT_WITNESS_TIMEOUT = float(os.environ.get("CAPSULE_EMIT_ATEXIT_WITNESS_TIMEOUT", "5.0"))


class WitnessUnsupportedError(WitnessRequiredError):
    """``require_witness=True`` refused before anything was signed or
    written."""


def witness_mode(explicit: bool | None) -> str:
    """Resolve the three-way mode: ``"off"``, ``"on"`` (real witness), or
    ``"stub"`` (in-process, zero-network).

    ``explicit`` (the ``witness=`` kwarg) always wins when set -- ``True`` is
    ``"on"``, ``False`` is ``"off"``; there is no explicit-kwarg spelling of
    stub mode, only the env var (test/dev/CI posture, not a per-call
    choice). ``CAPSULE_WITNESS`` is consulted only when ``explicit`` is
    ``None``: any of ``_OFF_VALUES`` is ``"off"``, ``"stub"`` (case-
    insensitive) is ``"stub"``, anything else -- including unset -- is
    ``"on"``."""
    if explicit is not None:
        return "on" if explicit else "off"
    raw = os.environ.get(WITNESS_ENV_VAR, "").strip().lower()
    if raw in _OFF_VALUES:
        return "off"
    if raw in _STUB_VALUES:
        return "stub"
    return "on"


def witness_enabled(explicit: bool | None) -> bool:
    """Resolve the on/off decision: ``True`` whenever checkpoint mechanics
    should run at all -- i.e. mode is ``"on"`` OR ``"stub"`` (the stub runs "the full mechanics ... against a local in-process
    stub"). Callers that need to distinguish real vs. stub use
    :func:`witness_mode` or :func:`witness_is_stub`."""
    return witness_mode(explicit) != "off"


def witness_is_stub(explicit: bool | None) -> bool:
    """``True`` iff the resolved mode is the in-process stub witness."""
    return witness_mode(explicit) == "stub"


def refuse_stub_in_production(explicit: bool | None) -> None:
    """Hard, synchronous refusal: ``CAPSULE_WITNESS=stub``
    together with ``CAPSULE_ENV=production`` must never run -- "teams cannot
    ship to prod on stub without noticing." Raises
    :class:`StubWitnessInProductionError` immediately; never a warning, never
    silent. A no-op for every other mode/env combination, including
    production with a REAL witness (``CAPSULE_ENV=production`` alone is not
    an error -- only paired with stub).

    Called from two places, deliberately: ``core._emit_capsule()`` (before
    anything is written -- the primary, fail-fast path every ``seal()``/
    ``received()`` call goes through) and :func:`maybe_checkpoint` itself (a
    safety net for a caller driving the checkpoint layer directly, per this
    module's docstring, without going through ``_emit_capsule``)."""
    if witness_mode(explicit) != "stub":
        return
    env = os.environ.get(CAPSULE_ENV_VAR, "").strip().lower()
    if env in _PRODUCTION_ENV_VALUES:
        raise StubWitnessInProductionError(
            f"capsule-emit: {WITNESS_ENV_VAR}=stub is set while {CAPSULE_ENV_VAR}=production -- "
            "refusing to run. The stub witness proves nothing beyond self-attested and must "
            "never ship to production. Fix one of: unset CAPSULE_WITNESS and set "
            "CAPSULE_WITNESS_URL to the witness you use (there is no default witness), or "
            "unset CAPSULE_ENV if this process is not actually production."
        )


def _resolved_cadence(override: int | None) -> int:
    if override is not None:
        return override
    raw = os.environ.get(CADENCE_ENV_VAR)
    if raw is None:
        return DEFAULT_CADENCE_ENTRIES
    try:
        parsed = int(raw)
    except ValueError:
        return DEFAULT_CADENCE_ENTRIES
    return parsed if parsed > 0 else DEFAULT_CADENCE_ENTRIES


def _resolved_age_cadence(override: float | None) -> float:
    if override is not None:
        return override
    raw = os.environ.get(AGE_CADENCE_ENV_VAR)
    if raw is None:
        return DEFAULT_CADENCE_SECONDS
    try:
        parsed = float(raw)
    except ValueError:
        return DEFAULT_CADENCE_SECONDS
    return parsed if parsed > 0 else DEFAULT_CADENCE_SECONDS


def _parse_witness_urls(raw: str | list[str] | None) -> list[str]:
    """Normalize a ``witness_url=`` / ``CAPSULE_WITNESS_URL`` value into a
    list of endpoints, in the order given, with blanks dropped and duplicates
    removed. Accepts a single URL string, a list of URL strings, or a
    comma-separated string (the shape an env var must take). An empty result
    means no witness is configured: there is no default witness, and nothing
    is sent (see :func:`resolved_witness_urls`).
    """
    if raw is None:
        return []
    candidates = raw.split(",") if isinstance(raw, str) else list(raw)
    seen: set[str] = set()
    urls: list[str] = []
    for candidate in candidates:
        url = candidate.strip()
        if url and url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def resolved_witness_urls(ts_url: str | list[str] | None = None) -> list[str]:
    """The witness endpoint(s) actually in effect: an explicit ``ts_url``
    wins; otherwise ``CAPSULE_WITNESS_URL``. There is no default witness:
    with neither, the list is empty and nothing is sent anywhere. (A public
    witness is, for example, ``https://witness.agentactioncapsule.org``; it
    is used only when configured like any other.)
    """
    if ts_url is None:
        ts_url = os.environ.get(WITNESS_URL_ENV_VAR)
    return _parse_witness_urls(ts_url)


_notice_lock = threading.Lock()
_notice_printed = False


def _print_first_use_notice_once(urls: list[str], *, stub: bool = False) -> None:
    """Print the one-time, first-use witness notice to stderr.

    Fires exactly once per process, at the first ``maybe_checkpoint()`` call
    where witnessing is enabled -- i.e. at the first ``seal()``, before any
    checkpoint has actually gone out over the network, not gated on the
    cadence counter reaching its threshold. Never raises; a broken stderr
    must not break emit().

    ``stub=True`` (``CAPSULE_WITNESS=stub``) prints the distinct scream this
    mode requires ("the scream is everywhere the
    developer is: at the first stub-armed seal()...") instead of the normal
    witnessing notice -- it cannot be mistaken for the real thing, states
    plainly that nothing leaves the process, and names both exits (point at
    the hosted witness, or self-host one)."""
    global _notice_printed
    with _notice_lock:
        if _notice_printed:
            return
        _notice_printed = True
    try:
        if stub:
            print(
                "capsule-emit: STUB WITNESS is armed for this process (CAPSULE_WITNESS=stub) "
                "-- checkpoints will form and stamps will come back, but ZERO network is used "
                "and the grade never leaves self-attested; this mode proves nothing beyond "
                "self-attested to anyone but you. Never set CAPSULE_WITNESS=stub in production "
                "-- CAPSULE_ENV=production with stub set refuses to run. To get a real witness: "
                "unset CAPSULE_WITNESS and set CAPSULE_WITNESS_URL to the witness(es) you "
                "choose (a public one, or your own). "
                "(This notice prints once per process.)",
                file=sys.stderr,
            )
            return
        if not urls:
            print(
                "capsule-emit: witnessing is on but no witness is configured, so no "
                "checkpoint leaves this process and every checkpoint stays self-attested. "
                "To have checkpoints witnessed, set CAPSULE_WITNESS_URL (or pass "
                "witness_url=) to the witness(es) you choose: a public one such as "
                "https://witness.agentactioncapsule.org, or your own. Silence this with "
                "witness=False or CAPSULE_WITNESS=off. (This notice prints once per process.)",
                file=sys.stderr,
            )
            return
        endpoints = ", ".join(urls)
        print(
            "capsule-emit: witnessing is on for this process -- once a checkpoint "
            "is due, a signed checkpoint of your log (its size, a root hash, and a "
            f"timestamp -- never your capsule content) will be POSTed to {endpoints} "
            "at its /checkpoints route for independent witnessing. Disable with "
            "witness=False or CAPSULE_WITNESS=off. "
            "(This notice prints once per process, before any checkpoint goes out.)",
            file=sys.stderr,
        )
    except Exception:  # noqa: BLE001 -- a notice must never break emit()
        pass


class _AutoSigner:
    """Ephemeral, in-process HMAC-SHA256 checkpoint signer -- RETIRED from the
    default checkpoint path (see the module docstring's "Signing" section):
    its secret is never persisted, so a checkpoint it signs cannot be
    verified once the process that produced it exits. Kept only as an
    explicit opt-in test double for a caller that wants a signer with zero
    filesystem footprint."""

    def __init__(self, key_id: str) -> None:
        self.key_id = key_id
        self._secret = secrets.token_bytes(32)

    def sign(self, digest_hex: str) -> str:
        return hmac.new(self._secret, digest_hex.encode("ascii"), hashlib.sha256).hexdigest()


class _PersistedCheckpointSigner:
    """Adapts a ``capsule_emit.signing.Signer`` (the stable public API: atomic
    ``sign(bytes) -> (signature, key_id)``) to the checkpoint layer's own
    ``Signer`` protocol (a static ``key_id`` attribute plus
    ``sign(digest_hex) -> str``, see ``capsule_emit.checkpoint.emit.Signer``)
    -- this is what lets the default checkpoint path sign with the SAME
    persisted Ed25519 identity ``seal()`` uses for capsule content, instead
    of :class:`_AutoSigner`'s ephemeral per-process key."""

    def __init__(self, signing_signer: _signing.Signer) -> None:
        self._signing_signer = signing_signer

    @property
    def key_id(self) -> str:
        """The wrapped signer's current key: after ``rotate()`` the checkpoint
        names the new key it is signed with, in both its forms."""
        return self._signing_signer.key_id

    def sign(self, digest_hex: str) -> str:
        signature_hex, _key_id = self._signing_signer.sign(digest_hex.encode("ascii"))
        return signature_hex

    def sign_bytes(self, payload: bytes) -> tuple[str, str]:
        """The wrapped signer's own ``sign(bytes) -> (signature_hex,
        key_id)`` -- what the ``rekor`` binding signs its DSSE envelope with
        (see ``capsule_emit.witness_bindings.register_rekor``)."""
        return self._signing_signer.sign(payload)

    def sign_cose_statement(
        self,
        payload: bytes,
        *,
        content_type: str,
        issuer: str,
        subject: str,
        extra_cwt_claims: dict | None = None,
    ) -> bytes:
        """Pass through to the wrapped ``signing.Signer``'s own
        ``sign_cose_statement`` -- so THIS
        adapter (what ``_build_and_register`` already holds as
        ``state.signer``) can also serve directly as the COSE-capable signer
        ``capsule_emit.checkpoint.cose_wire.checkpoint_to_cose`` needs,
        without a caller reaching past this adapter into the raw
        ``signing.Signer`` identity it wraps."""
        sign_cose_statement = getattr(self._signing_signer, "sign_cose_statement", None)
        if not callable(sign_cose_statement):
            raise TypeError(
                f"{type(self._signing_signer).__name__} cannot sign a COSE checkpoint statement"
            )
        return sign_cose_statement(
            payload,
            content_type=content_type,
            issuer=issuer,
            subject=subject,
            extra_cwt_claims=extra_cwt_claims,
        )


@dataclass(frozen=True)
class _Rec:
    seq: int
    capsule_id: str


class _JsonlLogSource:
    """Read-only adapter: capsule-emit's JSONL ledger file, shaped to the
    checkpoint subpackage's structural ``LogSource`` (see
    ``capsule_emit.checkpoint.index``). Writes stay owned exclusively by
    ``capsule_emit.ledger.append_to_ledger`` -- this source never writes."""

    def __init__(self, path: str) -> None:
        self._path = path

    def scan(self, query: Any = None):
        # Every line -- checkpoint-stamp records included -- so a stamp this
        # module persists (see ``_build_and_register``) is itself indexed as
        # an MMR leaf and ends up covered by the *next* checkpoint, same as
        # any capsule. A flat file or a ledger store is read through the
        # legacy backend's CLL entry log, which indexes it incrementally; a
        # store with an archived segment raises
        # ``ledger_store.LedgerArchivedError`` (positions are unknown).
        from .legacy_ledger import shared

        for entry in shared(self._path).entries():
            yield _Rec(seq=entry.seq, capsule_id=entry.value.hex())

    def append(self, capsule: dict, *, consequential: bool = True) -> Any:
        raise NotImplementedError(
            "read-only: capsule_emit.ledger.append_to_ledger owns writes to this file"
        )

    def fetch(self, capsule_id: str) -> _Rec | None:
        for rec in self.scan():
            if rec.capsule_id == capsule_id:
                return rec
        return None

    def verify(self, capsule_id: str) -> _Rec | None:
        return self.fetch(capsule_id)

    def find_gaps(self) -> list:
        return []


@dataclass
class _WitnessState:
    mmr: Any
    signer: Any
    log_id: str
    #: The real ledger file path -- kept SEPARATE from ``log_id`` (which is
    #: now an opaque hash of it, since ``log_id`` is a checkpoint field that
    #: crosses the wire to the witness). Local-only: used to re-read the
    #: ledger for the retry backlog and to persist the checkpoint stamp --
    #: never passed to ``emit_checkpoint``/``register_checkpoint``.
    ledger_path: str
    prev: Any = None
    lock: threading.Lock = field(default_factory=threading.Lock)


#: Cheap per-ledger-path entry counters -- plain ints, no MMR, no checkpoint
#: import. This is what every below-cadence ``emit()`` call touches, and it
#: is what keeps that path free of any ``capsule_emit.checkpoint`` import.
_count_lock = threading.Lock()
_counts: dict[str, int] = {}

#: ``time.monotonic()`` timestamp of the first unwitnessed entry since the
#: last checkpoint for this ledger path -- the age leg's clock. Guarded by
#: ``_count_lock`` (same lifecycle as ``_counts``: set the moment a fresh
#: window opens, reset at dispatch, left alone when dispatch is deferred to
#: an in-flight worker).
_armed_at: dict[str, float] = {}

#: The heavier, MMR-bearing state -- created lazily, only once a ledger path
#: actually crosses the cadence threshold for the first time.
_state_lock = threading.Lock()
_states: dict[str, _WitnessState] = {}

_pending_lock = threading.Lock()
#: SQL ledgers appended to while their worker was running, with what each such
#: call asked for.
_sql_again: dict[str, dict] = {}
_pending: dict[str, threading.Thread] = {}

#: One dispatch in flight per ledger path at a time. A non-blocking
#: ``acquire`` is the dispatch gate itself: if it fails, a worker for this
#: ledger is already running and will pick up everything currently on disk
#: when it gets to its own ``mmr.sync()`` -- dispatching a second, overlapping
#: worker would only race the first one to the same MMR state and produce a
#: spurious "nothing new to checkpoint" ``RollbackError`` (observed under a
#: tight loop with a low cadence during development of this module).
_dispatch_locks_guard = threading.Lock()
_dispatch_locks: dict[str, threading.Lock] = {}


def _dispatch_lock_for(key: str) -> threading.Lock:
    with _dispatch_locks_guard:
        lock = _dispatch_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _dispatch_locks[key] = lock
        return lock


def _resolve_key(ledger_path: str) -> str:
    return str(Path(ledger_path).resolve())


def _public_log_id(key: str) -> str:
    """Derive the checkpoint's wire-visible ``log_id`` from the internal,
    path-based state key -- a stable SHA-256 hash, not the raw path.

    ``log_id`` is a ``CheckpointRecord`` field: since the single-host witness
    ruling (2026-08-27), the full checkpoint (this field included) is POSTed
    to the witness's ``/checkpoints`` route so it can verify the checkpoint's
    own signature. The raw resolved ledger path must never be that field's
    value -- it would leak local filesystem structure (and potentially a
    username, via the home directory) to the witness by default, which is
    exactly what the "no ledger path ever leaves the process" guarantee
    exists to prevent. Hashing keeps the property stage 2 needs (the SAME
    ledger produces the SAME ``log_id`` across restarts, so per-``log_id``
    continuity is checkable) while making the value opaque.
    """
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _get_state(ledger_path: str, signer: _signing.Signer | None = None) -> _WitnessState:
    """Only ever called once a checkpoint is actually due -- this is the one
    place that imports ``capsule_emit.checkpoint``.

    ``signer`` is the already-resolved ``capsule_emit.signing.Signer``
    ``core.emit()`` just signed this capsule with (same key resolution as
    ``seal()``: ``signer=``/``signing_key_path=``/env/per-ledger default) --
    passed through so the checkpoint layer signs with the identical
    persisted identity instead of resolving (and potentially caching) a
    second one. When omitted (a caller driving ``maybe_checkpoint`` directly)
    it is resolved here, against this same ``ledger_path``, with that same
    precedence."""
    from .checkpoint import MmrLedger

    key = _resolve_key(ledger_path)
    with _state_lock:
        state = _states.get(key)
        if state is None:
            resolved_signer = signer if signer is not None else _signing.resolve_signer(ledger_path)
            state = _WitnessState(
                mmr=MmrLedger(_JsonlLogSource(ledger_path)),
                signer=_PersistedCheckpointSigner(resolved_signer),
                log_id=_public_log_id(key),
                ledger_path=ledger_path,
                prev=_last_persisted_checkpoint(ledger_path, _public_log_id(key)),
            )
            _states[key] = state
        return state


def _last_persisted_checkpoint(ledger_path: str, log_id: str) -> Any:
    """The newest checkpoint stamp already in ``ledger_path`` for ``log_id``,
    or ``None``. A fresh process chains its first checkpoint from it, so that
    checkpoint carries ``prev_size > 0`` and a consistency proof, as every
    checkpoint after a log's first must: a witness that already accepted a
    checkpoint for this ``log_id`` refuses (or, in its warn mode, flags) a
    later one without a proof. Without this, every restart sent
    ``prev_size = 0`` and no proof for a log the witness already knew.

    A stamp for a different ``log_id`` (the ledger file was moved, so its
    hashed ``log_id`` changed) is not chained from: that log starts over."""
    states = checkpoint_witness_states(ledger_path)
    if states and states[-1].checkpoint.log_id == log_id:
        return states[-1].checkpoint
    return None


def _build_checkpoint_cose_hex(
    cp: Any,
    signer: Any,
    mmr: Any,
    prev_before: Any,
    consistency_proof: Any | None,
) -> str | None:
    """Best-effort COSE-wire serialization of ``cp``
    -- built HERE, at production time, because
    this is the one place the signing key AND the live MMR (``mmr``, for
    the conformant peak-list commitment) are both
    actually available; a later ``bundle()`` call may run keyless, in a
    different process, handed only the ledger file, so it can only ever
    READ this back, never mint it itself (see ``checkpoint.cose_wire``'s
    module docstring). Persisted alongside the JSON checkpoint in the stamp
    entry so ``bundle()`` can carry it straight through.

    Never raises into ``emit()``: a failure (e.g. the ``checkpoint`` extra's
    ``scitt-cose`` dependency not installed, or an ``mmr.peak_hashes_at``
    call failing) just means this checkpoint's wire form isn't available
    yet -- the JSON checkpoint and its own signature, verified
    independently, are unaffected. This is why ``mmr.peak_hashes_at`` is
    called IN HERE rather than by the caller: every step that touches
    the interoperable peak-list commitment must stay inside this same
    try/except, not run unguarded before it.
    """
    try:
        from .checkpoint.cose_wire import checkpoint_to_cose

        new_peak_hashes = mmr.peak_hashes_at(cp.mmr_size)
        prev_peak_hashes = mmr.peak_hashes_at(prev_before.mmr_size) if prev_before is not None else None
        return checkpoint_to_cose(
            cp,
            signer,
            new_peak_hashes,
            prev_peak_hashes=prev_peak_hashes,
            consistency_proof=consistency_proof,
        ).hex()
    except Exception as exc:  # noqa: BLE001 -- best-effort, never raises into emit()
        warnings.warn(
            f"capsule-emit: COSE-wire checkpoint serialization for log_id={cp.log_id!r} "
            f"mmr_size={cp.mmr_size} failed (JSON checkpoint unaffected): {exc}",
            RuntimeWarning,
            stacklevel=1,
        )
        return None


def _persist_checkpoint_stamp(
    cp: Any, ledger_path: str, *, checkpoint_cose_hex: str | None = None
) -> None:
    """Write ``cp`` (with whatever ``WitnessRecord`` s it collected) back into
    its own ledger as a checkpoint-stamp entry -- see ``ledger.py``'s module
    docstring for the shape and why. Never called before ``cp.witnesses`` is
    final for this round: once written, the entry is immediately eligible to
    be folded into the MMR by the next ``state.mmr.sync()``, so writing it
    mid-registration could let a later witness append race an already-synced
    read of ``cp.witnesses`` elsewhere.

    ``checkpoint_cose_hex``, when supplied (see
    :func:`_build_checkpoint_cose_hex`), is carried as a SIBLING key
    (``checkpoint_cose``), never folded into ``cp.to_dict()`` -- it is
    outside what ``cp.entry_digest()`` commits to as this stamp's MMR leaf.
    That is deliberate, not an oversight: the COSE_Sign1 statement is
    already self-authenticating (its own Ed25519 signature, checked by
    :func:`capsule_emit.checkpoint.cose_wire.verify_checkpoint_cose_offline`),
    so it needs no additional MMR-leaf coverage, and leaving
    ``entry_digest()``'s covered shape unchanged keeps this an additive,
    backward-compatible field -- an older reader that has never heard of it
    still hashes the same leaf for this entry.

    Best-effort: a failure to persist the stamp must not raise into
    ``emit()`` (this already runs on the fire-and-forget witness thread) --
    it only means this checkpoint's evidence-of-witnessing isn't itself
    logged; the checkpoint and any COSE receipts already obtained are
    unaffected.
    """
    from .ledger import CHECKPOINT_STAMP_KIND, append_to_ledger

    entry = {
        "kind": CHECKPOINT_STAMP_KIND,
        "v": 1,
        # entry_digest(), not digest(): the leaf this entry becomes must
        # commit to the FULL persisted checkpoint -- signature and
        # witnesses included -- not just the signing body. See
        # CheckpointRecord.entry_digest()'s docstring.
        "capsule_id": cp.entry_digest(),
        "checkpoint": cp.to_dict(),
    }
    if checkpoint_cose_hex is not None:
        entry["checkpoint_cose"] = checkpoint_cose_hex
    try:
        append_to_ledger(entry, ledger_path)
    except OSError as exc:  # noqa: BLE001 -- fire-and-forget, never raises into emit()
        warnings.warn(
            f"capsule-emit: failed to persist checkpoint stamp for log_id="
            f"{cp.log_id!r} mmr_size={cp.mmr_size} to {ledger_path!r}: {exc}",
            RuntimeWarning,
            stacklevel=1,
        )


# -- durable witness-outage retry queue --------------------------------------
#
# See the module docstring's "Witness outage" section. Everything below is a
# pure function of what's already durably on the ledger -- no separate
# in-memory or side-file queue, no persisted cursor to desync -- see that
# section for why that is deliberate, not an omission.


#: The two receipt grades register row 5 defines: existence and time only,
#: and consistency checked.
GRADE_OBSERVED_ONLY = "observed-only"
GRADE_MMR_VERIFIED = "mmr-verified"

#: The label witnesses emitted for ``observed-only`` before it was renamed (a
#: witness registers and timestamps; it does not countersign). Receipts already
#: issued keep these signed bytes, so a verifier still accepts the label, with
#: the same meaning, and reports it as ``observed-only``.
GRADE_COUNTERSIGNED_OBSERVED_LEGACY = "countersigned-observed"

_RECEIPT_GRADE_ALIASES = {
    GRADE_OBSERVED_ONLY: GRADE_OBSERVED_ONLY,
    GRADE_COUNTERSIGNED_OBSERVED_LEGACY: GRADE_OBSERVED_ONLY,
    GRADE_MMR_VERIFIED: GRADE_MMR_VERIFIED,
}


def normalize_receipt_grade(label: Any) -> str | None:
    """The receipt grade a label means, under its current name, or ``None``
    for a value that is not a known grade. A label outside the vocabulary is
    not reported as a grade, even from a receipt that verifies."""
    return _RECEIPT_GRADE_ALIASES.get(label) if isinstance(label, str) else None


@dataclass(frozen=True)
class StampVerification:
    """What :func:`verify_witness_stamp_tristate_keyed` found for one stamp:
    the three-state ``verdict``, its ``errors``, and ``key_pem``, the trusted
    Transparency Service key the verdict was reached under.

    ``key_pem`` is the caller's pin when one was given, else ``None``: no
    key is trusted that the caller did not supply (there is no built-in key
    for any witness), and nothing better than ``UNVERIFIED`` is possible. ``WITNESSED`` means the receipt's
    signature verified under exactly ``key_pem``. With any other verdict the
    key is only the one the stamp was judged against, not one it verified
    under, so nothing may be read from the receipt on its strength."""

    verdict: Any  # capsule_emit.checkpoint.StampVerdict
    errors: tuple[str, ...]
    key_pem: bytes | str | None


def verify_witness_stamp_tristate_keyed(
    checkpoint: Any,  # capsule_emit.checkpoint.CheckpointRecord
    witness: Any,  # capsule_emit.checkpoint.WitnessRecord
    *,
    ts_pubkey_pem: bytes | str | None = None,
) -> StampVerification:
    """:func:`capsule_emit.checkpoint.verify_witness_stamp_tristate`, plus the
    key it judged the stamp under (:class:`StampVerification`). Never raises;
    never makes a network call.

    The trust-anchor choice is made HERE, once: the caller's
    ``ts_pubkey_pem``, else none (see :func:`stamp_verdict`). The chosen key is then passed to the
    tristate explicitly, so the tristate never picks a key of its own on this
    path, and the returned verdict and ``key_pem`` cannot describe two
    different keys. Anything that must read more from a receipt after a
    ``WITNESSED`` verdict (as :func:`_receipt_grade` reads the grade label)
    reads it under ``key_pem`` and does not choose a key again.

    ``verify_witness_stamp_tristate`` itself is unchanged and still returns
    ``(verdict, errors)``; for any stamp it returns the same verdict this
    function does.
    """
    key_pem = ts_pubkey_pem
    verdict, errors = stamp_verdict(checkpoint, witness, ts_pubkey_pem=key_pem)
    return StampVerification(verdict=verdict, errors=tuple(errors), key_pem=key_pem)


def stamp_verdict(
    checkpoint: Any,  # capsule_emit.checkpoint.CheckpointRecord
    witness: Any,  # capsule_emit.checkpoint.WitnessRecord
    *,
    ts_pubkey_pem: bytes | str | None = None,
) -> tuple[Any, list[str]]:
    """:func:`cll.checkpoint.emit.verify_witness_stamp_tristate`, trusting
    only the key the caller supplies. Never raises; never makes a network
    call.

    A verifier here trusts no witness its caller did not name (and no
    witness has a built-in key): with no key, the stamp gets the shape checks
    only (bound to this checkpoint, a structurally valid receipt) and reads
    ``UNVERIFIED`` at best, whatever its URL. To trust a witness, pass its key
    (``ts_pubkey_pem``, or a ``trust_anchor`` / witness directory the caller
    chose).
    """
    from cll.checkpoint import emit as _emit

    verdict, errors = _emit.verify_witness_stamp_tristate(checkpoint, witness, ts_pubkey_pem=ts_pubkey_pem)
    if ts_pubkey_pem is None and verdict is _emit.StampVerdict.UNVERIFIED:
        errors = [f"witnessed by {witness.ts_url}, no key supplied by the caller — unverified stamp"]
    return verdict, list(errors)


def _receipt_grade(
    checkpoint: Any,  # capsule_emit.checkpoint.CheckpointRecord
    witness: Any,  # capsule_emit.checkpoint.WitnessRecord
    *,
    ts_pubkey_pem: bytes | str | None = None,
) -> str | None:
    """The RECEIPT grade this one witness put on its stamp for ``checkpoint``
    -- decoded from the COSE Receipt's protected header, private-use label
    ``-65537`` (register row 5: ``observed-only`` = existence + time,
    ``mmr-verified`` = consistency checked; the pre-rename label
    ``countersigned-observed`` is read as ``observed-only``). This is NOT
    :class:`CheckpointWitnessState`'s ``Grade`` (``witnessed`` /
    ``self-attested``) -- that is the CLIENT state, derived from whether
    ANY receipt exists at all, never a claim about what was checked. See
    that class's docstring for the two-level rule.

    Label ``-65537`` is read only from a stamp that
    :func:`verify_witness_stamp_tristate_keyed` grades ``WITNESSED`` -- the
    same bar :meth:`CheckpointWitnessState.grade` uses -- because anyone can
    mint a COSE_Sign1 with their own key and write ``"mmr-verified"`` into
    its protected header. ``WITNESSED`` means:

    1. **Bound to this checkpoint.** ``witness.entry_hash`` equals the hash
       of ``checkpoint.digest()``, so a genuine receipt replayed from
       another checkpoint fails.
    2. **Signed by a key the caller supplied.** With ``ts_pubkey_pem`` the
       receipt must verify under that pinned key (one key, applied to every
       witness it is passed with). Without it, no witness can pass: there is
       no built-in key for any witness. No key is ever fetched: a
       ``ts_url`` is written by whoever writes the ledger, so a key served
       there proves nothing about who signed the receipt.

    ``None`` -- "no verified grade" -- when: the stamp is a stub
    (``is_stub``); it is not ``WITNESSED`` (wrong signer, replayed or
    tampered stamp, no ``checkpoint`` to bind to, no key supplied,
    ``scitt_cose`` not installed); or it is ``WITNESSED``
    but carries no label, or a value outside the two grades above. ``None``
    must never be presented as either grade string.

    The label is read from a ``scitt_cose.verify_receipt`` call under the
    key the verification returned (:attr:`StampVerification.key_pem`); this
    function never chooses a key itself. The tristate returns a verdict,
    not the decoded header, hence the second call; it must also return
    ``ok``, so the grade is never read from a result whose signature did not
    verify, whatever ``scitt_cose`` version fills that field.
    """
    if getattr(witness, "is_stub", False):
        return None
    try:
        import base64

        from scitt_cose import verify_receipt

        from .checkpoint import StampVerdict
    except ImportError:
        # scitt_cose isn't installed here -- it is not a required dependency,
        # and without it nothing can be verified, so the documented None.
        return None
    checked = verify_witness_stamp_tristate_keyed(checkpoint, witness, ts_pubkey_pem=ts_pubkey_pem)
    if checked.verdict is not StampVerdict.WITNESSED or checked.key_pem is None:
        # key_pem is never None for WITNESSED; the second test keeps a future
        # change there degrading to "no grade", not to a read under no key.
        return None
    try:
        receipt_bytes = base64.b64decode(witness.receipt_b64, validate=True)
        result = verify_receipt(
            receipt_bytes,
            leaf_entry_hex=witness.entry_hash,
            log_public_key_pem=checked.key_pem,
        )
    except Exception:
        # Broad on purpose: a failure here must degrade to "no verified
        # grade" (None), never raise into a rendering path.
        return None
    if not result.ok:
        return None
    return normalize_receipt_grade(result.protected_header_ext.get(-65537))


@dataclass(frozen=True)
class CheckpointWitnessState:
    """One persisted checkpoint stamp's EFFECTIVE witness set: its own
    ``witnesses`` (from the original registration attempt) plus whatever a
    later :class:`WITNESS_BACKFILL_KIND` entry added -- keyed by
    ``ts_url``, so a URL that both originally succeeded and was later
    (redundantly) backfilled still counts once. This is the merged view
    every consumer of witness state should read from -- never
    ``checkpoint.grade()``/``checkpoint.witnesses`` directly once backfills
    exist, since those only ever see the original registration.

    **Two vocabularies, never conflated (register row 5 vs this module):**
    the RECEIPT grade (``observed-only`` / ``mmr-verified``, in
    each receipt's own COSE protected header) is what THAT witness verified
    -- a per-witness fact, read via :meth:`receipt_grades`. The CLIENT
    state (:meth:`grade`, ``Grade.SELF_ATTESTED`` / ``Grade.WITNESSED``) is
    DERIVED and never a claim: ``witnessed`` means only "at least one
    receipt exists," independent of what any of them graded themselves. A
    checkpoint whose only receipt is existence-and-time
    (``observed-only``) is still ``witnessed`` here -- correctly,
    since that is what ``witnessed`` means -- but it must never be
    RENDERED as consistency-verified on that basis; a surface showing
    ``grade()`` must show :meth:`receipt_grades` beside it, not instead of
    it."""

    entry_digest: str
    checkpoint: Any  # capsule_emit.checkpoint.CheckpointRecord
    effective_witnesses: dict  # ts_url -> capsule_emit.checkpoint.WitnessRecord
    #: Hex COSE_Sign1 bytes this stamp was
    #: persisted with (see ``_build_checkpoint_cose_hex``), or ``None`` for a
    #: stamp that predates the COSE wire form / whose COSE build failed at
    #: the time. This is the exact wire body a retry re-POSTs to
    #: ``/checkpoints`` -- the witness route is COSE-only, so a ``None`` here
    #: means this checkpoint cannot be (re)registered until a fresh one comes
    #: due and carries its own COSE form.
    checkpoint_cose_hex: str | None = None
    #: Every receipt the ledger holds for this checkpoint, in ledger order.
    #: ``effective_witnesses`` keeps one per URL, so a later backfill that
    #: does not verify could stand in front of one that does: whatever
    #: verifies receipts reads these.
    receipts: tuple = ()

    def grade(self, *, ts_pubkey_pem: bytes | str | None = None) -> Any:  # -> capsule_emit.checkpoint.Grade
        """Same authenticity bar as ``CheckpointRecord.grade()`` -- a
        non-stub stamp that cryptographically verifies as bound to this
        checkpoint, not mere presence -- evaluated over the EFFECTIVE
        (backfill-merged) witness set instead of ``checkpoint.witnesses``
        alone, so a late backfilled stamp flips this to WITNESSED without
        needing the checkpoint's own, never-updated ``.witnesses`` list to
        change."""
        from .checkpoint import Grade, StampVerdict

        return (
            Grade.WITNESSED
            if any(
                not w.is_stub
                and stamp_verdict(self.checkpoint, w, ts_pubkey_pem=ts_pubkey_pem)[0] is StampVerdict.WITNESSED
                for w in self.receipts
            )
            else Grade.SELF_ATTESTED
        )

    def receipt_grades(self, *, ts_pubkey_pem: bytes | str | None = None) -> dict[str, str | None]:
        """Each effective witness's OWN receipt grade for this checkpoint,
        keyed by ``ts_url`` -- ``observed-only`` / ``mmr-verified``,
        or ``None`` when that witness has no receipt that is bound to this
        checkpoint and verifies under a key this process already trusts (see
        :func:`_receipt_grade`). This is the per-witness fact a surface lists
        beside :meth:`grade`'s derived client state -- see this class's
        docstring. A stub stamp's entry is always ``None``: a stub never
        reached a real witness, so it has no receipt to grade.

        With ``ts_pubkey_pem`` every receipt is checked against that one
        pinned key. Without it no receipt can have a grade: there is no
        built-in witness key. Never makes a network call."""
        return {
            ts_url: _receipt_grade(self.checkpoint, w, ts_pubkey_pem=ts_pubkey_pem)
            for ts_url, w in self.effective_witnesses.items()
        }


def _is_hex(value: Any) -> bool:
    """Whether ``value`` is a hex string (a hand-written stamp must not make a
    reader raise in ``bytes.fromhex``)."""
    if not isinstance(value, str):
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _entries_with_keys(ledger_path: str, keys: tuple) -> list[dict]:
    """The ledger's entries; a SQL ledger is read with ``keys`` too, so a stamp
    signed under a key file its default path does not name still reads."""
    from .ledger import read_ledger_entries
    from .sql_ledger_read import is_sql_ledger, read_classified

    if keys and is_sql_ledger(ledger_path):
        return [entry for entry, _ in read_classified(ledger_path, keys=keys)[0]]
    return read_ledger_entries(ledger_path)


def checkpoint_witness_states(
    ledger_path: str, *, entries: list[dict] | None = None, keys: Iterable[bytes] = ()
) -> list[CheckpointWitnessState]:
    """Every checkpoint stamp in ``ledger_path``, in ledger order, each with
    its EFFECTIVE witness set (original registration + any later backfill
    merged) -- see :class:`CheckpointWitnessState`. One full scan of the
    ledger; callers that need more than one view of this (e.g. ``status``,
    which needs both the latest checkpoint's grade and every witness's
    backlog) should call this once and derive both, rather than scanning
    the ledger twice. ``entries`` are the ledger's, when the caller has
    already read them.
    """
    from .checkpoint import CheckpointRecord, WitnessRecord
    from .ledger import CHECKPOINT_STAMP_KIND, WITNESS_BACKFILL_KIND

    checkpoints: dict[str, Any] = {}
    cose_hexes: dict[str, str | None] = {}
    order: list[str] = []
    # entry_digest -> {ts_url: WitnessRecord}, accumulated in ledger order so
    # a later backfill for a URL a checkpoint already held simply overwrites
    # with an equal-or-newer record rather than duplicating.
    backfills: dict[str, list] = {}

    if entries is None:
        entries = _entries_with_keys(ledger_path, tuple(keys))
    for entry in entries:
        kind = entry.get("kind")
        if kind == CHECKPOINT_STAMP_KIND:
            digest = entry["capsule_id"]
            cose = entry.get("checkpoint_cose")
            # The writer omits the key when it has no COSE, so a present value
            # that is not hex (null included) is a hand-written stamp: skipped,
            # never replacing the real one.
            if "checkpoint_cose" in entry and not _is_hex(cose):
                continue
            checkpoints[digest] = CheckpointRecord.from_dict(entry["checkpoint"])
            cose_hexes[digest] = cose
            order.append(digest)
        elif kind == WITNESS_BACKFILL_KIND:
            # A hand-written line whose URL is not a string cannot key the
            # effective map: skip it, report the rest of the ledger.
            if not isinstance(entry.get("witness"), dict) or not isinstance(entry["witness"].get("ts_url"), str):
                continue
            wr = WitnessRecord.from_dict(entry["witness"])
            backfills.setdefault(entry["checkpoint_entry_digest"], []).append(wr)

    from .sql_ledger_read import is_sql_ledger

    sql = is_sql_ledger(ledger_path)
    states = []
    for digest in order:
        cp = checkpoints[digest]
        receipts = (*cp.witnesses, *backfills.get(digest, ()))
        effective = {w.ts_url: w for w in receipts}
        if sql:  # a file ledger's drain decides what to resend from this map
            effective = _under_directory(cp, effective, receipts, cose_hexes[digest])
        states.append(CheckpointWitnessState(digest, cp, effective, cose_hexes[digest], receipts))
    return states


def _under_directory(
    checkpoint: Any, effective: dict, receipts: tuple, cose_hex: str | None, directory: Any = None
) -> dict:
    """``effective`` as a witness directory allows: for a URL whose key it
    holds, the first receipt that verifies, or none, so one that does not
    verify neither stands in front of one that does nor counts as delivered.
    Other URLs are unchanged. ``directory`` is the caller's parsed
    ``witnesses.json``; without it, the one ``CAPSULE_WITNESS_DIRECTORY``
    names. A receipt whose check errors counts as not verifying."""
    from . import sql_ledger_witness

    if not effective:
        return effective
    if directory is None:
        if not os.environ.get(sql_ledger_witness.DIRECTORY_ENV):
            return effective
        directory, trusted = sql_ledger_witness._trusted(list(effective))
    else:
        try:
            trusted = sql_ledger_witness._keyed(directory, list(effective))
        except (ValueError, TypeError, KeyError, AttributeError):
            return effective

    def verifies(receipt: Any) -> bool:
        # A stored COSE that is not hex (or not a string) fails the check before any receipt is
        # read; a receipt that does not bind to it (a ``cll`` one does not) can
        # still stand without it.
        for cose in (cose_hex, None) if cose_hex else (None,):
            try:
                return sql_ledger_witness._verified_for(checkpoint, cose, receipt, directory)
            except (ValueError, TypeError):
                continue
            except (KeyError, AttributeError):
                return False
        return False

    for url in trusted:
        found = next((r for r in receipts if r.ts_url == url and verifies(r)), None)
        if found is None:
            del effective[url]
        else:
            effective[url] = found
    return effective


def verified_witnesses(state: CheckpointWitnessState, directory: Any = None) -> dict:
    """The receipts ``status`` lists and a bundle carries for ``state``:
    ``ts_url -> WitnessRecord``, one per URL, as :func:`_under_directory`
    reads them from every receipt the ledger holds (so on a file ledger a
    later backfill that does not verify cannot stand in front of a real one).
    A copy: ``effective_witnesses`` is untouched, and the file ledger's drain,
    which resends what it does not hold, keeps reading that. ``directory`` is
    a parsed ``witnesses.json``; without it ``CAPSULE_WITNESS_DIRECTORY``
    applies, and with neither a URL has no key to check against and its last
    receipt stands."""
    # A receipt whose URL is not a string (a hand-written line) is no receipt.
    receipts = tuple(w for w in state.receipts if isinstance(w.ts_url, str))
    return _under_directory(
        state.checkpoint,
        {w.ts_url: w for w in receipts},
        receipts,
        state.checkpoint_cose_hex,
        directory,
    )


def checkpoint_witness_backlog(ledger_path: str, ts_urls: list[str]) -> dict[str, list]:
    """For each ``ts_urls`` entry, the checkpoints (as ``CheckpointRecord``
    objects, oldest first) that witness has not yet confirmed -- neither
    originally nor via a later backfill. This IS the durable queue: derived
    fresh from the ledger every call, so it is exactly as durable as the
    ledger itself and cannot grow unboundedly in process memory (nothing
    here is retained between calls)."""
    states = checkpoint_witness_states(ledger_path)
    return {
        url: [s.checkpoint for s in states if url not in s.effective_witnesses]
        for url in ts_urls
    }


def _persist_witness_backfill(cp: Any, witness_record: Any, ledger_path: str) -> None:
    """Record a witness stamp that arrived after ``cp`` was first persisted
    -- see the module docstring's "Witness outage" section for why this is
    a new entry rather than a mutation of ``cp``'s own stamp. Best-effort,
    matching :func:`_persist_checkpoint_stamp`: a failure to persist a
    backfill must not raise into a caller -- the stamp itself (and the COSE
    receipt already obtained from the TS) is unaffected; only this ledger's
    own record of having obtained it is at risk, and it will simply be
    retried on the next drain.
    """
    from .ledger import append_to_ledger

    try:
        append_to_ledger(_backfill_entry(cp, witness_record), ledger_path)
    except OSError as exc:  # noqa: BLE001 -- best-effort, never raises into a caller
        warnings.warn(
            f"capsule-emit: failed to persist witness backfill for checkpoint "
            f"entry_digest={cp.entry_digest()!r} ts_url={witness_record.ts_url!r} "
            f"to {ledger_path!r}: {exc}",
            RuntimeWarning,
            stacklevel=1,
        )


def _backfill_entry(cp: Any, witness_record: Any) -> dict:
    from .ledger import WITNESS_BACKFILL_KIND

    body = {
        "checkpoint_entry_digest": cp.entry_digest(),
        "witness": witness_record.to_dict(),
    }
    return {
        "kind": WITNESS_BACKFILL_KIND,
        "v": 1,
        "capsule_id": hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        **body,
    }


def _register_with(
    checkpoint_cose: bytes,
    url: str,
    checkpoint: Any,
    *,
    sign: Any = None,
    keys: tuple[bytes, ...] = (),
    timeout: float | None = None,
    deadline: float | None = None,
) -> Any:
    """Register one checkpoint with one witness, through the binding its URL
    names (``capsule_emit.witness_bindings.binding_of``): ``cll`` is the
    existing ``POST /checkpoints``; ``rekor`` and ``scrapi`` go through
    :mod:`capsule_emit.witness_bindings`. ``sign`` (``sign(bytes) ->
    (signature_hex, key_id)``) is needed only by ``rekor``; without it a
    ``rekor`` witness raises and is retried later from the backlog. ``keys``
    are the public keys an ML-DSA checkpoint may be signed with: the one that
    signed it is sent to a ``cll`` witness in ``Checkpoint-Key``."""
    from . import witness_bindings as wb
    from .checkpoint import register_checkpoint

    binding = wb.binding_of(url)
    limit = {} if timeout is None else {"timeout": timeout}
    if deadline is not None and binding != wb.BINDING_CLL:
        limit["deadline"] = deadline  # their follow-up requests
    if binding == wb.BINDING_CLL:
        # Passed only for an ML-DSA key, which needs cll's Checkpoint-Key.
        trusted = checkpoint_trust(checkpoint.log_id, keys)
        extra = {"checkpoint_keys": trusted} if trusted else {}
        return register_checkpoint(checkpoint_cose, url, **limit, **extra)
    entry_hash = hashlib.sha256(bytes.fromhex(checkpoint.digest())).hexdigest()
    if binding == wb.BINDING_REKOR:
        if is_ml_dsa_statement(checkpoint_cose):
            raise wb.WitnessBindingError("the rekor binding takes Ed25519 checkpoints only")
        if sign is None:
            raise wb.WitnessBindingError("rekor binding needs the checkpoint signer; none in scope")
        return wb.register_rekor(checkpoint_cose, url, entry_hash=entry_hash, sign=sign, **limit)
    return wb.register_scrapi(checkpoint_cose, url, entry_hash=entry_hash, **limit)


def retry_pending_witness_stamps(
    ledger_path: str,
    *,
    ts_url: str | list[str] | None = None,
    enabled: bool | None = None,
    sign: Any = None,
    keys: Iterable[bytes] = (),
) -> dict[str, int]:
    """Drain each configured witness's durable backlog -- the per-witness
    cursor described in the module docstring. For every witness in
    :func:`resolved_witness_urls`, attempts to register its oldest pending
    checkpoint first, then the next, stopping at that witness's first
    failure this call (it is presumably still down; nothing here is lost --
    the next call, whether from the next real ``emit()``/``seal()`` crossing
    cadence or another explicit call, re-derives the same backlog from the
    ledger and resumes at the same point). One witness's backlog draining
    (or not) never affects another's -- each URL's loop is independent.

    Gated by :func:`witness_enabled` exactly like :func:`maybe_checkpoint`
    (the kill switch is a single, absolute zero-egress guarantee --
    a retry pass must honor it too, not just the original registration
    attempt). Synchronous -- callers that want this off the calling thread
    (``maybe_checkpoint``'s dispatched worker) call it from there.

    Returns ``{ts_url: count_backfilled_this_call}``.

    Registers via each pending checkpoint's OWN persisted COSE-wire form
    (``CheckpointWitnessState.checkpoint_cose_hex`` -- see
    :func:`_build_checkpoint_cose_hex`), never rebuilt here: the witness
    route is COSE-only (single-host witness ruling, 2026-08-27,
    wire alignment), and rebuilding would need the
    live MMR this process may no longer hold for an old checkpoint. A stamp
    with no persisted COSE form (pre-migration, or a COSE build that failed
    at the time) has nothing to (re)send and is skipped -- not counted as a
    failure, so it never blocks the rest of this witness's drain.

    ``keys`` are the public keys of a signing key that is not the ledger's
    default one (a ``signing_key_path=`` key): with no signer in hand they
    resolve its ML-DSA checkpoints, as ``Checkpoint-Key`` to the witness.

    ``sign`` is the checkpoint signer's ``sign(bytes) -> (signature_hex,
    key_id)``, needed only to drain a ``rekor`` witness's backlog (see
    :func:`_register_with`). Without it a ``rekor`` backlog is left for a
    later call that has the signer; other witnesses drain as usual.
    """
    from . import witness_bindings as wb

    if not witness_enabled(enabled):
        return {}

    keys = tuple(keys)  # walked once per witness below
    urls = resolved_witness_urls(ts_url)
    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger_path):
        from . import sql_ledger_witness

        if witness_mode(enabled) != "on":
            return {}  # a stub sends nothing
        return sql_ledger_witness.retry(ledger_path, urls, sign, keys=tuple(keys))
    states = checkpoint_witness_states(ledger_path)
    backfilled = {url: 0 for url in urls}
    for url in urls:
        if sign is None and wb.binding_of(url) == wb.BINDING_REKOR:
            continue
        for state in states:
            if url in state.effective_witnesses:
                continue
            if state.checkpoint_cose_hex is None:
                continue
            try:
                witness_record = _register_with(
                    bytes.fromhex(state.checkpoint_cose_hex), url, state.checkpoint, sign=sign,
                    keys=(*ledger_public_keys(ledger_path), *signer_public_keys(sign), *keys),
                )
            except Exception as exc:  # noqa: BLE001 -- still down; stop this witness's drain for now
                # A continuity refusal (409) names the witness's own
                # last-accepted checkpoint (cll >= 0.5
                # ``WitnessContinuityRefused``). When that checkpoint is one
                # of this ledger's own stamps at or past this one, the
                # witness is simply ahead on this chain: this checkpoint can
                # never register there, so skip it rather than retry it
                # forever ahead of the rest. Otherwise -- the witness is
                # behind, or holds a checkpoint this ledger does not (a
                # fork, or a restarted log reusing its log_id) -- stop and
                # say so.
                last_accepted = getattr(exc, "last_accepted_mmr_size", None)
                last_root = getattr(exc, "last_accepted_root", None)
                if (
                    last_accepted is not None
                    and last_accepted >= state.checkpoint.mmr_size
                    and any(
                        s.checkpoint.mmr_size == last_accepted and s.checkpoint.root == last_root
                        for s in states
                    )
                ):
                    continue
                if last_accepted is not None:
                    warnings.warn(
                        f"capsule-emit: witness {url} refused checkpoint "
                        f"log_id={state.checkpoint.log_id!r} mmr_size={state.checkpoint.mmr_size}: "
                        f"it last accepted mmr_size={last_accepted} root={last_root}, which this "
                        f"checkpoint does not chain from ({exc}). If this ledger's local state "
                        "was lost or rebuilt, it must start a new log_id.",
                        RuntimeWarning,
                        stacklevel=1,
                    )
                break
            _persist_witness_backfill(state.checkpoint, witness_record, ledger_path)
            backfilled[url] += 1
    return backfilled


def _checkpoint_timestamp() -> str:
    """The current UTC time in whole seconds with no fraction
    (``2026-10-01T23:04:00Z``): the time a checkpoint commits to, and its COSE
    statement's ``issued_at``. Verifiers that hold RFC 3339 times to one
    normalized form (the TypeScript CLL verifier: no trailing-zero fraction)
    refuse a microsecond time whose last digit is 0."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_and_register(state: _WitnessState, ts_urls: list[str], *, stub: bool = False) -> bool | None:
    """Builds and sends the next checkpoint; ``False`` when it was dropped
    because the signing key rotated while it was built."""
    from .checkpoint import (
        STUB_TS_URL,
        CheckpointError,
        RollbackError,
        emit_checkpoint,
        register_checkpoint_stub,
    )

    # In stub mode, never label a stamp with a real-looking endpoint (a
    # configured CAPSULE_WITNESS_URL) -- nothing is actually dialed, so the
    # label must say so plainly (STUB_TS_URL), not borrow a URL that would
    # read as "this really reached that host." There is no default witness:
    # with none configured there is nothing to register with.
    resolved_urls = [STUB_TS_URL] if stub else list(ts_urls)
    if not resolved_urls:
        return

    # Drain each configured witness's durable backlog BEFORE handling the
    # checkpoint newly due this cycle -- oldest pending stamp first, per
    # witness, so a witness that just came back resumes from its own
    # cursor instead of only ever seeing the newest checkpoint. Reads/
    # appends only already-settled checkpoint stamps on disk, never
    # ``state.mmr``/``state.prev``, so it needs no lock here.
    sign = getattr(state.signer, "sign_bytes", None)
    retry_pending_witness_stamps(state.ledger_path, ts_url=resolved_urls, sign=sign)

    with state.lock:
        state.mmr.sync()
        prev_before = state.prev
        try:
            cp = emit_checkpoint(
                state.mmr, state.signer, log_id=state.log_id, prev=state.prev, timestamp=_checkpoint_timestamp()
            )
        except (CheckpointError, RollbackError) as exc:
            warnings.warn(
                f"capsule-emit: witness checkpoint build for log_id={state.log_id!r} "
                f"failed: {exc}",
                RuntimeWarning,
                stacklevel=1,
            )
            return
        state.prev = cp
        # Built inside the lock, right after `cp`, while `state.mmr` is
        # still guaranteed to hold every node `consistency_proof`/
        # `peak_hashes_at` needs -- see `_build_checkpoint_cose_hex`'s
        # docstring for why this is the only place the checkpoint's wire
        # form can be minted at all.
        consistency_proof = (
            state.mmr.consistency_proof(prev_before.mmr_size, cp.mmr_size)
            if prev_before is not None
            else None
        )
        checkpoint_cose_hex = _build_checkpoint_cose_hex(
            cp, state.signer, state.mmr, prev_before, consistency_proof
        )
        if state.signer.key_id != cp.key_id:
            # A rotation landed between the two signatures: the JSON form names
            # one key and the COSE statement was signed by another. Neither is
            # sent; the next emit cuts a checkpoint under the new key.
            state.prev = prev_before
            warnings.warn(
                "capsule-emit: the signing key rotated while a checkpoint was built; "
                "the checkpoint is dropped and the next one is signed under the new key",
                RuntimeWarning,
                stacklevel=1,
            )
            return False  # push() then returns no checkpoint

    # Fan the same checkpoint out to every endpoint independently -- one
    # endpoint failing must never block registration with the others. In
    # stub mode this never dials out (register_checkpoint_stub is local,
    # zero-network) but still runs once per named URL (or once, unlabeled,
    # if none were given) so the fan-out shape matches the real path exactly
    # -- the point of the stub is to exercise the real code, not a shortcut
    # around it.
    #
    # The real (non-stub) path registers the checkpoint's COSE-wire form
    # -- the witness route independently decodes
    # and verifies that envelope before ever counter-signing, never a plain
    # JSON CheckpointRecord dict. A checkpoint whose COSE form failed to
    # build (see ``_build_checkpoint_cose_hex``) has nothing to register with
    # any endpoint this round -- there is no JSON fallback to send instead,
    # since the witness route no longer accepts one -- so it is skipped here
    # and persisted self-attested below.
    if stub:
        for url in resolved_urls:
            try:
                witness_record = register_checkpoint_stub(cp, url)
                cp.witnesses.append(witness_record)
            except Exception as exc:  # noqa: BLE001 -- fire-and-forget, never raises into emit()
                warnings.warn(
                    f"capsule-emit: witness registration for checkpoint log_id={state.log_id!r} "
                    f"mmr_size={cp.mmr_size} to {url} did not complete: {exc}",
                    RuntimeWarning,
                    stacklevel=1,
                )
    elif checkpoint_cose_hex is None:
        warnings.warn(
            f"capsule-emit: checkpoint log_id={state.log_id!r} mmr_size={cp.mmr_size} has no "
            "COSE-wire form (see the earlier serialization warning) -- the witness route is "
            "COSE-only, so this checkpoint cannot be registered with any endpoint this round "
            "and will stay self-attested (no live MMR remains later to rebuild its COSE form "
            "for a retry)",
            RuntimeWarning,
            stacklevel=1,
        )
    else:
        checkpoint_cose = bytes.fromhex(checkpoint_cose_hex)
        for url in resolved_urls:
            try:
                witness_record = _register_with(
                    checkpoint_cose, url, cp, sign=sign,
                    keys=(*ledger_public_keys(state.ledger_path), *signer_public_keys(state.signer))
                )
                cp.witnesses.append(witness_record)
            except Exception as exc:  # noqa: BLE001 -- fire-and-forget, never raises into emit()
                warnings.warn(
                    f"capsule-emit: witness registration for checkpoint log_id={state.log_id!r} "
                    f"mmr_size={cp.mmr_size} to {url} did not complete: {exc}",
                    RuntimeWarning,
                    stacklevel=1,
                )

    # Persist the finished checkpoint (witnessed or, if every endpoint
    # failed above, still self-attested) as its own log entry -- it becomes
    # a leaf ``state.mmr.sync()`` folds in on the *next* due cycle, so the
    # next checkpoint's root genuinely covers this one's stamp. Written
    # regardless of registration outcome: even a self-attested checkpoint is
    # history worth logging, and item 5's idle-silence/stamp-exclusion rule
    # depends on stamp entries existing in the log at all.
    _persist_checkpoint_stamp(cp, state.ledger_path, checkpoint_cose_hex=checkpoint_cose_hex)


def push(
    ledger_path: str,
    *,
    ts_url: str | list[str] | None = None,
    witness: bool | None = None,
    signer: _signing.Signer | None = None,
) -> Any:
    """Force an immediate checkpoint now: the "one verb for
    urgency" (``capsule_emit.push()`` is the public re-export of this).

    Unlike :func:`maybe_checkpoint` (dispatched from every ``seal()``/
    ``received()`` call, gated on cadence, and always async — it never blocks
    the caller), this is synchronous and cadence-independent: it builds and
    signs a checkpoint over *ledger_path*'s current MMR state right now,
    registers it with every configured witness, and returns only once that
    has happened. This is what makes ``push()`` the transaction-grade option
    (§4): ``push()`` *before* acting fixes the append-time lower bound,
    ``push()`` *after* the seal fixes the upper.

    Shares the exact per-ledger dispatch lock :func:`maybe_checkpoint`'s
    background worker claims (:func:`_dispatch_lock_for`) -- a concurrent
    cadence-triggered checkpoint and an explicit ``push()`` for the same
    ledger never race each other; whichever gets there first, the other
    waits its turn and then finds nothing new to do.

    Honors the same witness kill switch as every other network path:
    ``witness=False`` / ``CAPSULE_WITNESS=off`` makes this a no-op (frozen
    surface §1a.3 -- "one switch kills all of it"). ``CAPSULE_WITNESS=stub``
    forces the same local, zero-network stub checkpoint every other verb
    gets in that mode; refuses to run under ``CAPSULE_ENV=production`` same
    as :func:`maybe_checkpoint` (see :func:`refuse_stub_in_production`).

    A no-op, not an error, when there is nothing new to checkpoint since the
    last one for this ledger -- same idle-is-silent discipline as the
    cadence timer (§1): an explicit push on a log with no unwitnessed
    entries has nothing to force.

    Returns the built ``CheckpointRecord`` (see ``capsule_emit.checkpoint``),
    or ``None`` when witnessing is off or there was nothing to checkpoint.
    """
    mode = witness_mode(witness)
    if mode == "off":
        return None
    refuse_stub_in_production(witness)
    is_stub = mode == "stub"

    urls = resolved_witness_urls(ts_url)
    _print_first_use_notice_once(urls, stub=is_stub)
    if not urls and not is_stub:
        return None  # no witness configured: nothing to send

    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger_path):
        from . import sql_ledger_witness

        signer = signer or _signing.resolve_signer(ledger_path)
        return sql_ledger_witness.publish(ledger_path, signer, [] if is_stub else urls, force=True)

    key = _resolve_key(ledger_path)
    dispatch_lock = _dispatch_lock_for(key)
    with dispatch_lock:
        state = _get_state(ledger_path, signer)
        with state.lock:
            state.mmr.sync()
            nothing_new = state.mmr.size() == 0 or (
                state.prev is not None and state.mmr.size() <= state.prev.mmr_size
            )
        if nothing_new:
            return None

        # Reset the cadence counters too -- this forced checkpoint covers
        # everything they were counting, so the next unwitnessed entry
        # should open a fresh window rather than the age clock reporting
        # stale elapsed time from before the push.
        with _count_lock:
            _counts[key] = 0
            _armed_at[key] = time.monotonic()

        built = _build_and_register(state, urls, stub=is_stub)
        return None if built is False else state.prev


def require_witness_receipt(
    ledger_path: str,
    *,
    ts_url: str | list[str] | None = None,
    witness: bool | None = None,
    signer: _signing.Signer | None = None,
    seq: int | None = None,
):
    """The fail-closed counterpart to the default best-effort
    :func:`maybe_checkpoint` -- force a checkpoint covering everything sealed
    so far (via :func:`push`, synchronously) and raise
    :class:`WitnessRequiredError` unless at least one configured witness
    actually confirmed it.

    Called from ``core._emit_capsule(require_witness=True)`` in place of the
    normal fire-and-forget ``maybe_checkpoint`` dispatch -- a caller opting
    into this profile has already said the async, cadence-batched default
    isn't good enough; this trades the batching (a ``push()`` per capsule,
    not per ``cadence_entries`` capsules) for a synchronous, real outcome.

    Raises immediately, before attempting anything, if witnessing itself is
    kill-switched off (``witness=False`` / ``CAPSULE_WITNESS=off``) -- there
    is no channel to obtain a receipt from. Otherwise delegates to
    :func:`push` and inspects the returned ``CheckpointRecord.witnesses``:
    empty means every configured endpoint was unreachable or rejected the
    submission (the checkpoint stayed self-attested), which is exactly the
    "unreachable or returns no receipt" case this profile must fail on. A
    non-empty list means at least one Transparency Service accepted the
    checkpoint and returned a witness record -- ``bundle()``/``verify_bundle()``
    remain the tool for later, full cryptographic re-verification of that
    receipt; this function's job is only the synchronous "did anyone confirm
    it" gate.

    Returns the witnessed ``CheckpointRecord`` on success.
    """
    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger_path):
        from . import sql_ledger_witness

        sql_ledger_witness.precheck(witness, ts_url)
        signer = signer or _signing.resolve_signer(ledger_path)
        return sql_ledger_witness.require_receipt(ledger_path, signer, ts_url, seq)
    if witness_mode(witness) == "off":
        raise WitnessRequiredError(
            f"require_witness=True but witnessing is disabled for {ledger_path!r} "
            "(witness=False / CAPSULE_WITNESS=off) -- no witness channel is "
            "configured to obtain a receipt from"
        )
    if witness_mode(witness) == "on" and not resolved_witness_urls(ts_url):
        raise WitnessRequiredError(
            f"require_witness=True but no witness is configured for {ledger_path!r} "
            "-- pass witness_url= or set CAPSULE_WITNESS_URL to the witness(es) you choose"
        )
    cp = push(ledger_path, ts_url=ts_url, witness=witness, signer=signer)
    if cp is None or not cp.witnesses:
        raise WitnessRequiredError(
            f"require_witness=True but no configured witness confirmed a receipt "
            f"for {ledger_path!r} -- the checkpoint stayed self-attested (every "
            "Transparency Service was unreachable or rejected the submission)"
        )
    return cp


def maybe_checkpoint(
    ledger_path: str,
    *,
    ts_url: str | list[str] | None = None,
    enabled: bool | None = None,
    cadence_entries: int | None = None,
    cadence_seconds: float | None = None,
    signer: _signing.Signer | None = None,
) -> None:
    """Call once per ``emit()``, after the capsule is appended to the ledger.

    Cheap in the common (non-streaming) case: one dict lookup and one int
    increment under a lock, no import of ``capsule_emit.checkpoint``, no
    network call -- until ``cadence_entries`` calls have accumulated since the
    last checkpoint for this exact ``ledger_path``, **or** ``cadence_seconds``
    have elapsed since the first unwitnessed entry after the last checkpoint
    -- whichever comes first. At that point the checkpoint build + TS
    registration is dispatched on a daemon thread and this function returns
    immediately either way; it never blocks ``emit()``. The age leg is only
    ever evaluated here, on the back of a real new entry -- there is no
    background timer, so a ledger with no new ``emit()`` calls is never
    checkpointed on age alone (see the module docstring's "due" section).

    ``ts_url`` accepts a single endpoint or several (a list, or a
    comma-separated string) -- the due checkpoint is registered with every
    endpoint named, independently (see :func:`_parse_witness_urls`).

    ``signer`` is the ``capsule_emit.signing.Signer`` already resolved for
    this ``ledger_path`` (``core.emit()`` passes the same object it just
    signed the capsule with); omitted, it is resolved here against
    ``ledger_path`` with the same precedence -- see :func:`_get_state`. Only
    consulted the first time a given ``ledger_path`` actually reaches its
    checkpoint-due state (the resolved signer is then cached on that
    ledger's :class:`_WitnessState` for every checkpoint after).

    Prints the one-time first-use notice (see :func:`_print_first_use_notice_once`)
    on the first call where witnessing is enabled -- before the cadence check,
    so it fires at the first ``seal()``, not the first checkpoint actually due.

    Raises :class:`StubWitnessInProductionError` immediately (before the
    notice, before anything else) if ``CAPSULE_WITNESS=stub`` and
    ``CAPSULE_ENV=production`` are both set -- see
    :func:`refuse_stub_in_production`. This is a safety net for a caller
    driving this function directly; ``core._emit_capsule()`` already checks
    before this point is ever reached.
    """
    mode = witness_mode(enabled)
    if mode == "off":
        return
    refuse_stub_in_production(enabled)
    is_stub = mode == "stub"

    urls = resolved_witness_urls(ts_url)
    _print_first_use_notice_once(urls, stub=is_stub)
    if not urls and not is_stub:
        return  # no witness configured: nothing to send

    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger_path):
        _dispatch_sql(ledger_path, signer, [] if is_stub else urls, cadence_entries, cadence_seconds)
        return

    cadence = _resolved_cadence(cadence_entries)
    age_cadence = _resolved_age_cadence(cadence_seconds)
    key = _resolve_key(ledger_path)
    now = time.monotonic()
    with _count_lock:
        count = _counts.get(key, 0) + 1
        armed_at = _armed_at.setdefault(key, now)
        age = now - armed_at
        if count < cadence and age < age_cadence:
            _counts[key] = count
            return

    # Due (entry-count or age leg). Claim the per-ledger dispatch slot -- if
    # a worker for this exact ledger is already in flight, leave the count
    # (and the age clock) where they are -- still due -- and defer to that
    # worker; it will observe everything currently on disk when it runs its
    # own mmr.sync(), so nothing is lost, and the next call to cross this
    # check (once the in-flight worker releases the slot) will dispatch the
    # catch-up checkpoint.
    dispatch_lock = _dispatch_lock_for(key)
    if not dispatch_lock.acquire(blocking=False):
        with _count_lock:
            _counts[key] = count
        return

    # Reset only once dispatch is actually claimed -- both the counter and
    # the age clock, so the next unwitnessed entry opens a fresh window.
    with _count_lock:
        _counts[key] = 0
        _armed_at[key] = time.monotonic()

    # Only now -- once a checkpoint is actually due -- does this touch the
    # MMR-bearing state, which is what imports capsule_emit.checkpoint.
    state = _get_state(ledger_path, signer)

    def _worker() -> None:
        try:
            _build_and_register(state, urls, stub=is_stub)
        finally:
            with _pending_lock:
                _pending.pop(state.log_id, None)
            dispatch_lock.release()

    thread = threading.Thread(target=_worker, daemon=True, name="capsule-emit-witness")
    with _pending_lock:
        _pending[state.log_id] = thread
    thread.start()


def _dispatch_sql(
    locator: str,
    signer: _signing.Signer | None,
    urls: list[str],
    cadence_entries: int | None,
    cadence_seconds: float | None,
) -> None:
    """:func:`maybe_checkpoint` for a SQL ledger, where the ledger itself says
    whether a checkpoint is due. The locator may hold a password: it is hashed
    wherever it names the work."""
    from . import sql_ledger_witness

    name = _public_log_id(locator)
    dispatch_lock = _dispatch_lock_for(name)
    signer = signer or _signing.resolve_signer(locator)
    asked = (tuple(urls), cadence_entries, cadence_seconds)
    with _pending_lock:
        if not dispatch_lock.acquire(blocking=False):
            _sql_again.setdefault(name, {})[asked] = signer  # the running worker does it next
            return
        _sql_again.pop(name, None)

    def _worker() -> None:
        work, queued = {asked: signer}, False
        try:
            while work:
                for (to, entries, seconds), key in work.items():
                    try:
                        sql_ledger_witness.publish(
                            locator,
                            key,
                            list(to),
                            cadence_entries=entries,
                            cadence_seconds=seconds,
                            drain=queued,
                        )
                    except Exception as exc:  # noqa: BLE001 -- never raises into emit()
                        warnings.warn(
                            f"capsule-emit: checkpointing a SQL ledger failed: {type(exc).__name__}",
                            RuntimeWarning,
                            stacklevel=1,
                        )
                with _pending_lock:
                    work, queued = _sql_again.pop(name, None), True
                    if not work:
                        _pending.pop(name, None)
                        dispatch_lock.release()
        finally:
            if work:  # left by an exception: free the ledger for the next append
                with _pending_lock:
                    _pending.pop(name, None)
                    dispatch_lock.release()

    thread = threading.Thread(target=_worker, daemon=True, name="capsule-emit-witness")
    with _pending_lock:
        _pending[name] = thread
    thread.start()


def _join_pending_at_exit() -> None:
    with _pending_lock:
        pending = list(_pending.items())
    if not pending:
        return
    deadline = time.monotonic() + _ATEXIT_WITNESS_TIMEOUT
    for log_id, thread in pending:
        remaining = max(0.0, deadline - time.monotonic())
        thread.join(timeout=remaining)
        if thread.is_alive():
            warnings.warn(
                f"capsule-emit: witness checkpoint for log_id={log_id!r} did not "
                f"complete before interpreter shutdown (joined for "
                f"{_ATEXIT_WITNESS_TIMEOUT}s) -- outcome unknown, the checkpoint "
                "may not have been registered.",
                RuntimeWarning,
                stacklevel=1,
            )


atexit.register(_join_pending_at_exit)
