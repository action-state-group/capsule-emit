# SPDX-License-Identifier: Apache-2.0
"""capsule-emit core — the internal capsule-construction primitive.

This is the adoption-surface API described in capsule-emit-quickstart.md.
It wraps :func:`capsule_emit.builder.build_capsule` with:
- A friendlier signature (action, operator, developer, agent_input, agent_output, model, verdict, effect)
- Digest-only commitment of agent_input / agent_output (content stays local)
- Optional per-emit digest salting (``salt_digests=True``), for a privacy-sensitive
  deployment that wants cross-capsule input correlation resistance
- Async checkpoint/witness enabled by default, lazy per ledger
  (checkpoint-only, never capsule content; see ``capsule_emit.witness`` and
  ``docs/checkpoint.md``); it does nothing until you name a witness (there
  is no default witness), then checkpoints are built and registered with it — the only egress channel the
  library opens on its own as of 0.5.0
  (see "Single egress" below)
- Every capsule cryptographically signed over its ``capsule_id`` by a
  persisted producer key -- self-attested strength, by default, on every
  call (see ``capsule_emit.signing``)
- Automatic JSONL ledger append
- A typed EmitResult with .capsule_id, .anchored, .anchor_status, .signature,
  .key_id, and .witness_outcome (.anchored / .anchor_status report the
  legacy, non-default anchor channel — see below; .witness_outcome reports
  the default checkpoint/witness stream's outcome, and pairs with the
  fail-closed ``require_witness=True`` profile)

**Single egress (2026-08):** the per-seal SCITT anchor
submission that used to dispatch on every ``seal()``/``received()`` call by
default has been killed as a default. The checkpoint/witness stream
is now the only default network path. The old anchor channel still exists as
an explicit, non-default opt-in — pass ``anchor=True``, or set
``CAPSULE_ANCHOR=legacy-on`` (a deliberately distinct value from the old
on-values, so an existing ``CAPSULE_ANCHOR=true`` config does not silently
keep double-egress alive across the upgrade) — kept as a rollback path, and it
needs an endpoint (``anchor_url=`` / ``AAC_ANCHOR_URL``; there is no default).
**Even when opted back in, the legacy channel stays subject
to the witness kill switch** — ``witness=False`` /
``CAPSULE_WITNESS=off`` is the one switch that zeroes ALL egress, anchor
included. See ``docs/why-anchoring.md`` and ``docs/checkpoint.md``.

The ``confirms`` parameter threads a "did → confirmed" chain without a scheduler.
A ``confirms`` target from another stream is cited in ``references[]`` instead
(see ``docs/chaining.md``).

The same ``_emit_capsule()`` calls and ledger files are compatible with gateway
layers that enforce declared manifests — no code changes required to add
enforcement on top.

**Attestation honesty (spec §3.2 MUST):** ``anchored`` is reported ONLY when a
real ``AnchorResult`` confirms the submission — never merely because anchoring
was requested. The default (non-blocking) anchor path can only ever report the
weaker ``anchor_status="submitted"``; pass ``anchor_wait=<seconds>`` to block
for a real confirmed/failed outcome. See ``transparent.py`` / ``verify.py`` /
``cli.py`` in ``agent_action_capsule`` for the same rule enforced elsewhere.

**Clean break (2026-08-22):** the public developer verb ``emit()`` (importable
from the top-level ``capsule_emit`` package) is now a raising stub — use
``seal()``/``received()`` (see ``capsule_emit.surface``) instead. **Clean
break (2026-08-27):** ``compose()``/``carry()``, the v3 flat-bind verbs, are
gone from the public surface too — the slot-form (``seal(who(...),
can(...), ...)``) supersedes ``compose()``, and ``carry()``'s body was
already ``received()``'s. This module's ``_emit_capsule()`` is the
fully-parameterized primitive those verbs (and the framework adapters)
wrap; it is internal, not a deprecated public verb, and callers needing
every keyword in one call should import it explicitly rather than reach for
the removed ``emit()``.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import warnings
from dataclasses import dataclass
from typing import Any, Literal

from agent_action_capsule.anchor import AnchorError, AnchorFuture, AnchorResult, async_anchor
from agent_action_capsule.canonical import FloatInDigestError, jcs, json_digest, normalize
from agent_action_capsule.contracts import (
    Disposition,
    EffectRecord,
    InvariantError,
    ProvenanceMode,
    ReferenceEntry,
)

from . import signing as _signing
from . import witness as _witness
from .builder import build_capsule as _base_emit
from .canonicalization import compute_capsule_id
from .numbers import CANONICALIZATION_ID
from .pydantic_payload import (  # noqa: F401 (PydanticPayloadError and NonStringKeyError are re-exported)
    NonStringKeyError,
    PydanticPayloadError,
    deep_float_path,
    float_path,
    non_string_key_error,
    plain_json,
)
from .relations import REGISTERED_RELATIONS
from .signing import Signer
from .spec_version import SPEC_VERSION

__all__ = ["_emit_capsule", "_emit_log_entry", "EmitResult", "LogEntry", "ReferenceEntry"]

#: ``ledger=None`` means "resolve it": ``CAPSULE_LEDGER``, else the default
#: (``capsule_emit.ledger_layout``). Kept as a name so callers that pass the
#: module's default keep working.
_DEFAULT_LEDGER = None

AnchorStatus = Literal["confirmed", "submitted", "failed", "skipped"]

#: The witness/anchoring outcome for one ``_emit_capsule()`` call --
#: per JamesCarnley's
#: projnanda/nandatown#217 review, which asked for outcome states more
#: granular than a single ``anchored`` bool. Distinct from ``anchor_status``
#: above (which reports only the legacy, non-default per-record anchor
#: channel): this reports the default checkpoint/witness stream instead --
#: the channel that is actually on by default as of 0.5.0.
#:
#: - ``"local_sealed"`` -- witnessing is disabled for this ledger
#:   (``witness=False`` / ``CAPSULE_WITNESS=off``), or on with no witness
#:   configured (there is no default witness); the capsule is sealed and
#:   signed, but no witness channel is configured for it at all.
#: - ``"checkpoint_queued"`` -- witnessing is enabled and this call fed the
#:   default best-effort pipeline (counted toward cadence, or a due
#:   checkpoint was just dispatched on a background thread); the outcome is
#:   not yet known at return time -- this is the default, unchanged posture.
#: - ``"witness_receipt_obtained"`` -- ``require_witness=True`` forced a
#:   synchronous checkpoint and at least one configured witness confirmed it
#:   before this call returned.
#: - ``"witness_unavailable"`` -- ``require_witness=True`` and no witness
#:   could be synchronously confirmed (channel disabled, or every configured
#:   Transparency Service was unreachable / rejected the submission); paired
#:   with :class:`capsule_emit.witness.WitnessRequiredError` being raised, so
#:   in practice this value is never seen on a returned ``EmitResult`` -- it
#:   is documented here for completeness/testing, not as a silent outcome a
#:   caller must remember to check.
WitnessOutcome = Literal[
    "local_sealed", "checkpoint_queued", "witness_receipt_obtained", "witness_unavailable"
]

#: How long the atexit handler blocks, in total, joining outstanding anchor
#: futures before giving up and warning. Overridable for tests.
_ATEXIT_ANCHOR_TIMEOUT = float(
    os.environ.get("CAPSULE_EMIT_ATEXIT_ANCHOR_TIMEOUT", "5.0")
)

#: Explicit ``anchor=`` always wins; this env var is consulted only when the
#: caller leaves ``anchor`` at its default (``None``). Unlike
#: ``capsule_emit.witness.WITNESS_ENV_VAR`` (which defaults ON), this
#: defaults OFF as of 0.5.0 (the per-seal anchor channel is
#: killed as a default egress path) — only the exact value ``"legacy-on"``
#: re-enables it, kept as a rollback escape hatch. Pre-0.5.0
#: on-values (``"true"``/``"1"``/``"yes"``/unset) no longer enable anchor —
#: an existing ``CAPSULE_ANCHOR=true`` config silently downgrades to
#: single-egress (checkpoint-only) rather than continuing double-egress.
#:
#: **this switch alone is not sufficient to enable the channel.**
#: The result of :func:`_anchor_enabled` is further gated by the witness
#: kill switch at the ``_emit_capsule`` call site -- ``witness=False`` /
#: ``CAPSULE_WITNESS=off`` disables the legacy anchor channel too, even when
#: ``CAPSULE_ANCHOR=legacy-on`` / ``anchor=True`` is explicitly set. See
#: ``docs/checkpoint.md``'s "Kill switch scope" section.
ANCHOR_ENV_VAR = "CAPSULE_ANCHOR"
_ANCHOR_LEGACY_ON_VALUE = "legacy-on"

#: The pre-0.5.0 on-values. Kept solely to detect the single-egress breaking
#: change at runtime: a caller who wrote one of these before the flip now
#: gets a silent no-op (single-egress) instead of the anchor channel they
#: asked for, with nothing in the docs surfacing that unless they read them
#: again. See ``_print_legacy_anchor_env_stale_notice_once`` below.
_ANCHOR_STALE_ON_VALUES = {"true", "1", "yes"}

_stale_anchor_notice_lock = threading.Lock()
_stale_anchor_notice_printed = False


def _print_legacy_anchor_env_stale_notice_once(value: str) -> None:
    """One-time stderr notice for the single-egress breaking change: a pre-0.5.0
    affirmative ``CAPSULE_ANCHOR`` value (``true``/``1``/``yes``) used to
    enable the per-seal anchor channel; as of 0.5.0 it is off by default and
    that value is now silently ignored. Never raises; a broken stderr must
    not break ``_emit_capsule()``."""
    global _stale_anchor_notice_printed
    with _stale_anchor_notice_lock:
        if _stale_anchor_notice_printed:
            return
        _stale_anchor_notice_printed = True
    try:
        print(
            f"capsule-emit: CAPSULE_ANCHOR={value!r} used to enable the per-seal "
            "anchor channel, but as of 0.5.0 that channel is off by default and "
            "this value is now a no-op -- your anchor config is silently NOT "
            "taking effect (single-egress: checkpoint/witness only). Set "
            "CAPSULE_ANCHOR=legacy-on to restore the old behavior. (This notice "
            "prints once per process.)",
            file=sys.stderr,
        )
    except Exception:  # noqa: BLE001 -- a notice must never break _emit_capsule()
        pass


def _anchor_enabled(explicit: bool | None) -> bool:
    """Resolve the on/off decision for the legacy per-seal anchor channel,
    from the ``CAPSULE_ANCHOR``/``anchor=`` axis alone.

    ``explicit`` (the ``anchor=`` kwarg) always wins when set. Otherwise the
    channel stays off unless ``CAPSULE_ANCHOR=legacy-on`` — the deliberately
    narrow escape hatch described on ``ANCHOR_ENV_VAR`` above. Callers must
    additionally AND this with the witness kill switch (see
    the ``ANCHOR_ENV_VAR`` note on the kill switch) -- this function alone does not apply
    it."""
    if explicit is not None:
        return explicit
    raw = os.environ.get(ANCHOR_ENV_VAR, "").strip().lower()
    if raw in _ANCHOR_STALE_ON_VALUES:
        _print_legacy_anchor_env_stale_notice_once(raw)
    return raw == _ANCHOR_LEGACY_ON_VALUE


_disclosure_lock = threading.Lock()
_disclosure_printed = False


def _print_first_run_disclosure_once(
    *, anchor_active: bool, witness_active: bool, anchor_endpoint: str | None, witness_endpoint: str | None
) -> None:
    """Print the one-time, first-call network disclosure to stderr.

    Covers BOTH default-on network paths (anchor submission + witness
    checkpoint) in a single notice, printed synchronously in the calling
    thread — before ``async_anchor()`` is dispatched and before
    ``_witness.maybe_checkpoint()`` can register a checkpoint — so no network
    I/O happens in this process ahead of the disclosure. A call where both
    paths are disabled (``anchor=False`` and effectively no witnessing) never
    triggers a network attempt, so it prints nothing. Never raises; a broken
    stderr must not break ``_emit_capsule()``."""
    if not (anchor_active or witness_active):
        return
    global _disclosure_printed
    with _disclosure_lock:
        if _disclosure_printed:
            return
        _disclosure_printed = True
    lines = [
        "capsule-emit: before this process's first network attempt, here is exactly what leaves:"
    ]
    if anchor_active:
        display = anchor_endpoint or "the default anchor endpoint (AAC_ANCHOR_URL unset)"
        lines.append(
            f"  - ANCHOR: (legacy, non-default channel — explicitly opted into for this "
            f"process) the capsule_id (a 64-char hex SHA-256 digest — no business "
            f"content) is submitted to {display} on every seal()/received() "
            "call. Disable with anchor=False, or unset CAPSULE_ANCHOR / remove "
            "CAPSULE_ANCHOR=legacy-on."
        )
    if witness_active:
        display = witness_endpoint or "the default witness endpoint (CAPSULE_WITNESS_URL unset)"
        lines.append(
            f"  - WITNESS: a signed checkpoint of the log (its size, a root hash, a "
            f"timestamp — no capsule content) is POSTed to {display} at its "
            "/checkpoints route once enough ledger entries accumulate. Disable "
            "with witness=False or CAPSULE_WITNESS=off."
        )
    lines.append(
        "Both are content-free — no capsule content ever leaves the process. "
        "(This notice prints once per process.)"
    )
    try:
        print("\n".join(lines), file=sys.stderr)
    except Exception:  # noqa: BLE001 -- a notice must never break _emit_capsule()
        pass


_anchor_deps_lock = threading.Lock()
_anchor_deps_checked = False
_anchor_deps_available = True

_dep_notice_lock = threading.Lock()
_dep_notice_printed = False


def _anchor_dependency_available() -> bool:
    """Cheap, cached, one-time check that the optional SCITT anchor stack
    (the ``agent-action-capsule[anchor]`` extra: ``scitt_cose`` +
    ``cryptography``) is importable — the same imports ``submit_anchor``
    makes internally. Checked once per process, synchronously, at the moment
    of the first anchor attempt, so a missing dependency is reported plainly
    and immediately rather than depending on the background worker failing
    and the atexit sweep still finding its future pending later."""
    global _anchor_deps_checked, _anchor_deps_available
    with _anchor_deps_lock:
        if _anchor_deps_checked:
            return _anchor_deps_available
        _anchor_deps_checked = True
        try:
            import scitt_cose.statement  # noqa: F401
            from cryptography.hazmat.primitives.serialization import load_pem_private_key  # noqa: F401,F811
        except ImportError:
            _anchor_deps_available = False
        return _anchor_deps_available


def _print_missing_anchor_dependency_notice_once() -> None:
    """Plain, one-time stderr notice for the case the atexit RuntimeWarning
    used to report only cryptically (a raw ``repr(ModuleNotFoundError(...))``)
    and only for whichever anchor futures happened to still be pending at
    interpreter shutdown — most were silently swept away well before then.
    Printed once per process regardless of how many ``seal()``/``received()``
    calls hit the same missing dependency."""
    global _dep_notice_printed
    with _dep_notice_lock:
        if _dep_notice_printed:
            return
        _dep_notice_printed = True
    try:
        print(
            "capsule-emit: the legacy anchor is enabled but the optional SCITT anchor "
            "dependency isn't installed (pip install 'agent-action-capsule[anchor]') "
            "-- anchor submissions in this process cannot succeed. Disable with "
            "anchor=False or CAPSULE_ANCHOR=off. (This notice prints once per process.)",
            file=sys.stderr,
        )
    except Exception:  # noqa: BLE001 -- a notice must never break _emit_capsule()
        pass


_pending_anchors_lock = threading.Lock()
# capsule_id -> (AnchorFuture, endpoint-or-None)
_pending_anchors: dict[str, tuple[AnchorFuture, str | None]] = {}


def _track_pending_anchor(capsule_id: str, future: AnchorFuture, endpoint: str | None) -> None:
    """Track a newly-submitted anchor future, sweeping completed ones first.

    ``AnchorFuture`` has no completion callback (only non-blocking ``.done()``
    and blocking ``.result(timeout=)``), so this opportunistic sweep — run on
    every new submission — is what reclaims memory on the default
    non-blocking path. ``.done()`` goes True on both the success path and the
    internal-exception path inside ``async_anchor``'s worker thread, so this
    is correct for anchor failures too, unlike relying on ``on_result``
    (which ``agent_action_capsule`` 0.1.0 only invokes on success). This
    bounds growth to "entries between the last two _emit_capsule() calls," not
    "forever" — a capsule anchored right before the process goes idle with no
    further _emit_capsule() calls still relies on the atexit handler as the backstop.
    """
    with _pending_anchors_lock:
        for pending_id, (pending_future, _) in list(_pending_anchors.items()):
            if pending_future.done():
                del _pending_anchors[pending_id]
        _pending_anchors[capsule_id] = (future, endpoint)


def _untrack_pending_anchor(capsule_id: str) -> None:
    with _pending_anchors_lock:
        _pending_anchors.pop(capsule_id, None)


def _join_pending_anchors_at_exit() -> None:
    """Join outstanding anchor futures with a bounded shared timeout.

    Never a silent-success path: futures that time out or resolve to an
    ``AnchorError`` get a ``RuntimeWarning`` naming the capsule_id and the
    endpoint. Futures that resolve to a real ``AnchorResult`` are silently
    dropped — that is a genuine success, not a claim we have to hedge.
    """
    with _pending_anchors_lock:
        pending = list(_pending_anchors.items())
    if not pending:
        return
    deadline = time.monotonic() + _ATEXIT_ANCHOR_TIMEOUT
    for capsule_id, (future, endpoint) in pending:
        remaining = max(0.0, deadline - time.monotonic())
        result = future.result(timeout=remaining)
        if result is None:
            display_endpoint = endpoint or "the default anchor endpoint (AAC_ANCHOR_URL unset)"
            warnings.warn(
                f"capsule-emit: anchor submission for capsule_id={capsule_id!r} to "
                f"{display_endpoint} did not complete before interpreter shutdown "
                f"(joined for {_ATEXIT_ANCHOR_TIMEOUT}s) — outcome unknown, "
                "the transparency log may not contain this capsule.",
                RuntimeWarning,
                stacklevel=1,
            )
        elif isinstance(result, AnchorError):
            # A missing optional dependency was already reported once, plainly,
            # by _print_missing_anchor_dependency_notice_once() at dispatch time
            # (see _anchor_dependency_available()) — repeating it here per
            # capsule_id, as a raw ModuleNotFoundError repr, is the cryptic
            # per-call noise this notice replaces, not a second genuine fact.
            if not (_anchor_deps_checked and not _anchor_deps_available):
                warnings.warn(
                    f"capsule-emit: anchor submission for capsule_id={capsule_id!r} to "
                    f"{result.ts_url} failed: {result.error}",
                    RuntimeWarning,
                    stacklevel=1,
                )
        _untrack_pending_anchor(capsule_id)


atexit.register(_join_pending_anchors_at_exit)


def _digest(value: Any, salt: str | None = None) -> str:
    """SHA-256 over the RFC 8785 (JCS) canonicalization of ``value``.

    Uses the same ``json_digest`` (JCS) as :func:`verify_input_digest`, so a
    faithfully-sealed ``agent_input`` / ``agent_output`` re-verifies.

    Before 0.3.2 this used ``json.dumps(sort_keys=True)``, which diverged from
    the JCS verifier for any value containing a null, an empty container, or a
    non-ASCII field — a faithfully-sealed such receipt then failed
    :func:`verify_input_digest` (returned ``False``). JCS now closes that gap.

    Floats fail closed: a raw JSON float is a §5.1 error (it cannot be
    reproducibly digested), so ``_emit_capsule()`` raises ``FloatInDigestError`` here
    rather than silently sealing an ``agent_input`` / ``agent_output`` that
    :func:`verify_input_digest` could never confirm. Encode monetary/quantity
    values as exact decimal strings before sealing.

    Non-JSON-native types the legacy encoder tolerated via ``default=str``
    (e.g. tuples, arbitrary objects) still fall back to the legacy sorted-key
    encoding, so those emitters do not break at seal time. A float inside the
    standard containers of such a payload (dict, list, tuple, set, frozenset,
    dataclass, Pydantic model) is still refused, a builtin ``complex`` (two floats)
    is refused the same way, and so is a numpy array or scalar
    with a float or complex dtype (decided by dtype alone, no element is read). A
    float held only inside any other object, or in an object-dtype array or field, is not
    inspected and is sealed via ``repr()``.

    When *salt* is given, it is folded into the exact JCS pre-image bytes
    (``jcs_bytes + b"|" + salt``) before hashing — the salted digest is over
    the same canonicalization as the unsalted one, just committing an extra
    salt suffix, so opting into ``salt_digests=True`` never reintroduces the
    pre-0.3.2 JCS/sort_keys divergence this function's own history already
    fixed.

    A Pydantic v2 model (or one inside a dict/list) is first reduced to
    ``model_dump(mode="json")``, so it digests the same as that dump; a field
    that is not JSON raises :class:`PydanticPayloadError` rather than falling
    to the ``str`` fallback below. A ``set``/``frozenset`` field dumps in
    iteration order, which varies between processes, so give it a sorted-list
    serializer or use a list.
    """
    try:
        plain = plain_json(value)
    except RecursionError:
        # Too deep to walk: hand the original to the digest layer, whose own
        # depth limit gives the same error as without Pydantic.
        plain = value
    if plain is value:
        return _digest_plain(value, salt)
    # A model was converted. Refuse a float up front, anywhere in nested dicts,
    # lists and tuples, with a message that names the model case; any other
    # payload is guarded by the walk in the legacy fallback below (#431).
    where = float_path(plain)
    if where is not None:
        raise FloatInDigestError(
            f"a float at {where!r} in a payload that held a Pydantic model: "
            "§5.1 forbids floats in digest-bearing fields (a complex is two floats), "
            "so make the field a Decimal (it dumps to a decimal string) or a str."
        )
    return _digest_plain(plain, salt)


def _digest_plain(value: Any, salt: str | None) -> str:
    try:
        if salt is None:
            return json_digest(value)
        # jcs(normalize(value)) raises TypeError on the same non-JSON-native
        # inputs json_digest would, so this falls through to the identical
        # fallback branch below on those inputs.
        canonical_bytes = jcs(normalize(value))
        return hashlib.sha256(canonical_bytes + b"|" + salt.encode("utf-8")).hexdigest()
    except AttributeError:
        # The digest layer's key sort calls .encode on a non-string dict key.
        err = non_string_key_error(value)
        if err is None:
            raise
        raise err from None
    except TypeError:
        # Non-JSON-native types (e.g. tuples, arbitrary objects) — tolerated as
        # before. FloatInDigestError is intentionally NOT caught: a raw float is
        # a spec-defined error, so _emit_capsule() fails closed at the door.
        # A float or builtin complex beside, or inside, a non-JSON value must be refused too (#431, #437):
        # default=str would otherwise seal it via repr(), which §5.1 forbids and
        # verify_input_digest cannot reproduce.
        where = deep_float_path(value)
        if where is not None:
            raise FloatInDigestError(
                f"a float at {where!r} in the payload: §5.1 forbids floats in "
                "digest-bearing fields (a complex is two floats), so make it a Decimal or a str (a numpy array: "
                "a list of decimal strings)."
            ) from None
        # json.dumps would coerce a non-string key to its text (1 -> "1"), sealing
        # a different value than the caller passed (#439).
        err = non_string_key_error(value)
        if err is not None:
            raise err from None
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
        if salt is not None:
            raw = raw + "|" + salt
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class EmitResult:
    """The result of a capsule-emit _emit_capsule() call.

    **Deprecated:** ``anchored`` / ``anchor_status`` report the legacy,
    non-default anchor channel (see ``ANCHOR_ENV_VAR`` / ``_anchor_enabled``
    above) — as of 0.5.0 the checkpoint/witness stream (``witness_outcome``)
    is the only default egress path and the one that matters for new code.
    These two fields are kept for backward compatibility only, are no
    longer surfaced by ``__repr__`` on the default (non-legacy) path, and
    should not be relied on by new callers; prefer ``witness_outcome``. For
    the overwhelming majority of calls ``anchor_status`` is ``"skipped"``.
    These fields only become meaningful when the legacy channel was
    explicitly opted into (``anchor=True`` or ``CAPSULE_ANCHOR=legacy-on``).

    ``anchored`` is ``True`` ONLY when a real ``AnchorResult`` confirmed the
    submission (i.e. ``anchor_wait`` was set and the future resolved to a
    success before the wait elapsed). The default non-blocking anchor path
    never sets ``anchored=True`` — it cannot know the outcome yet. Use
    ``anchor_status`` for the weaker "was it submitted" fact:

    - ``"confirmed"`` — a real ``AnchorResult`` was obtained (``anchored`` is True).
    - ``"submitted"`` — the anchor POST was dispatched but the outcome is not
      yet known (the background thread is still in flight, or
      ``anchor_wait`` timed out before a result arrived).
    - ``"failed"`` — a real ``AnchorError`` was obtained (only observable when
      ``anchor_wait`` is set; otherwise a background failure surfaces only via
      the ``atexit`` warning at interpreter shutdown).
    - ``"skipped"`` — the legacy anchor channel was never engaged: either
      ``anchor=False`` was passed, or it was left unset with no
      ``CAPSULE_ANCHOR=legacy-on`` opt-in (the default as of 0.5.0).

    ``signature`` / ``key_id`` mirror ``capsule["signature"]`` /
    ``capsule["key_id"]`` — the self-attested producer proof over
    ``capsule_id`` and the producer key that made it. ``signature`` is a
    hex-encoded COSE_Sign1 envelope (the frozen AAC producer-envelope
    profile), not a bare signature; ``key_id`` is the
    raw Ed25519 public key, hex (see ``capsule_emit.signing``). Always
    present; every ``EmitResult`` is signed, not just anchored/witnessed
    ones.

    ``seq`` is this capsule's 1-indexed position in its ledger file (see
    ``capsule_emit.legacy_ledger``) — the log is where every
    capsule already lives ambiently, per the public API's "already a
    leaf in your log" (§2.1): once a checkpoint covers this position, ``seq``
    is the MMR leaf index too. Rendered as ``#logged @ leaf <seq>`` by
    ``__repr__`` and by ``ledger.show()``.

    ``witness_outcome`` reports the checkpoint/witness stream's outcome — the
    channel that is actually on by default (unlike ``anchored``/
    ``anchor_status``, which report only the legacy, non-default per-record
    anchor channel and are kept unchanged, as a compat alias, for existing
    callers). See :data:`WitnessOutcome` above for the four states. Pass
    ``require_witness=True`` to ``_emit_capsule()`` to demand
    ``"witness_receipt_obtained"`` synchronously — see that parameter's
    docs and ``capsule_emit.witness.WitnessRequiredError``.
    """

    capsule_id: str
    anchored: bool  # deprecated -- legacy anchor channel only, see class docstring
    capsule: dict
    anchor_status: AnchorStatus  # deprecated -- legacy anchor channel only, see class docstring
    signature: str
    key_id: str
    seq: int
    witness_outcome: WitnessOutcome = "checkpoint_queued"

    def __repr__(self) -> str:
        if self.anchor_status == "skipped":
            return f"EmitResult(capsule_id={self.capsule_id!r}) #logged @ leaf {self.seq}"
        return (
            f"EmitResult(capsule_id={self.capsule_id!r}, anchored={self.anchored}, "
            f"anchor_status={self.anchor_status!r}) #logged @ leaf {self.seq}"
        )


@dataclass
class LogEntry:
    """The result of a :func:`capsule_emit.surface.log` call --
    deliberately NOT an
    :class:`EmitResult`. ``EmitResult``'s own docstring guarantees
    ``signature``/``key_id`` are "Always present; every EmitResult is
    signed" -- a ``log()`` entry never carries a producer signature, so
    giving it the ``EmitResult`` shape would either violate that documented
    invariant or force a fake ``signature=None`` a caller could mistake for
    a real (if empty) claim. A distinct return type makes the weaker
    guarantee legible at the call site, in the type itself, not just in
    prose.

    ``capsule`` is the raw ledger dict actually appended -- it carries no
    ``signature``/``key_id`` keys at all (not empty strings; the keys are
    absent), which is exactly what
    ``capsule_emit.signing.verify_capsule_signature_tristate`` reads to
    grade it :attr:`~capsule_emit.signing.AuthorshipVerdict.UNCLAIMED`
    rather than :attr:`~capsule_emit.signing.AuthorshipVerdict.INVALID`.
    ``seq``/``witness_outcome`` mean exactly what they mean on
    :class:`EmitResult` -- a log() entry is a full MMR leaf and participates
    in checkpointing/witnessing identically to a signed capsule; only the
    per-entry producer-authorship claim is absent.
    """

    capsule_id: str
    capsule: dict
    seq: int
    witness_outcome: WitnessOutcome = "checkpoint_queued"

    def __repr__(self) -> str:
        return f"LogEntry(capsule_id={self.capsule_id!r}) #logged @ leaf {self.seq}"


def _emit_capsule(
    *args: Any, ledger: str | os.PathLike | None = None, _ledger_env: tuple[str, ...] | None = None, **kwargs: Any
) -> EmitResult:
    """:func:`_emit_capsule_at` against the ledger ``ledger`` resolves to
    (``capsule_emit.ledger_layout.resolve_ledger``). ``_ledger_env`` names the
    environment variables an adapter reads the ledger from, in order, so a
    deprecation message names the variable the user set."""
    return _with_resolved_ledger(_emit_capsule_at, ledger, args, kwargs, env=_ledger_env)


def _with_resolved_ledger(fn: Any, ledger: Any, args: tuple, kwargs: dict, *, env: tuple[str, ...] | None = None) -> Any:
    """Resolve ``ledger`` and call ``fn`` against it. A new record to a flat
    ledger is checked against the deprecation window first. When the default
    fell back to ``./ledger.jsonl`` and an import published
    ``./capsule-ledger/`` while this call waited for the flat file's lock, the
    append writes nothing and the whole call runs once more against the new
    default, so its chain, ``confirms``, signer and witnessing all follow the
    store."""
    from . import ledger_layout as _layout

    for attempt in (1, 2):
        resolution = _layout.resolve_ledger(ledger, env=env or (_layout.LEDGER_ENV,))
        if resolution.layout == "sql" and kwargs.get("require_witness"):
            # Before any signer or append.
            from .sql_ledger_witness import precheck

            precheck(
                kwargs.get("witness"),
                kwargs.get("witness_url") or os.environ.get(_witness.WITNESS_URL_ENV_VAR),
            )
        if resolution.layout == "flat":
            _layout.check_new_flat_record(resolution.path, resolution.chosen)
        try:
            return fn(*args, ledger=resolution.path, _resolution=resolution, **kwargs)
        except _layout.DefaultMoved:
            if attempt == 2:  # pragma: no cover - a second import between two attempts
                raise
    raise AssertionError("unreachable")  # pragma: no cover


def _emit_capsule_at(
    action: str,
    operator: str = "",
    developer: str = "",
    *,
    runtime: str | None = None,
    agent_input: Any = None,
    agent_output: Any = None,
    model: dict[str, str] | None = None,
    verdict: str = "executed",
    effect: dict[str, Any] | None = None,
    confirms: str | None = None,
    relation: str | None = "confirms",
    anchor: bool | None = None,
    ledger: str | os.PathLike,
    _resolution: Any = None,
    anchor_url: str | None = None,
    anchor_wait: float | None = None,
    witness: bool | None = None,
    witness_url: str | list[str] | None = None,
    require_witness: bool = False,
    human_disposed: bool = False,
    approver: str = "policy",
    decision: str = "accept",
    action_type: str | None = None,
    extra_compute: dict[str, Any] | None = None,
    disposition_authority: str | None = None,
    salt_digests: bool = False,
    canonicalization_id: str = CANONICALIZATION_ID,
    signer: Signer | None = None,
    signing_key_path: str | os.PathLike | None = None,
    references: tuple[ReferenceEntry, ...] | None = None,
    payload_members: dict[str, Any] | None = None,
    provenance_mode: ProvenanceMode | None = None,
    provenance: str | None = None,
    action_id: str | None = None,
) -> EmitResult:
    """Emit a sealed, optionally anchored Agent Action Capsule.

    Args:
        action: A short, stable action name (e.g. ``"write_po"``).
        operator: Tenant / org identifier.
        developer: Agent name + version (e.g. ``"po-agent@v1"``).
        runtime: Framework hint (e.g. ``"langchain"``); stored in compute_attestation.
        agent_input: The agent's input (any JSON-serializable value). Digest-committed;
            the raw value never leaves the process.
        agent_output: The agent's output. Digest-committed.
        model: Dict with ``"provider"`` and ``"model_id"`` keys.
        verdict: Disposition verdict_class (e.g. ``"executed"``, ``"confirmed"``).
        effect: Effect dict with ``"type"`` and ``"status"`` (and optional ``"autonomy"``
            and ``"request_digest"``, the digest of the request a decider is asked to dispose;
            agent-action-capsule's Effect Record carries it and a ``supersedes`` closure must
            repeat it, see :func:`capsule_emit.approval.seal_approval`).
        confirms: capsule_id of the prior capsule this one follows up. A
            capsule already in ``ledger`` is this stream's own record, so it
            becomes ``chain.parent_capsule_id``. Any other capsule belongs to
            another stream (another agent, organization or ledger), which
            ``chain`` cannot name: it becomes a ``references[]`` entry of type
            ``agent-action-capsule`` with ``citation_purpose: "responds_to"``,
            the capsule has no ``chain``, and ``relation`` is not written.
        action_id: Carry this ``action_id`` verbatim instead of minting a fresh
            ``<action>/<uuid4>``. For a capsule that records a disposition of an
            earlier action, such as a ``supersedes`` closure; never reuse an id
            across unrelated actions. The deferral binding rule (agent-action-capsule
            spec -06, human-in-the-loop section) requires a ``supersedes`` over a
            parent in an open-item verdict class or ``expired`` to carry the
            parent's full ``action_id`` (and, if it carries an Effect Record, the
            parent chain's effect type); the value is not checked here, and a
            wrong one makes a verifier mark the chain INVALID. ``None`` (default)
            mints a fresh id.
        relation: Chain relation, one of the five registered values
            (:data:`capsule_emit.relations.REGISTERED_RELATIONS`): ``"follows"``
            (ordering only), ``"confirms"`` (observes or records the parent's
            outcome; its open state remains), ``"supersedes"`` (terminal:
            resolution, expiry or escalation closes or replaces the parent's
            open state), ``"epoch_opens"``, ``"duplicates"``; or ``None`` to keep
            the chain link (``confirms``) without asserting a relation value on
            it (written as ``"follows"``, the registered bare next-link). Any other
            value raises ``ValueError``: capsule-emit writes only
            registered relations (earlier unregistered tokens are still read,
            see :data:`capsule_emit.relations.LEGACY_RELATION_ALIASES`). Passing
            a non-``None``, non-default relation without ``confirms`` set raises
            ``ValueError`` (a chain relation needs a chain target);
            ``relation=None`` never raises regardless of ``confirms``. Default
            ``"confirms"``.
        anchor: Legacy, non-default channel — killed as a default in 0.5.0. ``None`` (default) never dispatches. Pass ``True``, or
            set ``CAPSULE_ANCHOR=legacy-on``, to opt back into the old
            per-seal, async, digest-only SCITT anchor submission
            (:func:`agent_action_capsule.anchor.async_anchor`) — kept as a
            rollback path (see ``docs/why-anchoring.md``). Non-
            blocking by default — see ``anchor_wait`` to block for a confirmed
            outcome, and ``EmitResult.anchor_status`` for the non-blocking
            outcome signal. Pass ``False`` (or leave unset) to keep it off; an
            explicit ``anchor=`` kwarg always overrides the env var. A
            first-run notice (see ``_print_first_run_disclosure_once``)
            prints to stderr before this process's first anchor or witness
            network attempt, naming the endpoint(s) and how to disable them.
        ledger: The ledger: a ledger store directory or an existing flat ledger
            file (default: ``CAPSULE_LEDGER``, else ``./capsule-ledger/``; see
            ``capsule_emit.ledger_layout``).
        anchor_url: The anchor endpoint for the legacy anchor channel (else
            reads ``AAC_ANCHOR_URL`` env var). There is no default: an
            opted-in anchor with no endpoint is skipped.
        anchor_wait: When set, block up to this many seconds for the anchor
            submission to resolve, and report the real outcome via
            ``EmitResult.anchored`` / ``.anchor_status``. When ``None`` (default),
            ``_emit_capsule()`` never blocks and ``anchored`` is always ``False`` (the
            submission's outcome is not yet known at return time).
        witness: When ``True`` (default, unless overridden — see below),
            this ledger participates in the default CLL checkpoint/witness
            stream: once enough entries accumulate (see
            ``capsule_emit.witness.DEFAULT_CADENCE_ENTRIES``) or enough time
            has passed since the first unwitnessed entry (see
            ``capsule_emit.witness.DEFAULT_CADENCE_SECONDS`` — 15 minutes,
            whichever comes first; never fires on age alone with no
            unwitnessed work), a signed peaks checkpoint over this ledger's
            MMR is built and registered with a Transparency Service, at its
            ``/checkpoints`` route — async, checkpoint-only (never capsule
            content), lazy (nothing is imported or computed until a
            checkpoint is actually due; see ``capsule_emit.witness`` and
            ``docs/checkpoint.md``). Pass
            ``False`` to opt this ledger out, or set ``CAPSULE_WITNESS=off``
            to opt out everywhere without a code change (an explicit
            ``witness=`` kwarg always overrides the env var). Never blocks —
            there is no ``witness_wait`` because a checkpoint reports on a
            *stream*, not this one call. For test/dev/CI, ``CAPSULE_WITNESS=stub``
            runs the identical mechanics against a local, zero-network stub —
            the grade never leaves self-attested (see
            ``capsule_emit.witness.witness_mode`` and
            ``docs/checkpoint.md``'s "Test & dev" section). **Refuses to run**
            (``capsule_emit.witness.StubWitnessInProductionError``) if
            ``CAPSULE_ENV=production`` is also set — stub must never ship to
            production silently.
        witness_url: Override the witness Transparency Service endpoint(s)
            (else reads ``CAPSULE_WITNESS_URL`` env var). There is no default
            witness: with neither, no checkpoint leaves the process and a
            one-time notice says so. A public witness is, for example,
            ``https://witness.agentactioncapsule.org``. Pass a single URL, or several (a list, or a
            comma-separated string for the env var) to register the same
            checkpoint with more than one Transparency Service at once --
            what climbs from *witnessed (single witness)* to *multi-witness,
            equivocation-resistant* (see ``docs/checkpoint.md``).
        require_witness: Fail-closed witness profile
            (per JamesCarnley's
            projnanda/nandatown#217 review). ``False`` (default): unchanged
            best-effort behavior — witnessing (if enabled) runs on its usual
            async, cadence-batched schedule and this call never blocks on it
            (see ``EmitResult.witness_outcome``: ``"local_sealed"`` or
            ``"checkpoint_queued"``). ``True``: forces an immediate,
            synchronous checkpoint (like :func:`capsule_emit.witness.push`)
            covering this capsule and RAISES
            ``capsule_emit.witness.WitnessRequiredError`` unless a configured
            witness actually confirms it — either because witnessing itself
            is disabled, or every configured Transparency Service was
            unreachable or returned no receipt. The capsule is still sealed,
            signed, and appended to the ledger before this check runs (it is
            not rolled back), but the caller never gets back a normal,
            ok-looking ``EmitResult`` for a capsule that silently stayed
            local-only — the whole point of this profile is that a required
            witness's absence must remain explicit, never silent. On success
            ``EmitResult.witness_outcome`` is ``"witness_receipt_obtained"``.
            An ML-DSA signer is refused with ``ValueError`` before anything
            is appended, because its checkpoints cannot be witnessed.
        human_disposed: Whether a human made the disposition decision. When True,
            ``approver`` MUST be ``"human"`` — raises ``ValueError`` otherwise.
        approver: Who approved the disposition: ``"human"`` or ``"policy"`` (default).
        decision: Disposition decision string (default ``"accept"``).
        action_type: ``"decide"`` | ``"act"`` | ``"retrieve"`` | ``"fyi"`` override.
            When ``None`` (default), auto-derived from *verdict* — disposition verbs
            (``"executed"``, ``"confirmed"``, ``"denied"``, ``"blocked"``,
            ``"assessed"``) map to ``"decide"``; anything else maps to ``"fyi"``.
            ``"assessed"`` is a disposition class for judge/verdict capsules —
            it is detection, never enforcement, and must never be conflated
            with ``"executed"``/``"confirmed"``.
        extra_compute: Extra key/value pairs merged into ``compute_attestation``.
            Use for framework-specific context (MCP request ID, host info, etc.).
        disposition_authority: Opaque grant reference stored in
            ``disposition.authority`` (e.g. an AAuth JTI). Never the token body —
            only the stable identifier that lets a verifier confirm the authorization
            out-of-band.
        salt_digests: When ``True``, a fresh random 16-byte hex salt is generated
            per ``_emit_capsule()`` call and folded into ``agent_input_digest`` /
            ``agent_output_digest`` (and a ``confirmed``-effect's
            ``response_digest``) before hashing — stored as ``digest_salt`` in
            ``compute_attestation`` so the emitting operator can always recompute
            and verify their own capsules. This prevents an outside observer from
            building a rainbow table that correlates low-entropy inputs across
            capsules. Default ``False`` (unsalted, deterministic digests — the
            pre-existing behavior; cross-call digest comparisons keep working
            unchanged). Pass ``True`` for a privacy-sensitive deployment.
        canonicalization_id: The CPB registry identifier naming the algorithm used
            to compute ``capsule_id``.  Written into the top-level
            ``canonicalization_id`` field (the self-describing binding slot —
            inside the signed payload, committed to ``capsule_id``).  Default is
            ``CANONICALIZATION_ID`` (``"jcs"``) — this path always delegates to
            :func:`capsule_emit.builder.build_capsule`, which builds only ``format_version``
            ``"4"`` and REQUIRES ``canonicalization_id="jcs"`` (§5.1). Any
            other value, the withdrawn ``"jcs-n"`` included, raises
            :class:`~capsule_emit.canonicalization.UnsupportedCanonicalizationError`.
        signer: Bring your own :class:`~capsule_emit.signing.Signer` (KMS,
            HSM, TPM, or any object with ``.sign(bytes) -> (signature,
            key_id)``) to sign this capsule with instead of the default
            persisted local keypair. Overrides ``signing_key_path`` when both
            are given.
        signing_key_path: Override where the default
            :class:`~capsule_emit.signing.LocalKeypairSigner` persists its
            key (else ``CAPSULE_SIGNING_KEY_PATH``, else a file next to
            ``ledger``). Ignored when ``signer`` is given.
        payload_members: Extra top-level members a profile defines (for
            example a settlement record's ``settlement``). Added before
            ``capsule_id`` is computed, so they are committed like any other
            member. A name that would replace a member already written raises
            ``ValueError``.
        references: Cross-record citations to records outside this Capsule's
            own ``chain`` scope (draft-04 §5.5.5). Each entry is a
            :class:`~agent_action_capsule.contracts.ReferenceEntry` with
            ``type``/``digest_alg``/``digest`` (and optional
            ``citation_purpose`` / ``log_coordinates``). ``None`` (default)
            omits the ``references`` key; ``()`` emits ``"references": []``.
            Threading happens BEFORE ``capsule_id`` computation and signing,
            so references are committed to the capsule's identity.

            **Slot-composition semantics (CRITICAL):** When using the
            slot-form (``seal(who(...), can(...), did(...))``) the
            ``references`` keyword is forwarded to the *composition* capsule
            only — the capsule that binds the slot members together. Raw
            payloads inside an ordinary ``seal(payload)`` call carry their
            own content; they do NOT produce top-level Capsule
            ``references[]``. Only a caller that explicitly passes
            ``references=`` into ``seal()`` (or directly into
            ``_emit_capsule()``) gets ``references[]`` on that capsule —
            there is no automatic promotion, no inference, and no leak from
            payload content.

    Returns:
        :class:`EmitResult` with ``.capsule_id``, ``.anchored``,
        ``.anchor_status``, ``.signature``, and ``.key_id``. Every capsule is
        signed — there is no way to opt out of the self-attested signature
        (see ``capsule_emit.signing``); ``signer=``/``signing_key_path=``
        choose WHICH key signs it, never whether it is signed.
    """
    if human_disposed and approver != "human":
        raise InvariantError(
            "human_disposed=True requires approver='human' — "
            "pass approver='human' or set human_disposed=False"
        )
    if relation is not None and relation not in REGISTERED_RELATIONS:
        raise ValueError(
            f"relation={relation!r} is not a registered chain.relation; capsule-emit writes only "
            f"{sorted(REGISTERED_RELATIONS)} (agent-action-capsule REGISTRY.md section 6)"
        )
    if relation is not None and relation != "confirms" and confirms is None:
        raise ValueError(
            f"relation={relation!r} requires confirms=<capsule_id> — "
            "a chain relation needs a chain target"
        )
    # CAPSULE_WITNESS=stub + CAPSULE_ENV=production refuses to run, before
    # anything is written — see
    # capsule_emit.witness.refuse_stub_in_production.
    _witness.refuse_stub_in_production(witness)

    # Per-emit random salt for digest privacy (opt-in — see salt_digests above).
    emit_salt: str | None = secrets.token_hex(16) if salt_digests else None

    compute_att: dict[str, Any] = {}
    _had_digest = False
    if agent_input is not None:
        compute_att["agent_input_digest"] = _digest(agent_input, salt=emit_salt)
        _had_digest = True
    if agent_output is not None:
        compute_att["agent_output_digest"] = _digest(agent_output, salt=emit_salt)
        _had_digest = True
    # Only store the salt when there is at least one digest it was applied to.
    if emit_salt is not None and _had_digest:
        compute_att["digest_salt"] = emit_salt
    if runtime is not None:
        compute_att["runtime"] = runtime
    if extra_compute:
        compute_att.update(extra_compute)

    model_id: str | None = None
    provider: str | None = None
    if model:
        model_id = model.get("model_id")
        provider = model.get("provider")
        extra_chip = {k: v for k, v in model.items() if k not in ("model_id", "provider")}
        if extra_chip:
            compute_att.update(extra_chip)

    effect_record: EffectRecord | None = None
    if effect is not None:
        eff_status = effect.get("status", "dispatched")
        response_digest: str | None = None
        if eff_status == "confirmed":
            # §5.2 confirmed-effect invariant: must supply response_digest.
            # Auto-derive from agent_output when available; else from the
            # confirms capsule_id (the "observed response" in a confirm chain).
            # Salted with the same emit_salt so it matches agent_output_digest
            # (the common case: the same value, digested twice for two fields).
            if agent_output is not None:
                response_digest = _digest(agent_output, salt=emit_salt)
            elif confirms is not None:
                response_digest = _digest({"confirmed_capsule_id": confirms}, salt=emit_salt)
        effect_record = EffectRecord(
            type=effect.get("type", action),
            status=eff_status,
            request_digest=effect.get("request_digest"),
            response_digest=response_digest,
        )

    disposition = Disposition(
        decision=decision,
        approver=approver,
        human_disposed=human_disposed,
        verdict_class=verdict,
        authority=disposition_authority,
    )

    parent = confirms
    if confirms is not None and not _in_ledger(confirms, ledger):
        parent = None
        references = _cite_foreign(confirms, references)

    chain_relation: str | None = None
    if parent is not None:
        # relation=None keeps the link without asserting anything about the
        # parent: the registered bare next-link, "follows" (left unset, the
        # library underneath would fill in its own unregistered default).
        chain_relation = relation if relation is not None else "follows"

    _action_type = action_type if action_type is not None else (
        "decide" if verdict in ("executed", "confirmed", "denied", "blocked", "assessed") else "fyi"
    )
    capsule = _base_emit(
        action_id=action_id,
        action_type=_action_type,
        spec_version=SPEC_VERSION,
        operator=operator,
        developer=developer,
        model_id=model_id,
        provider=provider,
        compute_attestation=compute_att if compute_att else None,
        effect=effect_record,
        prior_capsule_id=parent,
        chain_relation=chain_relation,
        disposition=disposition,
        references=references,
        provenance_mode=provenance_mode,
        provenance=provenance,
        tool_name=action,
    )

    # Write canonicalization_id into the self-describing binding slot
    # (top-level, inside the signed payload), then compute the PURE,
    # signer-independent capsule_id, THEN sign it -- draft-04 reversal:
    #
    # 1. capsule_id = compute_capsule_id(capsule) over everything above
    #    (canonicalization_id AND chain committed under "jcs"; capsule_id
    #    excluded as always -- see capsule_emit.canonicalization).
    # 2. capsule["capsule_id"] is set.
    # 3. The producer envelope (a COSE_Sign1 envelope over the raw
    #    capsule_id digest -- the frozen AAC producer-envelope profile) is
    #    built and its hex form + key_id are added as capsule["signature"] /
    #    capsule["key_id"].
    #
    # signature/key_id are added AFTER capsule_id is both computed and set,
    # and are permanently excluded from any capsule_id preimage (never
    # folded in) -- so capsule_id is the same for any signer over identical
    # content ("content-unique, not record-unique"), and no strip-and-
    # recompute dance is needed to verify: capsule_emit.signing
    # .verify_capsule_signature() just recomputes capsule_id (which already
    # excludes them) and checks the envelope against it directly.
    # A profile's own top-level member (e.g. a settlement record's
    # ``settlement``), committed by capsule_id like everything else. Never
    # replaces a member this function already wrote.
    for name, value in (payload_members or {}).items():
        if name in capsule or name in ("canonicalization_id", "capsule_id", "signature", "key_id"):
            raise ValueError(f"payload member {name!r} would replace a capsule member")
        capsule[name] = value

    capsule["canonicalization_id"] = canonicalization_id
    capsule["capsule_id"] = compute_capsule_id(capsule)

    signer_obj = _signing.resolve_signer(
        os.fspath(ledger), signer=signer, key_path=signing_key_path
    )
    if require_witness:
        _refuse_unwitnessable_signer(signer_obj)
    capsule["signature"], capsule["key_id"], keys = _signing.sign_producer_envelope_with_key(
        signer_obj, capsule["capsule_id"]
    )
    if require_witness and keys:  # ML-DSA from a signer that names no algorithm
        _refuse_unwitnessable_signer(signer_obj, keys)

    seq = _append_capsule(capsule, ledger, _resolution, keys)

    # the witness kill switch (``witness=False`` / ``CAPSULE_WITNESS=off``)
    # is the ONE switch that zeroes all egress -- including the legacy anchor
    # channel, even when a caller has explicitly opted it back in via
    # ``anchor=True`` / ``CAPSULE_ANCHOR=legacy-on``. This is what makes the
    # "local-only" posture an honest zero-network
    # guarantee rather than a promise the legacy channel can quietly violate.
    witness_enabled_now = _witness.witness_enabled(witness)
    witness_endpoint = witness_url or os.environ.get(_witness.WITNESS_URL_ENV_VAR, None)
    anchor_endpoint = anchor_url or os.environ.get("AAC_ANCHOR_URL", None)
    # No default anchor: an opted-in anchor with no endpoint configured sends
    # nothing (the library underneath would otherwise pick its own default).
    anchor_enabled = _anchor_enabled(anchor) and witness_enabled_now and bool(anchor_endpoint)

    # Single combined notice, before either default network path is dispatched
    # below — see _print_first_run_disclosure_once's docstring for why this
    # must run first and print at most once per process. Stub witnessing
    # (CAPSULE_WITNESS=stub) is deliberately excluded from "network path
    # active" here — it never dials out, and _witness.maybe_checkpoint()
    # below prints its OWN, stub-specific scream instead;
    # this notice must never claim a network attempt that isn't real.
    _print_first_run_disclosure_once(
        anchor_active=anchor_enabled,
        # NOT witness_enabled_now (the kill-switch gate, True for
        # both "on" and "stub" -- stub is not the kill switch, and anchor's
        # own decision must still govern when a caller explicitly opts it
        # back in). This notice specifically claims a NETWORK attempt, which
        # stub mode never makes -- see maybe_checkpoint()'s own stub-specific
        # scream instead.
        witness_active=_witness.witness_mode(witness) == "on"
        and bool(_witness.resolved_witness_urls(witness_endpoint))
        and not _cannot_checkpoint(signer_obj, ledger, keys),
        anchor_endpoint=anchor_endpoint,
        witness_endpoint=witness_endpoint,
    )

    # require_witness=True trades the
    # default async, cadence-batched maybe_checkpoint() for a synchronous
    # push() that must actually be confirmed by a witness -- WitnessRequiredError
    # propagates uncaught (fail-closed: never a silent local-only capsule for a
    # profile that demanded a witness). require_witness=False (default) is the
    # unchanged best-effort path.
    if require_witness:
        _witness.require_witness_receipt(
            os.fspath(ledger), ts_url=witness_endpoint, witness=witness, signer=signer_obj, seq=seq
        )
        witness_outcome: WitnessOutcome = "witness_receipt_obtained"
    elif _cannot_checkpoint(signer_obj, ledger, keys):
        witness_outcome = "local_sealed"
    else:
        _witness.maybe_checkpoint(
            os.fspath(ledger), ts_url=witness_endpoint, enabled=witness, signer=signer_obj
        )
        witness_outcome = (
            "local_sealed"
            if _witness.witness_mode(witness) == "off"
            or (_witness.witness_mode(witness) == "on" and not _witness.resolved_witness_urls(witness_endpoint))
            else "checkpoint_queued"
        )

    capsule_id = capsule["capsule_id"]
    anchored = False
    anchor_status: AnchorStatus
    if not anchor_enabled:
        anchor_status = "skipped"
    else:
        endpoint = anchor_endpoint
        if not _anchor_dependency_available():
            _print_missing_anchor_dependency_notice_once()
        future = async_anchor(capsule_id, ts_url=endpoint)
        _track_pending_anchor(capsule_id, future, endpoint)
        if anchor_wait is None:
            anchor_status = "submitted"
        else:
            result = future.result(timeout=anchor_wait)
            if result is None:
                anchor_status = "submitted"
            else:
                _untrack_pending_anchor(capsule_id)
                if isinstance(result, AnchorResult):
                    anchored = True
                    anchor_status = "confirmed"
                else:
                    anchor_status = "failed"

    return EmitResult(
        capsule_id=capsule_id,
        anchored=anchored,
        capsule=capsule,
        anchor_status=anchor_status,
        signature=capsule["signature"],
        key_id=capsule["key_id"],
        seq=seq,
        witness_outcome=witness_outcome,
    )


def _in_ledger(capsule_id: str, ledger: str | os.PathLike) -> bool:
    """Whether ``ledger`` already holds ``capsule_id``: the test for a
    same-stream ``confirms=`` target. A value that is not a capsule id stays
    on the ``chain`` path, which rejects it. A corrupt ledger raises
    ``capsule_emit.artifact.CorruptError``, as the append would."""
    from .artifact.record import valid_id
    from .legacy_ledger import LogNotFoundError, _as_artifact_errors, shared

    if not valid_id(capsule_id):
        return True
    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger):
        from .artifact.record import NotFoundError
        from .sql_ledger_read import open_for_read

        with open_for_read(ledger) as opened:
            try:
                opened.get(capsule_id)
            except NotFoundError:
                return False
        return True
    try:
        with _as_artifact_errors():
            shared(ledger).get_entry(bytes.fromhex(capsule_id))
    except LogNotFoundError:
        return False
    return True


def _cite_foreign(
    capsule_id: str, references: tuple[ReferenceEntry, ...] | None
) -> tuple[ReferenceEntry, ...]:
    """``references`` plus a ``responds_to`` citation of another stream's
    capsule, unless an entry already cites it. agent-action-capsule draft-07
    identifies a target by ``{type, digest_alg, digest}``, so an entry of
    another type with the same digest cites something else."""
    references = tuple(references or ())
    cite = ReferenceEntry(
        type="agent-action-capsule",
        digest_alg="SHA-256",
        digest=capsule_id,
        citation_purpose="responds_to",
    )
    target = (cite.type, cite.digest_alg, cite.digest)
    if any((r.type, r.digest_alg, r.digest) == target for r in references):
        return references
    return (*references, cite)


def _cannot_checkpoint(signer: Signer, ledger: str | os.PathLike, keys: tuple[bytes, ...] = ()) -> bool:
    """On a SQL ledger an ML-DSA signer cuts no checkpoint: it cannot sign the
    checkpoint statement yet (capsule-evidence#655), so none is attempted. ``keys``
    holds a public key only for an ML-DSA envelope."""
    from .sql_ledger_read import is_sql_ledger

    ml_dsa = bool(keys) or getattr(signer, "algorithm", None) in ("ML-DSA-65", "ML-DSA-87")
    return ml_dsa and is_sql_ledger(ledger)


def _refuse_unwitnessable_signer(signer: Signer, keys: tuple[bytes, ...] = ()) -> None:
    """Refuse, before anything is appended, a required witness that cannot
    happen: an ML-DSA key signs no checkpoint statement yet (capsule-evidence#655)."""
    algorithm = getattr(signer, "algorithm", None)
    if keys or algorithm in ("ML-DSA-65", "ML-DSA-87"):
        raise ValueError(
            f"require_witness=True cannot be met by an {algorithm or 'ML-DSA'} signer: its checkpoints are not "
            "registered with a witness yet (capsule-evidence#655). Nothing was appended."
        )


def _append_capsule(
    capsule: dict[str, Any], ledger: str | os.PathLike, resolution: Any = None, keys: tuple[bytes, ...] = ()
) -> int:
    """Write ``capsule`` through the legacy ledger backend (the append path
    its artifact ``put`` uses) and return its sequence position. A
    ``capsule_id`` the ledger already holds is not written again: an
    identical line returns the existing position, and a different one raises
    ``capsule_emit.artifact.ConflictError``. When the default fell back to
    ``./ledger.jsonl``, the default is checked again under the file's lock
    (``ledger_layout.DefaultMoved`` if it moved)."""
    from . import ledger_layout as _layout
    from .legacy_ledger import shared
    from .sql_ledger_read import is_sql_ledger

    if is_sql_ledger(ledger):
        from .sql_ledger_write import write

        return write(ledger, capsule, keys=keys).seq

    precheck = None
    if resolution is not None and resolution.default_flat:

        def precheck() -> None:
            if _layout.default_moved(resolution):
                raise _layout.DefaultMoved()

    return shared(ledger).append_line(capsule, precheck=precheck).entry.seq


def _emit_log_entry(*args: Any, ledger: str | os.PathLike | None = None, **kwargs: Any) -> Any:
    """:func:`_emit_log_entry_at` against the ledger ``ledger`` resolves to."""
    return _with_resolved_ledger(_emit_log_entry_at, ledger, args, kwargs)


def _emit_log_entry_at(
    action: str,
    operator: str = "",
    developer: str = "",
    *,
    log_digest: str,
    ledger: str | os.PathLike,
    _resolution: Any = None,
    witness: bool | None = None,
    witness_url: str | list[str] | None = None,
    require_witness: bool = False,
    extra_compute: dict[str, Any] | None = None,
    canonicalization_id: str = CANONICALIZATION_ID,
    signer: Signer | None = None,
    signing_key_path: str | os.PathLike | None = None,
) -> LogEntry:
    """Internal primitive behind :func:`capsule_emit.surface.log`.
    Builds and appends
    an entry that NEVER carries a producer signature: no ``sign`` parameter
    exists on this function, by design -- ``log()``'s whole point is that
    the weaker guarantee is reached through a distinct, honestly-named verb,
    never a flag on ``seal()``/``_emit_capsule`` (which pass every caller
    kwarg straight through, so a boolean flag there would be reachable as
    ``seal(sign=False)``, exactly what RULING 3 forbids).

    ``log_digest`` is the caller's already-computed opaque SHA-256 digest of
    their own raw bytes (see ``capsule_emit.surface.log`` -- no JCS
    re-canonicalization, unlike ``seal()``'s JSON-native ``agent_input``;
    the same "opaque digest" posture ``received()`` uses for foreign
    artifacts). Stored under ``compute_attestation.log_digest`` rather than
    ``agent_input_digest`` for the same reason ``received()`` does not reuse
    that field name: the contract differs (raw-bytes digest, not
    ``SHA-256(JCS(value))``).

    Otherwise shares ``_emit_capsule``'s CLL participation exactly: this
    entry is a full MMR leaf, checkpointed and witnessed on the same
    cadence/``require_witness`` terms -- the CLL layer's guarantees (order,
    completeness, contemporaneity, tamper-evidence, witnessing) hold
    unchanged. The checkpoint/witness signer is still resolved and still
    signs the COVERING CHECKPOINT as usual -- only THIS entry's own
    producer-authorship claim is absent, which is exactly what
    ``capsule_emit.signing.verify_capsule_signature_tristate`` grades
    :attr:`~capsule_emit.signing.AuthorshipVerdict.UNCLAIMED` (log-verified,
    authorship not claimed), never
    :attr:`~capsule_emit.signing.AuthorshipVerdict.INVALID`.
    """
    _witness.refuse_stub_in_production(witness)

    compute_att: dict[str, Any] = {"log_digest": log_digest, "digest_alg": "SHA-256"}
    if extra_compute:
        compute_att.update(extra_compute)

    disposition = Disposition(
        decision="accept",
        approver="policy",
        human_disposed=False,
        verdict_class="logged",
    )

    entry = _base_emit(
        action_id=None,
        action_type="fyi",
        spec_version=SPEC_VERSION,
        operator=operator,
        developer=developer,
        compute_attestation=compute_att,
        disposition=disposition,
        tool_name=action,
    )
    entry["canonicalization_id"] = canonicalization_id
    entry["capsule_id"] = compute_capsule_id(entry)
    # Deliberately NO signature / key_id keys -- see LogEntry's docstring
    # and verify_capsule_signature_tristate's UNCLAIMED state.

    witness_endpoint = witness_url or os.environ.get(_witness.WITNESS_URL_ENV_VAR, None)
    sql = _resolution is not None and _resolution.layout == "sql"
    # On a SQL ledger a signer is resolved only for a checkpoint, and then
    # before the append, so a missing key writes nothing.
    checkpoints = require_witness or _witness.witness_mode(witness) == "stub" or (
        _witness.witness_mode(witness) == "on" and bool(_witness.resolved_witness_urls(witness_endpoint))
    )

    # The checkpoint/witness layer needs a real Signer regardless -- it
    # signs the COVERING CHECKPOINT, never this entry's own content (see
    # this function's docstring). A required witness resolves and checks it
    # before the append, as does a SQL ledger that will cut a checkpoint;
    # otherwise the entry is written first, so an unreadable key does not
    # lose it. Either way it is resolved once.
    def resolve() -> Signer:
        return _signing.resolve_signer(os.fspath(ledger), signer=signer, key_path=signing_key_path)

    signer_obj = None
    if require_witness or (sql and checkpoints):
        signer_obj = resolve()
        if require_witness:
            _refuse_unwitnessable_signer(signer_obj)
    seq = _append_capsule(entry, ledger, _resolution)
    if sql and not checkpoints:
        return LogEntry(capsule_id=entry["capsule_id"], capsule=entry, seq=seq, witness_outcome="local_sealed")
    if signer_obj is None:
        signer_obj = resolve()

    if require_witness:
        _witness.require_witness_receipt(
            os.fspath(ledger), ts_url=witness_endpoint, witness=witness, signer=signer_obj, seq=seq
        )
        witness_outcome: WitnessOutcome = "witness_receipt_obtained"
    elif _cannot_checkpoint(signer_obj, ledger):
        witness_outcome = "local_sealed"
    else:
        _witness.maybe_checkpoint(
            os.fspath(ledger), ts_url=witness_endpoint, enabled=witness, signer=signer_obj
        )
        witness_outcome = (
            "local_sealed"
            if _witness.witness_mode(witness) == "off"
            or (_witness.witness_mode(witness) == "on" and not _witness.resolved_witness_urls(witness_endpoint))
            else "checkpoint_queued"
        )

    return LogEntry(
        capsule_id=entry["capsule_id"],
        capsule=entry,
        seq=seq,
        witness_outcome=witness_outcome,
    )
