# SPDX-License-Identifier: Apache-2.0
"""Ledger read/write utilities and the ledger view renderer.

The ledger is a newline-delimited JSON (JSONL) file — one JSON dict per line.
Two kinds of entry share the same file and the same append path:

- **capsule records** — every sealed capsule, unchanged since before this
  module supported a second kind. No ``kind`` field.
- **checkpoint-stamp records** (``kind == CHECKPOINT_STAMP_KIND``, added
  0.5.0 -- see ``capsule_emit.witness``) -- a persisted
  ``capsule_emit.checkpoint.CheckpointRecord`` (with whatever
  ``WitnessRecord`` s it collected), written back into the *same* ledger it
  covers so the stamp becomes a leaf the *next* checkpoint's MMR root
  genuinely commits over: "checkpoint N's stamp is covered by checkpoint
  N+1".
- **disclosure records** (``kind == DISCLOSURE_RECORD_KIND``, added 0.5.0 --
  see ``capsule_emit.disclose``) -- a self-sealed receipt of a *disclose*
  act (who disclosed what range to which audience, when), appended to the
  same ledger so the audit trail of showing evidence is itself evidence
  ("disclosures are receipts too").
- **witness-backfill records** (``kind == WITNESS_BACKFILL_KIND``, added
  0.5.0 -- see ``capsule_emit.witness``'s durable retry queue) -- evidence
  that a witness stamp a checkpoint-stamp record didn't yet hold arrived
  later (the witness was unreachable when the checkpoint was first built,
  came back, and a retry succeeded). A checkpoint-stamp entry is already an
  MMR leaf once written, so a later stamp can never be folded back into it
  in place -- this is a second, small entry citing the original
  checkpoint's ``entry_digest`` instead of mutating it.

``read_ledger`` filters all non-capsule kinds out by default so every
existing capsule-only consumer (CLI, server, permalink, approval, holds,
the view/show renderers below) keeps seeing exactly the capsule stream it
always has; ``read_ledger_entries`` returns the raw, unfiltered file for
consumers that must see every leaf (currently
``capsule_emit.witness._JsonlLogSource.scan``, so the MMR indexes stamp and
disclosure entries as leaves too).

Four rendering levels (capsule records only):

- ``view()``        — L1 one-line-per-capsule summary table (default)
- ``view_chains()`` — L2 tree grouped by chain.parent_capsule_id
- ``show()``        — L3 full single-capsule two-tier layout
- JSON passthrough  — L4 via CLI ``--json`` flag (not a function here)

Cross-process write safety: one log, one writer -- see
``docs/concurrency.md``. An OS-level flock on a sidecar ``<ledger>.lock``
file, held only for the duration of one append, gives a second *process* the
same exclusion ``_append_lock`` below already gives a second *thread*. A
second writer finds the lock held and fails immediately with
:class:`LedgerLockedError` naming the holder -- waiting is opt-in
(``append_to_ledger(..., wait=True)``), never silent, because a torn log
manufactures fork evidence.
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import threading
import time
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._locator import display as _shown

if os.name == "posix":
    import fcntl
else:  # pragma: no cover - CI is Linux-only; documented as a POSIX mechanism.
    fcntl = None  # type: ignore[assignment]

__all__ = [
    "append_to_ledger",
    "read_ledger",
    "read_ledger_entries",
    "CHECKPOINT_STAMP_KIND",
    "DISCLOSURE_RECORD_KIND",
    "WITNESS_BACKFILL_KIND",
    "ARCHIVED_SEGMENT_KIND",
    "NON_CAPSULE_KINDS",
    "LEDGER_STORE_MANIFEST_FILENAME",
    "is_ledger_store",
    "LedgerLockedError",
    "view",
    "view_chains",
    "show",
]

#: Marks a ledger line as a persisted checkpoint/witness record rather than
#: a capsule. ``v: 1`` on the entry itself is the format-version marker for
#: this shape (see ``capsule_emit.witness._build_and_register``) -- a future,
#: incompatible stamp-entry shape bumps that number rather than reusing it.
CHECKPOINT_STAMP_KIND = "checkpoint_stamp"

#: Marks a ledger line as a persisted disclosure record rather than a
#: capsule -- see ``capsule_emit.disclose``.
DISCLOSURE_RECORD_KIND = "disclosure_record"

#: Marks a ledger line as a late-arriving witness stamp for an
#: already-persisted checkpoint -- see ``capsule_emit.witness``'s durable
#: retry queue ("witness-outage is launch behavior").
WITNESS_BACKFILL_KIND = "checkpoint_witness_backfill"

#: Synthesized (never actually on disk) by :func:`read_ledger_entries` for a
#: ``cll.ledger.store.LedgerStore`` segment this process could not open
#: because it is unmounted (archived) -- see that function's docstring.
#: Never a capsule; filtered by :func:`read_ledger` the same way the other
#: bookkeeping kinds are.
ARCHIVED_SEGMENT_KIND = "archived_segment"

#: Every ``kind`` a ledger line can carry that is NOT a capsule -- the
#: log's own bookkeeping. Consumers that must resolve a *record* (a sealed
#: capsule -- ``capsule_emit.record_proof``, ``capsule_emit.disclose``) filter
#: these out the same way ``read_ledger`` does, so bookkeeping entries are
#: never mistaken for the capsule they happen to share a ``capsule_id``-shaped
#: field with.
#: A padding leaf, as a checkpointed log writes it into the same file
#: (``{"capsule_id", "record_type": "padding", ...}``, no ``kind``).
PADDING_RECORD_TYPE = "padding"

#: A SQL ledger position whose bytes are not an entry a reader can take; it
#: holds its position and is never a capsule.
UNREADABLE_ENTRY_KIND = "unreadable_entry"

NON_CAPSULE_KINDS = (
    CHECKPOINT_STAMP_KIND,
    DISCLOSURE_RECORD_KIND,
    WITNESS_BACKFILL_KIND,
    ARCHIVED_SEGMENT_KIND,
    UNREADABLE_ENTRY_KIND,
)

#: What ``cll.ledger.store.LedgerStore`` names its own bookkeeping file --
#: presence (in a directory) is the store/flat discriminator
#: :func:`is_ledger_store` and :func:`read_ledger_entries` key on.
LEDGER_STORE_MANIFEST_FILENAME = "manifest.json"


def is_ledger_store(path: str | os.PathLike) -> bool:
    """Whether ``path`` is a directory holding a ``cll.ledger.store.
    LedgerStore`` (``manifest.json`` present) rather than a flat JSONL
    ledger file -- the discriminator every ledger-reading function here
    keys on. ``False`` for a plain file path (this repo's own default
    ledger convention) or a directory with no manifest (an older node, or
    one that never migrated -- see ``read_ledger_entries``'s read-only flat
    fallback)."""
    p = Path(path)
    return p.is_dir() and (p / LEDGER_STORE_MANIFEST_FILENAME).exists()

# Physical write safety: two threads calling append_to_ledger for
# *different* files never contend, but two threads appending to the SAME
# ledger file must not interleave their writes. This lock guarantees that —
# it says nothing about business atomicity (e.g. holds/scope.py's per-scope
# reservation lock), which is a caller-level concern layered on top.
_append_lock = threading.Lock()


class LedgerLockedError(OSError):
    """A second writer process found ``append_to_ledger``'s OS-level flock
    already held. See ``docs/concurrency.md`` ("One log, one writer").

    Subclasses ``OSError`` so existing broad ``except OSError`` write-failure
    handling (e.g. ``witness._persist_checkpoint_stamp``'s fire-and-forget
    stamp write) already treats a lock conflict the same as any other write
    failure, without a new except clause."""


def _lock_path(path: Path) -> Path:
    """The sidecar lock file for a ledger: ``<name>.lock`` beside it. flock
    exclusion applies per *open file description*, so a second process that
    opens this same path independently gets its own contending attempt --
    that's what makes this cross-process, not just cross-thread."""
    return path.with_name(path.name + ".lock")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _describe_holder(lock_fh: Any) -> str:
    """Best-effort holder identity from the lock file's contents. Reading is
    never blocked by another process's exclusive flock -- only a competing
    flock attempt is. Degrades to "unknown holder" rather than raising if
    the holder crashed before its first write, or the read races a write."""
    try:
        lock_fh.seek(0)
        raw = lock_fh.read()
        info = json.loads(raw) if raw else {}
    except (OSError, json.JSONDecodeError):
        info = {}
    pid = info.get("pid", "?")
    host = info.get("hostname", "?")
    since = info.get("acquired_at", "?")
    return f"pid {pid} on {host} (writer since {since})"


def _locked_message(path: Path, lock_fh: Any, *, waited: float | None) -> str:
    holder = _describe_holder(lock_fh)
    waited_clause = f" after waiting {waited}s" if waited is not None else ""
    return (
        f"ledger {path} is locked by another writer ({holder}){waited_clause}. "
        "capsule-emit enforces one writer per log -- a torn log manufactures "
        "fork evidence, so a second writer is never allowed to interleave "
        "silently. Route writes through the existing writer, or opt in to "
        "waiting with append_to_ledger(..., wait=True[, timeout=seconds]). "
        'See docs/concurrency.md ("One log, one writer").'
    )


def _acquire_lock(lock_fh: Any, path: Path, *, wait: bool, timeout: float | None) -> None:
    if fcntl is None:  # pragma: no cover - CI is Linux-only.
        raise LedgerLockedError(
            f"cannot lock ledger {path}: flock is a POSIX mechanism and this "
            "platform has no fcntl module. See docs/concurrency.md."
        )

    if not wait:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LedgerLockedError(_locked_message(path, lock_fh, waited=None)) from None
        return

    if timeout is None:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)  # blocking wait, opted in
        return

    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise LedgerLockedError(_locked_message(path, lock_fh, waited=timeout)) from None
            time.sleep(0.05)


@contextlib.contextmanager
def _writer_lock(path: Path, *, wait: bool = False, timeout: float | None = None):
    """Hold the cross-process flock for ``path`` for one append. Internal --
    ``append_to_ledger`` is the public entry point; exposed at module level
    only so tests can hold the lock across a real second OS process."""
    lock_fh = open(_lock_path(path), "a+", encoding="utf-8")
    try:
        _acquire_lock(lock_fh, path, wait=wait, timeout=timeout)
        lock_fh.seek(0)
        lock_fh.truncate()
        lock_fh.write(json.dumps({"pid": os.getpid(), "hostname": socket.gethostname(), "acquired_at": _utc_now()}))
        lock_fh.flush()
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        lock_fh.close()


def append_to_ledger(
    capsule: dict,
    path: str | os.PathLike | None = None,
    *,
    wait: bool = False,
    timeout: float | None = None,
    keys: Iterable[bytes] = (),
) -> int:
    """Append one ledger line: a capsule, or bookkeeping (a checkpoint stamp,
    witness backfill or disclosure record). ``path`` is a flat file or a
    ledger store directory (see ``capsule_emit.ledger_store``).

    A SQL ledger stores the line as one record (``docs/ledger.md``); ``keys``
    are public keys that resolve its ML-DSA signature, which that ledger
    refuses without them. Other ledgers ignore ``keys``.

    The line needs a 64-hex ``capsule_id``. An identical line already in the
    ledger is not written again; a different line under the same
    ``capsule_id`` raises ``ledger_store.LedgerConflictError`` (an
    ``OSError``), because ledger lines are immutable.
    Every other failure (an invalid line, a corrupt ledger, a store that
    cannot record it) is ``ledger_store.LedgerWriteError``, also an
    ``OSError``, with the cause chained.

    Enforces one log, one writer (docs/concurrency.md): a second process
    already writing this same ledger raises :class:`LedgerLockedError`
    immediately, naming the holder. Pass ``wait=True`` (optionally with a
    ``timeout`` in seconds) to block instead of failing -- opt-in only, never
    the default, so a stalled writer never silently queues callers.

    Returns the entry's 1-indexed sequence position within this ledger
    file -- the same ``seq`` ``_JsonlLogSource.scan`` (``capsule_emit.witness``)
    assigns per raw line, checkpoint-stamp entries counted too, i.e. the MMR
    leaf position this entry occupies once a checkpoint covers it. Computed
    under the same lock that serializes the write, so it reflects this
    process's own append order; most callers don't need it and ignore it.
    """
    import sqlite3

    from cll.log import CllError

    from . import ledger_layout as _layout
    from .artifact.record import ArtifactError, ConflictError
    from .ledger_store import LedgerConflictError, LedgerWriteError
    from .legacy_ledger import shared
    from .sql_ledger import SqlLedgerError
    from .sql_ledger_read import is_sql_ledger

    if not isinstance(capsule, dict):
        raise LedgerWriteError(f"a ledger line is a JSON object, not {type(capsule).__name__}")
    if path is None:
        default = _layout.resolve_ledger(None)
        if default.layout == "sql":
            path = default.path
    # The key that signed is kept where every reader of this ledger looks.
    from .signing import share_public_keys

    keys = tuple(keys)  # walked by the key file and by the SQL write
    if path is not None:
        share_public_keys(os.fspath(path), None, keys)
    try:
        if path is not None:
            if is_sql_ledger(path):
                from .sql_ledger_write import write

                return write(path, capsule, keys=keys).seq
            return shared(path).append_any(capsule, wait=wait, timeout=timeout).entry.seq
        # The default, as seal() resolves it: when it fell back to
        # ./ledger.jsonl and an import published ./capsule-ledger/ while this
        # call waited for the lock, the line goes to the store instead.
        for attempt in (1, 2):
            resolution = _layout.resolve_ledger(None)
            path = resolution.path
            share_public_keys(os.fspath(path), None, keys)

            def precheck(resolution=resolution):
                if _layout.default_moved(resolution):
                    raise _layout.DefaultMoved()

            try:
                return (
                    shared(path)
                    .append_any(capsule, wait=wait, timeout=timeout, precheck=precheck, chosen=resolution.chosen)
                    .entry.seq
                )
            except _layout.DefaultMoved:
                if attempt == 2:  # pragma: no cover - a second import between two attempts
                    raise
        raise AssertionError("unreachable")  # pragma: no cover
    except ConflictError as exc:
        raise LedgerConflictError(
            f"{_shown(path)} already holds a different line under capsule_id {capsule.get('capsule_id')}"
        ) from exc
    except OSError:
        raise
    except (ArtifactError, CllError, ValueError, TypeError, RuntimeError, sqlite3.Error) as exc:
        raise LedgerWriteError(f"{_shown(path)}: cannot append this line: {exc}") from exc
    except SqlLedgerError as exc:
        raise LedgerWriteError(f"{_shown(path)}: cannot append this line: {exc}") from exc


def _write_line(path: Path, line: str) -> None:
    """Append one ledger line. The caller holds ``_append_lock`` and
    ``_writer_lock``. A file whose last line lost its newline (a torn write)
    gets one first, so the new line is never merged into it."""
    with open(path, "ab") as fh:
        if fh.tell() > 0:
            with open(path, "rb") as tail:
                tail.seek(-1, os.SEEK_END)
                if tail.read(1) != b"\n":
                    fh.write(b"\n")
        fh.write(line.encode("utf-8") + b"\n")


def read_ledger_entries(path: str | os.PathLike) -> list[dict]:
    """Read every entry of a ledger, capsules and checkpoint-stamp records
    alike, in append order.

    Store-aware: a directory holding a ``cll.ledger.store.LedgerStore``
    (:func:`is_ledger_store`) is read from its segments
    (``capsule_emit.ledger_store.read_entries``), never through SQLite. An
    archived (unmounted) segment never raises to this caller: one synthesized
    ``kind="archived_segment"`` entry (``ARCHIVED_SEGMENT_KIND``, with
    ``segment`` and ``note``) marks the gap and the readable entries follow.
    :func:`read_ledger` filters these out along with every other bookkeeping
    kind. An empty directory is an empty ledger.

    Otherwise ``path`` is a flat JSONL file. Corrupt lines (truncated writes,
    disk errors) are skipped with a warning so that one bad line never makes
    the entire ledger unreadable; a missing path returns ``[]`` rather than
    raising.
    """
    from . import sql_ledger_read

    if sql_ledger_read.is_sql_ledger(path):
        return sql_ledger_read.read_entries(path)
    p = Path(path)
    if p.is_dir():
        from . import ledger_store

        if is_ledger_store(p):
            return ledger_store.read_entries(p)
        if not any(p.iterdir()):
            return []
        raise ledger_store.LedgerLayoutError(f"{p} is a directory that is neither a ledger store nor empty")

    import logging

    if not p.exists():
        return []
    records = []
    with open(p, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                logging.getLogger(__name__).warning(
                    "read_ledger: skipping corrupt line %d in %s: %r", lineno, p, line[:80]
                )
    return records


def read_positioned_entries(path: str | os.PathLike) -> list[dict]:
    """:func:`read_ledger_entries` for readers that need every entry's leaf
    position (proofs, checkpoint status, chain segments): a store with an
    archived segment raises ``ledger_store.LedgerArchivedError``, because the
    positions after it are unknown."""
    entries = read_ledger_entries(path)
    archived = [e.get("segment") for e in entries if e.get("kind") == ARCHIVED_SEGMENT_KIND]
    if archived:
        from .ledger_store import LedgerArchivedError

        raise LedgerArchivedError(
            f"{_shown(path)}: segment {archived[0]} is archived; mount it (cll segments mount) to read positions and proofs"
        )
    return entries


def read_ledger(path: str | os.PathLike) -> list[dict]:
    """Read all capsule records from a JSONL ledger file.

    Non-capsule bookkeeping entries (``kind`` in ``NON_CAPSULE_KINDS`` --
    checkpoint-stamp and disclosure records) and padding leaves
    (``record_type: "padding"``, which a checkpointed log appends to round a
    checkpoint's leaf count up; they are leaves, never capsules) are
    excluded -- this is the
    capsule-only view every existing consumer expects. Use
    ``read_ledger_entries`` to see the raw file, every kind included.
    """
    return capsule_records(read_ledger_entries(path))


def capsule_records(entries: list[dict]) -> list[dict]:
    """The capsule records among ``entries``: :func:`read_ledger`'s filter, for
    a caller that read the entries once and needs more than the records."""
    return [
        r for r in entries if r.get("kind") not in NON_CAPSULE_KINDS and r.get("record_type") != PADDING_RECORD_TYPE
    ]


# ---------------------------------------------------------------------------
# L1 — flat summary table
# ---------------------------------------------------------------------------

def view(path: str | os.PathLike, *, out: Any = None) -> None:
    """L1: one-line-per-capsule summary table.

    Args:
        path: Path to the JSONL ledger file.
        out: File-like object for output (defaults to stdout).
    """
    import sys

    if out is None:
        out = sys.stdout

    found, records = _listed(path)
    if not records:
        _print_apart(found, out)
        print(f"ledger: {_shown(path)} — empty or not found", file=out)
        return

    col_id = 14
    col_action = 22
    col_op = 14
    col_effect = 22
    col_verdict = 12

    header = (
        f"{'capsule_id':<{col_id}}  "
        f"{'action':<{col_action}}  "
        f"{'operator':<{col_op}}  "
        f"{'effect/status':<{col_effect}}  "
        f"{'verdict':<{col_verdict}}  "
        f"{'chain'}"
    )
    classes = [position.apart for position in found if position.record is not None]
    print(f"\ncapsule-emit ledger: {_shown(path)}  ({_count_phrase(classes)})", file=out)
    _print_apart(found, out)
    print(file=out)
    print(header, file=out)
    print("-" * len(header), file=out)

    for cap, apart in zip(records, classes):
        cid = _id_text(cap.get("capsule_id", "?"))[:col_id]
        action_id = cap.get("action_id", "?")
        action = action_id.split("/")[0] if "/" in action_id else action_id
        action = action[:col_action]
        operator = cap.get("operator", "")[:col_op]

        eff = cap.get("effect", {}) or {}
        eff_str = ""
        if eff:
            eff_str = f"{eff.get('type', '')}:{eff.get('status', '')}"
        eff_str = eff_str[:col_effect]

        disp = cap.get("disposition", {}) or {}
        verdict = disp.get("verdict_class", "")[:col_verdict]

        chain = cap.get("chain", {}) or {}
        chain_str = ""
        if chain:
            parent = _id_text(chain.get("parent_capsule_id") or "")
            rel = chain.get("relation", "")
            chain_str = f"{rel}→{parent[:8]}…" if parent else ""

        print(
            f"{cid:<{col_id}}  "
            f"{action:<{col_action}}  "
            f"{operator:<{col_op}}  "
            f"{eff_str:<{col_effect}}  "
            f"{verdict:<{col_verdict}}  "
            f"{chain_str}"
            f"{_marked(apart)}",
            file=out,
        )
    print(file=out)


def _id_text(value: Any) -> str:
    """An id as text a table can cut: a ledger line may hold anything there."""
    return value if isinstance(value, str) else repr(value)


def _listed(path: str | os.PathLike) -> tuple[list, list]:
    """Every position, and the records among them."""
    from ._record_class import listed

    found = listed(path)
    return found, [position.record for position in found if position.record is not None]


def _print_apart(found: list, out: Any) -> None:
    from ._record_class import apart_summary

    held = apart_summary(found)
    if held:
        print(held, file=out)


def _count_phrase(classes: list) -> str:
    from ._record_class import count_phrase

    return count_phrase(classes)


def _marked(apart: str | None) -> str:
    from ._record_class import mark_of

    return f"  {mark_of(apart)}" if apart else ""


# ---------------------------------------------------------------------------
# L2 — chain tree
# ---------------------------------------------------------------------------

def view_chains(path: str | os.PathLike, *, out: Any = None) -> None:
    """L2: chain-tree view — groups capsules by their chain parent.

    Roots (capsules with no parent) are printed first; each confirmed/chained
    child is indented under its parent.  Orphaned children (parent not in
    ledger) appear at the end under an ``[orphaned]`` header.

    Args:
        path: Path to the JSONL ledger file.
        out: File-like object for output (defaults to stdout).
    """
    import sys

    if out is None:
        out = sys.stdout

    found, records = _listed(path)
    if not records:
        _print_apart(found, out)
        print(f"ledger: {_shown(path)} — empty or not found", file=out)
        return

    # Only a string id can be a node; any other record is listed on its own.
    by_id: dict[str, dict] = {c["capsule_id"]: c for c in records if isinstance(c.get("capsule_id"), str)}
    children: dict[str, list[str]] = {}
    for cap in records:
        chain = cap.get("chain") or {}
        parent = chain.get("parent_capsule_id")
        if parent and isinstance(parent, str) and isinstance(cap.get("capsule_id"), str):
            children.setdefault(parent, []).append(cap["capsule_id"])

    printed: set[str] = set()
    apart_by_id: dict = {}

    def _action(cap: dict) -> str:
        aid = cap.get("action_id", "?")
        return aid.split("/")[0] if "/" in aid else aid

    def _verdict(cap: dict) -> str:
        return (cap.get("disposition") or {}).get("verdict_class", "")

    def _model(cap: dict) -> str:
        ma = cap.get("model_attestation") or {}
        mid = ma.get("model_id") or ""
        prov = ma.get("provider") or ""
        if mid:
            return f"{prov}/{mid}" if prov else mid
        return ""

    def _print_node(cid: str, depth: int) -> None:
        if cid in printed:
            return
        printed.add(cid)
        cap = by_id.get(cid, {})
        indent = "  " * depth
        connector = "└─ " if depth else ""
        action = _action(cap)
        verdict = _verdict(cap)
        model_str = _model(cap)
        short_id = cid[:12]
        chain = cap.get("chain") or {}
        rel = chain.get("relation", "")
        rel_tag = f"[{rel}] " if rel and depth else ""
        model_tag = f"  model={model_str}" if model_str else ""
        print(
            f"{indent}{connector}{short_id}…  {action}  {rel_tag}{verdict}{model_tag}{_marked(apart_by_id.get(cid))}",
            file=out,
        )
        for child_id in children.get(cid, []):
            _print_node(child_id, depth + 1)

    classes = [position.apart for position in found if position.record is not None]
    # One node per id: it keeps a mark if any record under that id is held apart.
    apart_by_id.update(
        {c["capsule_id"]: apart for c, apart in zip(records, classes) if apart and isinstance(c.get("capsule_id"), str)}
    )
    print(f"\ncapsule-emit ledger (chains): {_shown(path)}  ({_count_phrase(classes)})", file=out)
    _print_apart(found, out)
    print(file=out)

    roots = [cid for cid, c in ((c.get("capsule_id"), c) for c in records)
             if isinstance(cid, str) and not (c.get("chain") or {}).get("parent_capsule_id")]
    for root_id in roots:
        _print_node(root_id, 0)

    orphans = [cid for cid in by_id if cid not in printed]
    if orphans:
        print("\n[orphaned — parent not in ledger]", file=out)
        for cid in orphans:
            _print_node(cid, 1)

    unusable = [(c, apart) for c, apart in zip(records, classes) if not isinstance(c.get("capsule_id"), str)]
    if unusable:
        print("\n[no usable capsule_id]", file=out)
        for cap, apart in unusable:
            cid = _id_text(cap.get("capsule_id"))[:12]
            print(f"  {cid}  {_action(cap)}  {_verdict(cap)}{_marked(apart)}", file=out)

    print(file=out)


# ---------------------------------------------------------------------------
# L3 — full single-capsule detail
# ---------------------------------------------------------------------------

def show(
    path: str | os.PathLike,
    capsule_id: str,
    *,
    out: Any = None,
) -> bool:
    """L3: two-tier detail view for a single capsule.

    Prints the top-level fields first, then the nested attestation and chain
    blocks.  Returns ``True`` when found, ``False`` when not.

    Args:
        path: Path to the JSONL ledger file, or a ``cll.ledger.store.LedgerStore`` directory.
        capsule_id: Full or prefix (≥8 chars) capsule_id to look up.
        out: File-like object for output (defaults to stdout).
    """
    import sys

    if out is None:
        out = sys.stdout

    # One read picks the record and its check result, so the line below always
    # describes the record shown. The ledger is checked only once the id is found.
    from ._record_class import checked, classify
    from ._record_class import read as read_positions

    entries, stored, keys = read_positions(path)
    found = classify(entries, stored, keys=keys)
    index = None
    for i, candidate in enumerate(found):
        rid = (candidate.record or {}).get("capsule_id")
        # A line may hold anything there; one with no string id is no match.
        if isinstance(rid, str) and rid.startswith(capsule_id):
            index = i
            break
    position = checked(found, keys=keys)[index] if index is not None else None
    cap = position.record if position is not None else None

    if cap is None:
        archived = [r for r in read_ledger_entries(path) if r.get("kind") == ARCHIVED_SEGMENT_KIND]
        if archived:
            print(
                f"capsule {capsule_id!r} not found in {_shown(path)} -- "
                f"{len(archived)} archived segment(s) not mounted, it may be among them "
                "(archived -- mount to view)",
                file=out,
            )
        else:
            print(f"capsule {capsule_id!r} not found in {_shown(path)}", file=out)
        return False

    cid = cap.get("capsule_id", "?")
    # A leaf position is known only while no archived segment comes before
    # the entry (its entries are not readable, so they cannot be counted).
    seq = None
    for i, r in enumerate(read_ledger_entries(path), start=1):
        if r.get("kind") == ARCHIVED_SEGMENT_KIND:
            break
        if r.get("capsule_id") == cid:
            seq = i
            break
    leaf_str = f"  #logged @ leaf {seq}" if seq is not None else ""
    print(f"\n── capsule {cid} ──{leaf_str}\n", file=out)
    _print_verification(position, out)

    # Tier 1: top-level identity fields
    _field(out, "format_version", cap.get("format_version"))
    _field(out, "operator", cap.get("operator"))
    _field(out, "developer", cap.get("developer"))
    action_id = cap.get("action_id", "")
    action_name = action_id.split("/")[0] if "/" in action_id else action_id
    _field(out, "action", action_name)
    _field(out, "action_id", action_id)
    _field(out, "ts", cap.get("ts"))

    # Tier 2: nested blocks
    _block(out, "disposition", cap.get("disposition"))
    _block(out, "effect", cap.get("effect"))
    _block(out, "chain", cap.get("chain"))

    ma = cap.get("model_attestation") or {}
    _field(out, "model_attestation.model_id", ma.get("model_id"))
    _field(out, "model_attestation.provider", ma.get("provider"))
    ca = ma.get("compute_attestation") or {}
    if ca:
        _block(out, "compute_attestation", ca)

    assurance = cap.get("assurance") or {}
    if assurance:
        _block(out, "assurance", assurance)

    print(file=out)
    return True


def _print_verification(position: Any, out: Any) -> None:
    """Say, before any field, whether the record shown fails verification or is
    held apart: a changed record must never read as a sound one."""
    from ._record_class import mark_of
    from .viewer import _failure

    if not position.ok:
        why = _failure(position.result)
        lead = f"{why}: " if why == "changed after sealing" else ""
        print(f"  \u2717 {lead}this record fails verification", file=out)
    if position.apart:
        print(f"  {mark_of(position.apart)}", file=out)
    if not position.ok or position.apart:
        print(file=out)


def _field(out: Any, label: str, value: Any) -> None:
    if value is None or value == "" or value == {}:
        return
    print(f"  {label:<32} {value}", file=out)


def _block(out: Any, label: str, block: Any) -> None:
    if not block:
        return
    print(f"  {label}:", file=out)
    if isinstance(block, dict):
        for k, v in block.items():
            if v is not None and v != "":
                print(f"    {k:<30} {v}", file=out)
    else:
        print(f"    {block}", file=out)
