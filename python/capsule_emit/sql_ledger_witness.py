# SPDX-License-Identifier: Apache-2.0
"""Checkpoints and witness delivery on a SQL ledger (``docs/ledger.md``).

The stamp and backfill entries are the only delivery state. A receipt counts
only when it verifies under a key in the caller's witness directory
(``CAPSULE_WITNESS_DIRECTORY``, a ``witnesses.json``), so a witness without one
is sent nothing: nothing it returned could be told from a fabricated backfill.
"""
from __future__ import annotations

import json
import os
import time
import warnings
from typing import Any

from cll.checkpoint import MemoryNodeStore, root_from_peaks

from . import witness as _witness
from . import witness_bindings as _bindings
from .keys import signer_public_keys
from .sql_ledger import ContendedError, SqlLedger, _Nodes

__all__ = ["DIRECTORY_ENV", "REQUIRE_DEADLINE_SECONDS", "precheck", "publish", "require_receipt"]

DIRECTORY_ENV = "CAPSULE_WITNESS_DIRECTORY"
#: Everything ``require_witness=True`` does after the append fits in this.
REQUIRE_DEADLINE_SECONDS = 30.0
_REQUEST_TIMEOUT = 30.0


def _keyed(directory: Any, urls: list[str]) -> list[str]:
    """Those of ``urls`` the witness ``directory`` has a key for."""
    from .witness_directory import row_for, row_public_keys_pem

    keyed = []
    for url in urls:
        row = row_for(directory, url)
        if row is not None and row_public_keys_pem(row):
            keyed.append(url)
    return keyed


def _trusted(urls: list[str]) -> tuple[Any, list[str]]:
    """The caller's witness directory and those of ``urls`` it has a key for."""
    path = os.environ.get(DIRECTORY_ENV)
    if not path:
        return None, []
    try:
        with open(path, encoding="utf-8") as handle:
            directory = json.load(handle)
        trusted = _keyed(directory, urls)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        warnings.warn(
            f"capsule-emit: {DIRECTORY_ENV} does not read as a witness directory: {type(exc).__name__}",
            RuntimeWarning,
            stacklevel=1,
        )
        return None, []
    return directory, trusted


def precheck(witness: bool | None, ts_url: str | list[str] | None) -> None:
    """Refuses a ``require_witness=True`` that no receipt could satisfy,
    before anything is signed or written."""
    if _witness.witness_mode(witness) != "on":
        reason = "witnessing is off or stubbed"
    elif not _witness.resolved_witness_urls(ts_url):
        reason = "no witness is configured"
    elif not _trusted(_witness.resolved_witness_urls(ts_url))[1]:
        reason = f"no configured witness has a key in {DIRECTORY_ENV}"
    else:
        return
    raise _witness.WitnessUnsupportedError(f"require_witness=True on a SQL ledger, but {reason}")


def _verified_for(checkpoint: Any, cose_hex: str | None, record: Any, directory: Any) -> bool:
    return bool(
        _bindings.verify_witnesses(checkpoint, [record], directory=directory, checkpoint_cose_hex=cose_hex).counted
    )


def _verified(state: Any, record: Any, directory: Any) -> bool:
    return _verified_for(state.checkpoint, state.checkpoint_cose_hex, record, directory)


def _states(locator: str, ledger: SqlLedger) -> list:
    """The checkpoint stamps of the ledger, read with the keys the open ledger
    holds (the signer's included), so a stamp under a key file the ledger's
    default path does not name is not skipped."""
    from .sql_ledger_read import read_classified

    entries = [entry for entry, _ in read_classified(locator, keys=ledger.keys)[0]]
    return _witness.checkpoint_witness_states(locator, entries=entries)


def _chain(ledger: SqlLedger, locator: str) -> list:
    """The stamps of the ledger's current chain: its public ``log_id``, the
    committed checkpoint's key, and a root the log's own entries give. A stamp
    someone appended for anything else is never sent."""
    from .checkpoint_keys import verify_statement

    committed = ledger.checkpoint_state()
    if committed.checkpoint is None:
        return []
    key_id = verify_statement(committed.checkpoint.bytes, ledger.keys).decoded.key_id
    nodes = MemoryNodeStore()
    nodes.append_nodes(list(committed.nodes))
    mmr = _Nodes(nodes)

    def ours(checkpoint: Any) -> bool:
        if (checkpoint.log_id, checkpoint.key_id) != (ledger.checkpoint_log_id, key_id):
            return False
        try:
            return root_from_peaks(mmr.peak_hashes_at(checkpoint.mmr_size)).hex() == checkpoint.root
        except Exception:  # not a size this log has had
            return False

    return [s for s in _states(locator, ledger) if ours(s.checkpoint)]


def _deliver(
    ledger: SqlLedger,
    locator: str,
    urls: list[str],
    directory: Any,
    sign: Any,
    deadline: float | None = None,
    stopped: set | None = None,
    inserted: dict | None = None,
) -> bool:
    """Sends each witness the checkpoints it has no verified receipt for, in
    checkpoint order, and appends what it returns as backfills. A witness that
    refuses or fails is added to ``stopped`` and not asked again. True when a
    witness was ahead of a checkpoint whose receipt the ledger does not hold."""
    from .sql_ledger_write import record_for

    states = _chain(ledger, locator)
    ahead = False
    stopped = set() if stopped is None else stopped
    for url in urls:
        if url in stopped:
            continue
        for state in states:
            if state.checkpoint_cose_hex is None or any(
                r.ts_url == url and _verified(state, r, directory) for r in state.receipts
            ):
                continue
            timeout = _REQUEST_TIMEOUT
            if deadline is not None:
                timeout = min(timeout, deadline - time.monotonic())
                if timeout <= 0:
                    return ahead
            try:
                record = _witness._register_with(
                    bytes.fromhex(state.checkpoint_cose_hex),
                    url,
                    state.checkpoint,
                    sign=sign,
                    keys=ledger.keys,
                    timeout=timeout,
                    deadline=deadline,
                )
            except Exception as exc:  # noqa: BLE001 -- this witness waits for the next drain
                last = getattr(exc, "last_accepted_mmr_size", None)
                if (
                    last is not None
                    and last >= state.checkpoint.mmr_size
                    and any(
                        s.checkpoint.mmr_size == last and s.checkpoint.root == exc.last_accepted_root
                        for s in states
                    )
                ):
                    ahead = True
                    continue
                _warn(url, state, str(exc))
                stopped.add(url)
                break
            verified = _verified(state, record, directory)
            if verified:
                try:
                    added = ledger.append(record_for(_witness._backfill_entry(state.checkpoint, record))).inserted
                except Exception as exc:  # noqa: BLE001
                    # A database's message can name the ledger's URL.
                    _warn(url, state, f"its receipt was not stored: {type(exc).__name__}")
                    stopped.add(url)
                    break
                if inserted is not None:
                    inserted[url] = inserted.get(url, 0) + added
            if not verified:
                _warn(url, state, "its receipt does not verify under the directory's key")
                stopped.add(url)
                break
    return ahead


def _warn(url: str, state: Any, why: str) -> None:
    warnings.warn(
        f"capsule-emit: witness registration for checkpoint mmr_size={state.checkpoint.mmr_size} "
        f"to {url} did not complete: {why}",
        RuntimeWarning,
        stacklevel=1,
    )


def publish(
    locator: str,
    signer: Any,
    urls: list[str],
    *,
    force: bool = False,
    cadence_entries: int | None = None,
    cadence_seconds: float | None = None,
    drain: bool = False,
) -> Any:
    """Publishes a checkpoint when one is due (with ``force``, whenever an
    entry is uncovered), then drains the witnesses: after a publication, or
    with ``force`` or ``drain``. Returns the checkpoint published, or ``None``. ``urls``
    is empty in stub mode."""
    from .sql_ledger_read import open_for_read

    directory, trusted = _trusted(urls)
    for url in urls:
        if url not in trusted:
            warnings.warn(
                f"capsule-emit: nothing is sent to witness {url}: set {DIRECTORY_ENV} to a "
                "witnesses.json holding its key, so its receipts can be verified",
                RuntimeWarning,
                stacklevel=1,
            )
    with open_for_read(locator, keys=signer_public_keys(signer)) as ledger:
        checkpoint = ledger.publish_checkpoint(
            signer, force=force, cadence_entries=cadence_entries, cadence_seconds=cadence_seconds
        )
        if trusted and (checkpoint is not None or force or drain):
            _deliver(ledger, locator, trusted, directory, signer.sign)
            if checkpoint is not None:
                digest = checkpoint.entry_digest()
                for state in _states(locator, ledger):
                    if state.entry_digest == digest:
                        checkpoint.witnesses.extend(
                            r for r in state.receipts if r.ts_url in trusted and _verified(state, r, directory)
                        )
        return checkpoint


def retry(locator: str, urls: list[str], sign: Any, keys: tuple = ()) -> dict[str, int]:
    """``retry_pending_witness_stamps`` on a SQL ledger: the backfills
    appended per URL."""
    from .sql_ledger_read import open_for_read

    directory, trusted = _trusted(urls)
    if sign is None:
        trusted = [u for u in trusted if _bindings.binding_of(u) != _bindings.BINDING_REKOR]

    appended = dict.fromkeys(urls, 0)
    with open_for_read(locator, keys=(*signer_public_keys(sign), *keys)) as ledger:
        _deliver(ledger, locator, trusted, directory, sign, inserted=appended)
    return appended


def require_receipt(locator: str, signer: Any, ts_url: str | list[str] | None, seq: int | None) -> Any:
    """Publishes at once, delivers, and returns a checkpoint covering position
    ``seq`` that a configured witness's receipt verifies for. Raises
    ``WitnessRequiredError`` otherwise, within one deadline."""
    from cll.checkpoint import leaf_count

    from .sql_ledger_read import open_for_read

    deadline = time.monotonic() + REQUIRE_DEADLINE_SECONDS
    directory, urls = _trusted(_witness.resolved_witness_urls(ts_url))
    failure = "no configured witness returned a receipt that verifies"
    stopped: set = set()
    with open_for_read(locator, keys=signer_public_keys(signer)) as ledger:
        seq = ledger.count() if seq is None else seq
        while True:
            ahead = False
            try:
                ledger.publish_checkpoint(signer, force=True, deadline=deadline)
                ahead = _deliver(ledger, locator, urls, directory, signer.sign, deadline, stopped)
            except ContendedError:
                ahead, failure = True, "other writers kept the checkpoint from being committed"
            for state in _chain(ledger, locator):
                if leaf_count(state.checkpoint.mmr_size) < seq:
                    continue
                receipts = [r for r in state.receipts if r.ts_url in urls and _verified(state, r, directory)]
                if receipts:
                    state.checkpoint.witnesses[:] = receipts
                    return state.checkpoint
            # Only another writer can still be bringing the receipt.
            if not ahead or deadline - time.monotonic() <= 0.2:
                raise _witness.WitnessRequiredError(f"require_witness=True but {failure}")
            time.sleep(0.2)
