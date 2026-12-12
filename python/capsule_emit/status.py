# SPDX-License-Identifier: Apache-2.0
"""``status`` — receipts sealed, witnessed and awaiting witness, the
checkpoint/stamp lag behind them, and (unless ``--offline``) a read-only
witness re-check. The default text view speaks in receipts; the checkpoint
detail is in ``--json`` and ``--verbose``.

Before this module there was no
``status`` verb and no separate ``fetch`` verb to fold into it -- this module
is the net-new implementation of both in one. ``status`` answers, from a
ledger alone: how many capsules are sealed (only records ``verify`` and
``ledger view`` hold as capsule; the rest are counted apart), how many checkpoints exist and
what ladder rung each is on (``self-attested``/``witnessed`` -- see
``capsule_emit.checkpoint.Grade``), and the two honest lag numbers the
the public API names: records awaiting the next checkpoint, and checkpoints
still awaiting a witness stamp.

**Reads never write** (the read-verb family's standing rule). Unless
``offline=True``, the only network call this makes is a GET of a
Transparency Service's public key (``capsule_emit.checkpoint
.verify_receipt_offline``) to re-check a witness receipt the ledger
*already* holds against the key that witness serves -- not an independent
check; the grade uses only keys the caller chose. It never registers a *new* stamp for a
self-attested checkpoint -- that is a write (it creates a TS log entry),
and ``push`` -- not ``status`` -- is the verb that writes checkpoints.

**The witness kill switch also gates this fetch.** ``--offline`` is
one way to skip the re-check; ``witness=False`` / ``CAPSULE_WITNESS=off`` is
the other, and it applies here even without ``--offline`` -- the kill switch
is meant to be a single, absolute "zero network egress" guarantee ("local-only"), and a `status` call that quietly re-opened a
network path around it would violate that. See ``docs/checkpoint.md``'s
"Kill switch scope" section.

**Witness outage: the lag stays honest even after a late stamp arrives.**
A checkpoint that was self-attested during an outage and later confirmed by
a durable retry (``capsule_emit.witness``'s backlog drain -- see that
module's docstring) is graded from its EFFECTIVE witness set
(``witness.checkpoint_witness_states`` -- original registration plus any
later backfill), not from the checkpoint's own, never-updated ``.witnesses``
list. Get this wrong in either direction and it lies: reading only the
original list would show "awaiting stamp" forever even after a real stamp
landed; crediting a backfill that never happened would show "witnessed"
during an outage that is still ongoing. ``witness_backlog`` below reports,
per currently-configured witness, how many checkpoints it specifically has
not yet confirmed -- the per-witness-cursor view (a planned follow-up):
one witness being down never hides that the others have already advanced.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

from ._locator import display as _shown


def _fetch_witness_identity(ts_url: str, *, timeout: float = 15.0) -> dict:
    """Best-effort GET of the witness's own ``/.well-known/did.json``, purely
    for display -- this is NEVER used as a trust anchor (verification uses
    only a caller-supplied key / ``trust_anchor``).

    Returns ``{"kid_tail": str | None, "operator": str}``. Any failure
    (witness offline, no did.json, malformed response) degrades to
    ``{"kid_tail": None, "operator": "unknown"}`` -- never raises, and never
    fabricates our own brand as the fallback when the operator is unknown.
    """
    import json
    import urllib.request
    from urllib.parse import urlsplit

    origin = ts_url.rstrip("/")
    url = f"{origin}/.well-known/did.json"
    try:
        if urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("not an http(s) witness URL")
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310
            doc = json.loads(resp.read().decode("utf-8"))
        kid_tail = None
        vm = doc.get("verificationMethod") or []
        if vm and isinstance(vm[0], dict):
            vm_id = vm[0].get("id", "")
            if "#" in vm_id:
                kid = vm_id.rsplit("#", 1)[1]
                kid_tail = f"…{kid[-8:]}" if kid else None
        operator = doc.get("operator") or "unknown"
        return {"kid_tail": kid_tail, "operator": operator}
    except Exception:  # noqa: BLE001 -- display-only, never fatal to status
        return {"kid_tail": None, "operator": "unknown"}


#: ``provenance_mode.mode`` groups. The AAC registry makes the block optional,
#: an absent block meaning ``contemporaneous``, and ``mode`` a closed
#: two-value enum; any other value or shape is counted apart, never folded in.
MODE_GROUPS = ("contemporaneous", "backfilled", "unrecognized")


def mode_group(record: dict) -> str:
    """The record's ``provenance_mode.mode`` group, one of :data:`MODE_GROUPS`."""
    if "provenance_mode" not in record:
        return "contemporaneous"
    block = record["provenance_mode"]
    mode = block.get("mode") if isinstance(block, dict) else None
    if mode in ("contemporaneous", "backfilled"):
        return mode
    return "unrecognized"


def _json_text(value: Any) -> str:
    """One line of compact JSON with sorted keys, as capsule-verify-records
    prints a value (which keeps a number's spelling): control characters,
    U+0085, U+2028 and U+2029 escaped, a lone surrogate replaced by U+FFFD
    as Go's decoder does, other characters as they are, so the text is one
    printable line. ``NaN`` and the infinities,
    which the ledger reader accepts, come out as those words."""
    import json

    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    # json.dumps already escapes C0 controls; these it leaves as they are.
    return "".join(
        f"\\u{ord(c):04x}" if c in "\x85\u2028\u2029" else "\ufffd" if "\ud800" <= c <= "\udfff" else c
        for c in text
    )


def provenance_label(record: dict) -> str:
    """The record's declared top-level ``provenance``, as one line of text.

    A declared string is JSON-quoted, so it never collides with ``not
    declared`` and a control character cannot break the line; any other
    declared value is its JSON text, marked as not a string.
    """
    if "provenance" not in record:
        return "not declared"
    value = record["provenance"]
    text = _json_text(value)
    return text if isinstance(value, str) else f"{text} (not a string)"


def provenance_counts(records: list[dict]) -> list[dict]:
    """``[{"provenance", "declared", "is_string", "count"}]``, one per
    declared value, sorted by label with the undeclared group last.

    ``provenance`` is the declared string; for a declared value that is not a
    string (``is_string`` false), its JSON text, so the output stays valid
    JSON whatever the ledger holds; ``null`` with ``declared`` false when the
    record declares none.
    """
    groups: dict[str, dict] = {}
    for r in records:
        label = provenance_label(r)
        if label not in groups:
            declared = "provenance" in r
            value = r.get("provenance")
            is_string = isinstance(value, str)
            groups[label] = {
                "provenance": value if is_string or not declared else _json_text(value),
                "declared": declared,
                "is_string": is_string,
                "count": 0,
            }
        groups[label]["count"] += 1
    return [groups[k] for k in sorted(groups, key=lambda k: (not groups[k]["declared"], k))]


def compute_status(
    path: str,
    *,
    offline: bool = False,
    ts_url: str | list[str] | None = None,
    trust_anchor: dict[str, bytes | str] | None = None,
    witness_directory: Any = None,
    keys: Iterable[bytes] = (),
) -> dict:
    """Read ``path`` (a JSONL ledger) and report its ladder position.

    Returns a plain, JSON-serializable dict -- see the module docstring for
    what each field means. ``offline=True`` skips the network re-check of
    the latest checkpoint's witness receipt(s); ``offline=False`` (default)
    performs it. ``ts_url`` resolves which witness(es) ``witness_backlog``
    is reported for, with the same precedence ``seal()``/``maybe_checkpoint``
    use: explicit ``ts_url``, else ``CAPSULE_WITNESS_URL`` (no default).

    The latest checkpoint grades ``witnessed`` only when a receipt verifies
    under a key the caller supplied: ``witness_directory`` (a parsed
    ``witnesses.json`` the caller chose) or ``trust_anchor`` (``ts_url ->
    public key``). No witness has a built-in key. ``grade_keys`` says which
    was used, or ``"none supplied"`` (then no receipt was checked).
    """
    from . import _record_class, witness
    from .checkpoint import core
    from .ledger import read_positioned_entries

    # One read: the classes, the checkpoints and the leaf positions below all
    # describe the same prefix of the ledger.
    entries, stored, keys = _record_class.read(path, read_positioned_entries, keys=keys)
    found = _record_class.classify(entries, stored, keys=keys)
    held_apart = Counter(p.apart for p in found if p.apart)
    # Only a record held as capsule is counted below: padding leaves and
    # bookkeeping entries are not records, and a record held apart is only
    # reported in ``held_apart``.
    held_as_capsule = {id(p.record) for p in found if p.apart is None}
    capsules = [e for e in entries if id(e) in held_as_capsule]
    states = witness.checkpoint_witness_states(path, entries=entries)

    last_state = states[-1] if states else None
    last_cp = last_state.checkpoint if last_state is not None else None
    covered_leaves = core.leaf_count(last_cp.mmr_size) if last_cp is not None else 0

    if last_cp is None:
        records_awaiting_checkpoint = len(capsules)
    else:
        # The capsules past the leaf count the latest checkpoint actually
        # covers. The slice is by leaf position, so stamp entries, witness
        # backfill entries and padding leaves still take their positions,
        # but only capsules are counted; a checkpoint's own stamp backlog is
        # reported separately below.
        records_awaiting_checkpoint = sum(1 for e in entries[covered_leaves:] if id(e) in held_as_capsule)

    # Effective grade -- original registration plus any later backfill --
    # not CheckpointRecord.grade() (original registration only). See the
    # module docstring's "Witness outage" section.
    # The receipts shown are those that verify under the witness directory
    # (the explicit one, else CAPSULE_WITNESS_DIRECTORY, as a SQL ledger's
    # are): a later receipt that does not verify hides no real one.
    if witness_directory is None:
        from .sql_ledger_witness import _trusted

        listing_directory = _trusted([])[0]
    else:
        listing_directory = witness_directory
    shown = {id(s): witness.verified_witnesses(s, listing_directory) for s in states}
    checkpoints_awaiting_stamp = sum(1 for s in states if not shown[id(s)])
    witnessing_enabled_now = witness.witness_enabled(None)

    configured_urls = witness.resolved_witness_urls(ts_url)
    witness_backlog = {
        url: sum(1 for s in states if url not in shown[id(s)]) for url in configured_urls
    }

    result: dict[str, Any] = {
        "path": _shown(path),
        "offline": offline,
        "capsule_count": len(capsules),
        # Positions in no count above or below, by the class they are held as.
        "held_apart": dict(sorted(held_apart.items())),
        # Each breakdown sums to capsule_count.
        "capsule_count_by_mode": {g: sum(1 for c in capsules if mode_group(c) == g) for g in MODE_GROUPS},
        "capsule_count_by_provenance": provenance_counts(capsules),
        "checkpoint_count": len(states),
        "records_awaiting_checkpoint": records_awaiting_checkpoint,
        "checkpoints_awaiting_stamp": checkpoints_awaiting_stamp,
        "witnessing_enabled_now": witnessing_enabled_now,
        "witnessing_mode_now": witness.witness_mode(None),
        "configured_witness_urls": configured_urls,
        "witness_backlog": witness_backlog,
        "latest_checkpoint": None,
    }

    if last_state is not None:
        witnesses_info = []
        # the kill switch (CAPSULE_WITNESS=off) skips this network
        # re-check even when --offline was NOT passed -- it is the one
        # switch that zeroes all egress, not just an alias for --offline.
        skip_network_recheck = offline or not witnessing_enabled_now
        for w in shown[id(last_state)].values():
            from urllib.parse import urlsplit

            host = urlsplit(w.ts_url).netloc or w.ts_url
            # Display identity defaults to "unknown"
            # operator / no key -- never our own brand -- until a live
            # did.json fetch (below) says otherwise.
            info: dict[str, Any] = {
                "ts_url": w.ts_url,
                "host": host,
                "is_stub": w.is_stub,
                "confirmed": None,
                "kid_tail": None,
                "operator": "unknown",
            }
            if w.is_stub:
                # Never re-checked over the network -- a stub stamp was never
                # registered with anything, so there is nothing to confirm.
                info["confirmed"] = False
            elif not skip_network_recheck:
                from .checkpoint import verify_receipt_offline

                ok, errors = verify_receipt_offline(w, ts_base_url=w.ts_url)
                info["confirmed"] = ok
                if not ok:
                    info["errors"] = errors
                info.update(_fetch_witness_identity(w.ts_url))
            witnesses_info.append(info)
        # Stub scream: the latest checkpoint's grade
        # already stays self-attested when its witnesses are stub-only (see
        # CheckpointRecord.grade()) -- this flag is what render_status uses
        # to make that loud instead of silently correct.
        stub_witness_only = bool(last_cp.witnesses) and all(w.is_stub for w in last_cp.witnesses)
        result["latest_checkpoint"] = {
            "mmr_size": last_cp.mmr_size,
            "leaf_count": covered_leaves,
            "grade": _grade(last_state, trust_anchor, witness_directory).value,
            "grade_keys": (
                "witness directory"
                if witness_directory is not None
                else "trust anchor"
                if trust_anchor
                else "none supplied"
            ),
            "stub_witness": stub_witness_only,
            "timestamp": last_cp.timestamp,
            "key_id": last_cp.key_id,
            "witnesses": witnesses_info,
        }

    return result


def _grade(state: Any, trust_anchor: dict | None, directory: Any) -> Any:
    """The latest checkpoint's grade under the caller's keys only."""
    from .checkpoint import Grade, StampVerdict
    from .witness import stamp_verdict

    if directory is not None:
        from .witness_bindings import verify_witnesses

        result = verify_witnesses(
            state.checkpoint,
            state.receipts,
            directory=directory,
            checkpoint_cose_hex=state.checkpoint_cose_hex,
        )
        return Grade.WITNESSED if result.counted else Grade.SELF_ATTESTED
    witnessed = any(
        not w.is_stub
        and stamp_verdict(state.checkpoint, w, ts_pubkey_pem=(trust_anchor or {}).get(w.ts_url))[0]
        is StampVerdict.WITNESSED
        for w in state.receipts
    )
    return Grade.WITNESSED if witnessed else Grade.SELF_ATTESTED


def render_status(status: dict, *, out: Any = None, verbose: bool = False) -> None:
    """Human-readable rendering of :func:`compute_status`'s result.

    The default view speaks in receipts: how many are sealed, how many a
    checked witness receipt covers, and how many still await a witness.
    Checkpoint and stamp plumbing (checkpoint count, the latest checkpoint's
    grade and coverage, both lag numbers, the per-witness backlog) prints only
    with ``verbose=True``; ``--json`` carries all of it unchanged.
    """
    import sys

    from ._record_class import apart_line

    if out is None:
        out = sys.stdout

    cp = status["latest_checkpoint"]
    sealed = status["capsule_count"]
    # A checkpoint covers every receipt before it, so a witnessed latest
    # checkpoint witnesses all the receipts it covers. Only the latest
    # checkpoint is graded, so with it unwitnessed none is shown as confirmed.
    witnessed = (
        sealed - status["records_awaiting_checkpoint"]
        if cp is not None and cp["grade"] == "witnessed"
        else 0
    )

    print(f"\ncapsule-emit status: {status['path']}\n", file=out)
    print(f"  {'receipts sealed':<30}{sealed}", file=out)
    _render_breakdown(status, out)
    held_line = apart_line(status.get("held_apart", {}))
    if held_line:
        print(f"  {held_line}", file=out)
    print(f"  {'witnessed':<30}{witnessed if witnessed else 'none confirmed'}", file=out)
    if cp is not None and cp.get("grade_keys") == "none supplied" and cp["witnesses"]:
        print(
            f"  {'':<30}(witness signatures not checked: no witness keys supplied; "
            "pass --witness-directory)",
            file=out,
        )
    if cp is not None and cp.get("stub_witness"):
        print(
            f"  {'':<30}⚠ STUB WITNESS — proves nothing beyond self-attested",
            file=out,
        )
    print(f"  {'awaiting witness':<30}{sealed - witnessed}", file=out)
    mode = status.get("witnessing_mode_now", "on" if status["witnessing_enabled_now"] else "off")
    mode_display = "STUB (proves nothing beyond self-attested)" if mode == "stub" else mode
    print(f"  {'witnessing (this process)':<30}{mode_display}", file=out)

    if cp is not None and cp["witnesses"]:
        print("\n  witnesses:", file=out)
        for w in cp["witnesses"]:
            if w.get("is_stub"):
                state = "STUB — not a real Transparency Service"
            elif not status["witnessing_enabled_now"]:
                state = "not re-checked (witness disabled)"
            elif status["offline"]:
                state = "not re-checked (--offline)"
            elif w["confirmed"] and cp["grade"] != "witnessed":
                # The re-check fetched the key from the witness itself, so it
                # confirms nothing unless the caller's keys graded it witnessed.
                state = "valid under its own key only"
            elif w["confirmed"]:
                state = "confirmed"
            else:
                detail = f" ({w['errors'][0]})" if w.get("errors") else ""
                state = f"NOT confirmed{detail}"
            # Identify the witness by the host it is
            # actually served from + its self-declared operator (from its own
            # did.json) -- never a hard-coded brand name.
            label = f"witness: {w.get('host', w['ts_url'])}"
            if w.get("kid_tail"):
                label += f" · key {w['kid_tail']}"
            label += f" · operated by: {w.get('operator', 'unknown')}"
            # At least one space, so a long label never runs into its state.
            print(f"    {label:<51} {state}", file=out)

    if verbose:
        _render_checkpoint_detail(status, out)

    print(file=out)


def _render_breakdown(status: dict, out: Any) -> None:
    """The sealed receipts split by provenance mode, then by the provenance
    each record declares. Absent from a result built before these fields."""
    by_mode = status.get("capsule_count_by_mode")
    if by_mode is None:
        return
    # Each heading's lines sum to "receipts sealed"; the headings keep the two
    # splits from reading as one list.
    print("    by provenance mode", file=out)
    for group in MODE_GROUPS:
        if group != "unrecognized" or by_mode.get(group):
            label = "unrecognized mode" if group == "unrecognized" else group
            print(f"      {label:<25} {by_mode.get(group, 0)}", file=out)
    print("    by declared provenance", file=out)
    for entry in status.get("capsule_count_by_provenance", []):
        if not entry["declared"]:
            label = "not declared"
        elif entry.get("is_string", True):
            label = _json_text(entry["provenance"])
        else:
            label = f"{entry['provenance']} (not a string)"
        # At least one space, so a long declared value never runs into its count.
        print(f"      {label:<25} {entry['count']}", file=out)


def _render_checkpoint_detail(status: dict, out: Any) -> None:
    """The checkpoint and stamp plumbing behind the default view."""
    cp = status["latest_checkpoint"]
    print("\n  checkpoint detail:", file=out)
    print(f"    {'checkpoints':<30}{status['checkpoint_count']}", file=out)
    if cp is None:
        print(f"    {'latest checkpoint':<30}none yet", file=out)
    else:
        print(f"    {'latest checkpoint grade':<30}{cp['grade']}", file=out)
        print(
            f"    {'latest checkpoint covers':<30}{cp['leaf_count']} leaf(ves) "
            f"(mmr_size={cp['mmr_size']}, at {cp['timestamp']})",
            file=out,
        )
    print(f"    {'records awaiting checkpoint':<30}{status['records_awaiting_checkpoint']}", file=out)
    print(f"    {'checkpoints awaiting stamp':<30}{status['checkpoints_awaiting_stamp']}", file=out)

    # Only printed when at least one configured witness genuinely has a
    # backlog -- idle-silence precedent (checkpoint.md's age-cadence leg):
    # a healthy log with nothing pending stays quiet rather than printing a
    # reassuring "0" for every witness on every call.
    backlog = {url: n for url, n in status["witness_backlog"].items() if n > 0}
    if backlog:
        print("\n    witness backlog (checkpoints awaiting THIS witness):", file=out)
        for url, count in backlog.items():
            print(f"      {url:<40}{count}", file=out)
