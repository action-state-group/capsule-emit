# SPDX-License-Identifier: Apache-2.0
"""capsule-emit CLI.

Four rendering levels for the ledger:

    capsule-emit ledger view <path>              — L1: one-line-per-capsule table
    capsule-emit ledger view <path> --chains     — L2: chain tree grouped by parent
    capsule-emit ledger show <path> <capsule_id> — L3: full single-capsule detail
    capsule-emit ledger view <path> --json       — L4: raw JSON array

    capsule-emit verify --store <path>           — verify all capsules in a ledger

    capsule-emit status <path> [--offline] [--verbose]
                                                 — receipts sealed, witnessed
                                                    and awaiting witness;
                                                    --verbose adds which
                                                    checkpoint covers what and
                                                    the stamp lag; read-only
                                                    witness re-check unless
                                                    --offline

    capsule-emit permalink --bundle FILE         — build a demo verify-surface
    capsule-emit permalink <capsule.json ...>      permalink: a bundle file
                                                    linked as it is, or capsule
                                                    files as a bundle with no
                                                    log proof (fields disclosed
                                                    via --reveal FIELD=payload.json
                                                    for one capsule / --reveal
                                                    SELECTOR:FIELD=payload.json
                                                    per item)

    capsule-emit evidence --ledger <path>        — build a Verification-stage
      [--bundle FILE]                              comment (markdown) from a
                                                    ledger; fail-closed. Its
                                                    viewer link carries FILE's
                                                    bundle, else one with no
                                                    log proof

    capsule-emit disclose <path> <id|range>      — bundle plus selected
      (--audience NAME | --policy FILE --recipient ID)  payload content, a
      [--payloads all|selected]
      [--reveal SELECTOR:FIELD=payload.json ...]    completeness statement,
      [--suppress FIELD ...]                        and its own sealed
                                                      disclosure record —
                                                      the conscious sibling
                                                      of bundle; a
                                                      deliberate, recorded
                                                      act (never a default)

    capsule-emit bundle <ledger> -o FILE         — an Evidence Bundle for a
      (--exchange ID | --peer NODE |               third party, built by
       --since/--until TIME | --record ID |        agent-action-capsule's
       --all) [--interval-from SEQ]                producer from a ledger.jsonl
      [--closure-depth N] [--signing-key KEY.pem]  or a mesh ledger directory:
                                                    the records in scope, proven
                                                    under the signed checkpoint;
                                                    the whole log only with --all

Exit codes: 0 = ok, 1 = error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import stat
import sys
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ._locator import display as _shown


def _cmd_ledger_view(args: argparse.Namespace) -> int:
    from ._record_class import listed, view_json
    from .ledger import view_chains as _view_chains
    from .viewer import render_table

    if args.chains and not args.as_json:
        _view_chains(args.path)
        return 0

    found = listed(args.path)
    if args.as_json:
        print(json.dumps(view_json(found), indent=2, default=str))
        return 0

    render_table([], path=_shown(args.path), found=found)
    return 0


def _cmd_ledger_show(args: argparse.Namespace) -> int:
    from .ledger import show as _show

    found = _show(args.path, args.capsule_id)
    return 0 if found else 1


def _cmd_task_request(args: argparse.Namespace) -> int:
    from .task_request import TaskRequestError, task_seal_request

    try:
        with open(args.messages, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data = data.get("messages")
        if not isinstance(data, list):
            raise TaskRequestError("--messages must be a JSON list of messages or an object with a messages list")
        request = task_seal_request(
            data,
            suite=args.suite,
            domain=args.domain,
            task_id=args.task_id,
            trial=args.trial,
            operator=args.operator,
            developer=args.developer,
            full_text=args.full_text,
            timestamp=args.timestamp,
        )
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(request, fh, sort_keys=True)
            fh.write("\n")
    except (TaskRequestError, OSError, ValueError) as exc:
        print(f"task-request: {exc}", file=sys.stderr)
        return 1
    mode = request["payload"]["agent_interaction"]["mode"]
    print(f"wrote {args.out} ({len(request['payload']['agent_interaction']['messages'])} messages, mode {mode})")
    return 0


def _cmd_ledger_append_result(args: argparse.Namespace) -> int:
    from .keys import load_all_public_keys
    from .result import ResultRefused, append_result_file

    try:
        keys = list(load_all_public_keys(args.public_key_files))
        done = append_result_file(args.record, args.ledger, keys=keys)
    except (ResultRefused, OSError, ValueError) as exc:
        print(f"ledger append-result: {exc}", file=sys.stderr)
        return 1
    verb = "appended" if done.appended else "already in the ledger:"
    print(f"{verb} Result {done.capsule_id} at position {done.seq}")
    return 0


def _cmd_ledger_import(args: argparse.Namespace) -> int:
    from .ledger_migrate import ImportRefused, import_ledger

    try:
        report = import_ledger(args.source, args.store)
    except ImportRefused as exc:
        print(f"ledger import: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"ledger import: {exc}", file=sys.stderr)
        return 1
    from .ledger_migrate import format_lines as _lines

    total = sum(report.imported.values())
    kinds = ", ".join(f"{n} {kind}" for kind, n in sorted(report.imported.items()))
    print(f"imported {total} line(s) from {report.source} into {report.store}" + (f" ({kinds})" if kinds else ""))
    if report.skipped_unparseable:
        print(
            f"skipped line(s) {_lines(report.skipped_unparseable)}: not JSON "
            "(fragments a crashed write left; they were never entries)"
        )
    if report.replaced_utf8:
        print(
            f"line(s) {_lines(report.replaced_utf8)}: held bytes that are not UTF-8, stored as U+FFFD, as the flat "
            "reader reads them; the capsule_id is unchanged, the replaced text is not the original"
        )
    if report.reserialized:
        print(f"line(s) {_lines(report.reserialized)}: stored in compact JSON form; the capsule_id is unchanged")
    if report.key_copied:
        print(f"copied the producer key to {report.key_copied}")
    if report.key_differs:
        note = (
            f"note: {report.store_key} was already there and is not the old ledger's key, so records sealed "
            "to the store with it carry a different producer identity"
        )
        if report.key_source not in ("default", "new"):
            note += f" (while {report.key_source} is set, seal() signs with that key instead)"
        print(note)
    if report.key_source == "default":
        print(f"seal() to this store signs with {report.key_in_use}")
    elif report.key_source:
        if report.key_source != "new":
            print(f"seal() signs with {report.key_in_use}, the key {report.key_source} names")
        else:
            print("no producer key was found for the old ledger; the first seal() to this store creates a new one")
    print(
        "The old checkpoints' roots match the store's prefix. Witnessing starts a new log for the store "
        f"(its log id is its path); the old file's witness receipts still verify against {report.source}, "
        "which is unchanged and stays readable."
    )
    return 0


def _cmd_ledger_export(args: argparse.Namespace) -> int:
    from .ledger_migrate import export_ledger, export_to_file

    try:
        if args.out:
            report = export_to_file(args.store, args.out, raw=args.raw)
        else:
            report = export_ledger(args.store, sys.stdout.buffer, raw=args.raw)
            sys.stdout.flush()
    except OSError as exc:
        print(f"ledger export: {exc}", file=sys.stderr)
        return 1
    note = f"exported {report.lines} line(s)"
    if report.skipped_repeats:
        note += f"; skipped {report.skipped_repeats} later line(s) repeating a capsule_id (not entries)"
    print(note + ". A reading copy, not a ledger to seal into: checkpoints are the stamp lines it holds; originals are not included.", file=sys.stderr)
    return 0


class _StoreOnce(argparse.Action):
    """Store a value once: naming the option twice is a usage error, so the last of two
    recipients (or policy files) never silently wins."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} may be given only once")
        setattr(namespace, self.dest, values)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="capsule-emit",
        description="capsule-emit — emit + ledger CLI for Agent Action Capsules.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ledger = sub.add_parser("ledger", help="ledger operations")
    ledger_sub = ledger.add_subparsers(dest="ledger_cmd", required=True)

    # ledger view
    view = ledger_sub.add_parser("view", help="display the ledger (L1 table or L2 chain tree)")
    view.add_argument("path", help="path to a JSONL ledger file or a ledger store directory")
    view.add_argument(
        "--chains",
        action="store_true",
        help="L2: chain-tree view — groups capsules by parent (approved→executed→confirmed)",
    )
    view.add_argument("--json", dest="as_json", action="store_true", help="L4: raw JSON output")

    # ledger show
    show = ledger_sub.add_parser("show", help="L3: full detail for one capsule")
    show.add_argument("path", help="path to a JSONL ledger file or a ledger store directory")
    show.add_argument("capsule_id", help="full or prefix (≥8 chars) capsule_id")

    # ledger import
    imp = ledger_sub.add_parser(
        "import", help="copy a flat ledger.jsonl into a new ledger store directory (one shot; the source is unchanged)"
    )
    imp.add_argument("source", help="path to the flat JSONL ledger")
    imp.add_argument("store", help="the new ledger store directory (a new name without a '.', or an empty directory)")

    # ledger export
    exp = ledger_sub.add_parser("export", help="write a ledger's lines as plain JSON lines")
    form = exp.add_mutually_exclusive_group(required=True)
    form.add_argument("--jsonl", action="store_true", help="JSON lines; a SQL ledger record that is not one JSON line is refused")
    form.add_argument("--raw", action="store_true", help="each record's bytes as stored (a SQL ledger)")
    exp.add_argument("store", help="a ledger store directory, a SQL ledger directory or its database URL")
    exp.add_argument("-o", "--out", help="write to this file instead of stdout")

    # ledger append-result
    app = ledger_sub.add_parser(
        "append-result",
        help="append a sealed Evidence Result capsule (capsulectl result build --capsule-out) to a ledger store",
    )
    app.add_argument("record", help="the sealed Result's artifact record file")
    app.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed to check an ML-DSA signature; repeat for several. "
        "It only resolves the signature; the ledger's own trust settings still apply",
    )
    app.add_argument(
        "--ledger",
        help="the ledger store directory (default: as seal() resolves it); the records the Result cites must be in it",
    )

    # task-request
    tr = sub.add_parser(
        "task-request",
        help="build a capsule-seal-request/v1 for one agent task's conversation (publish it with capsulectl)",
    )
    tr.add_argument("--messages", required=True, help="JSON file: a list of messages, or an object with a messages list")
    tr.add_argument("--suite", required=True, help="the case's benchmark name, e.g. my-agent-evals")
    tr.add_argument("--domain", required=True, help="the case's domain, e.g. the agent's name")
    tr.add_argument("--task-id", required=True, help="the task's id")
    tr.add_argument("--trial", type=int, default=0, help="which run of the task (default 0)")
    tr.add_argument("--operator", required=True, help="the accountable tenant")
    tr.add_argument("--developer", required=True, help="the agent identity and version")
    tr.add_argument(
        "--full-text",
        action="store_true",
        help="seal message text, tool names, arguments and results (default: structure only)",
    )
    tr.add_argument("--timestamp", help="RFC 3339 time of the task (default: now)")
    tr.add_argument("-o", "--out", required=True, help="the request file to write")

    # verify
    verify_p = sub.add_parser("verify", help="verify capsules")
    verify_src = verify_p.add_mutually_exclusive_group(required=True)
    verify_src.add_argument(
        "--store",
        dest="store_path",
        metavar="PATH",
        help="ledger to verify: each record, then the ledger against the signed checkpoints it holds. "
        "Exit 1 when a record fails or the ledger contradicts a checkpoint; a ledger with no checkpoint "
        "reads INCOMPLETE and exits 0",
    )
    verify_src.add_argument(
        "--bundle",
        dest="bundle_path",
        metavar="FILE.json",
        help="evidence file (evidence-bundle/v2) to verify offline: records, signatures, "
        "citation closure, the signed checkpoint, log coverage and per-record inclusion. "
        "Exit 0 VALID, 2 INCOMPLETE (nothing failed, something not shown), 1 INVALID. "
        "Also takes a disclosure file (disclose --out): exit 0 VALID or 1 INVALID; "
        "--require-signature and --witness-directory do not apply to one",
    )
    verify_p.add_argument(
        "--json", dest="as_json", action="store_true", help="with --bundle: the full result as JSON"
    )
    verify_p.add_argument(
        "--witness-directory",
        metavar="WITNESSES.json",
        default=None,
        help="with --bundle: the witnesses (and keys) whose receipts to check "
        "(default: none, so no receipt is checked)",
    )
    verify_p.add_argument(
        "--require-signature",
        action="store_true",
        help="treat a record with no producer signature (producer_signature_unclaimed) as INVALID instead of "
        "a non-gating warning, for ledgers whose producer always signs",
    )
    verify_p.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed to check an ML-DSA signature; repeat for "
        "several. verify checks signatures, not whether a key is trusted",
    )

    # status
    status_p = sub.add_parser(
        "status",
        help="receipts sealed, witnessed and awaiting witness (--verbose adds the "
        "checkpoint and stamp detail) -- contacts the witness read-only to "
        "re-check its existing signatures unless --offline",
    )
    status_p.add_argument("path", help="path to a JSONL ledger file")
    status_p.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed to check an ML-DSA signature of a record signed under "
        "a key file the ledger does not name; repeat for several. It only resolves the signature",
    )
    status_p.add_argument(
        "--offline",
        action="store_true",
        help="skip the read-only witness re-check; report only what the ledger already holds",
    )
    status_p.add_argument(
        "--witness-directory",
        metavar="WITNESSES.json",
        default=None,
        help="the witnesses (and keys) whose receipts to check for the grade "
        "(default: none, so no receipt is checked)",
    )
    status_p.add_argument(
        "--witness-url",
        dest="witness_url",
        action="append",
        metavar="URL",
        help="witness endpoint(s) to report backlog for (repeatable); defaults to "
        "CAPSULE_WITNESS_URL (no built-in default)",
    )
    status_p.add_argument("--json", dest="as_json", action="store_true", help="raw JSON output")
    status_p.add_argument(
        "--verbose",
        action="store_true",
        help="also show the checkpoint detail: checkpoint count, the latest checkpoint's "
        "grade and coverage, records awaiting checkpoint, checkpoints awaiting stamp, "
        "and the per-witness backlog",
    )

    # permalink
    from .permalink import MAX_INLINE_URL_BYTES

    permalink_p = sub.add_parser(
        "permalink",
        help="build a demo verify-surface permalink for an Evidence Bundle: a bundle file as it "
        "is (--bundle), or capsule files as an unproven bundle (disclosed fields via --reveal)",
        description="Build a verify-surface permalink whose fragment carries an Evidence Bundle "
        "(evidence-bundle/v2). --bundle FILE links that file's bundle unchanged, for example one "
        "`capsule-emit bundle` wrote with its log proof. Capsule files instead become a bundle with "
        "no log proof (agent-action-capsule's build_unproven_bundle), the last file as its root.",
    )
    permalink_p.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed by --check to verify an ML-DSA signature; repeat for "
        "several. It only resolves the signature",
    )
    permalink_p.add_argument(
        "capsule_files",
        nargs="*",
        metavar="CAPSULE.json",
        help="one or more capsule JSON files, in chain order; the last is the bundle's root "
        "(mutually exclusive with --bundle)",
    )
    permalink_p.add_argument(
        "--bundle",
        dest="bundle_file",
        metavar="FILE",
        default=None,
        help="link the Evidence Bundle in FILE as it is (mutually exclusive with capsule files, "
        "--reveal and --bundle-out)",
    )
    permalink_p.add_argument(
        "--base-url",
        required=True,
        help="verify-surface base URL (required; no default), for example "
        "https://verify.agentactioncapsule.org",
    )
    permalink_p.add_argument(
        "--check",
        action="store_true",
        help="verify first (no network) and refuse to emit a URL on a failure: every capsule "
        "file with verify(), or the --bundle file with agent-action-capsule's strict bundle verifier",
    )
    permalink_p.add_argument(
        "--reveal",
        action="append",
        metavar="FIELD=payload.json",
        default=None,
        help="disclose a field (agent_input or agent_output) by reading its exact "
        "payload from a JSON file, e.g. --reveal agent_input=input.json for a "
        "single capsule file. With more than one capsule file, prefix a selector: --reveal "
        "SELECTOR:FIELD=payload.json, where SELECTOR is a 1-based record number "
        "(as shown in the chain summary) or an >=8-char capsule_id prefix; repeat "
        "--reveal per field/item to disclose more than one. Goes in the Bundle's "
        "disclosures overlay; items with no --reveal stay withheld.",
    )
    permalink_p.add_argument(
        "--bundle-out",
        metavar="PATH",
        default=None,
        help="with capsule files: also write the exact Evidence Bundle the link carries (JCS JSON) "
        "to PATH, for hosting it behind a pointer permalink",
    )
    permalink_p.add_argument(
        "--bundle-location",
        action="append",
        metavar="URL",
        default=None,
        help="where the hosted bundle can be fetched (repeatable). Used only when the "
        f"inline permalink would exceed {MAX_INLINE_URL_BYTES // (1024 * 1024)} MiB: "
        "the fragment then carries a digest-checked pointer instead of the bundle. "
        "Without it an oversize permalink is refused.",
    )

    # bundle
    bundle_p = sub.add_parser(
        "bundle",
        help="write an Evidence Bundle (evidence-bundle/v2) of a ledger's records, proven against "
        "its signed checkpoint, for a third party: one exchange, one peer, one time window, one "
        "record, or --all",
        description="Write an Evidence Bundle (evidence-bundle/v2) built by agent-action-capsule's "
        "producer from a ledger.jsonl file or a mesh ledger directory. A scoped bundle carries "
        "exactly the records in scope, each with an inclusion proof under the signed checkpoint "
        "(no range proof unless --interval-from, no cited records unless --closure-depth); "
        "--all proves the whole log, seq 1 to the checkpoint tip. A record the checkpoint does "
        "not cover yet, or a range over a leaf that is not a record, is refused by name.",
    )
    bundle_p.add_argument(
        "ledger",
        metavar="LEDGER",
        help="a ledger.jsonl file, a ledger store or SQL ledger directory, a SQL ledger URL, or a mesh ledger directory",
    )
    bundle_p.add_argument("--exchange", metavar="ID", default=None, help="the records of one exchange")
    bundle_p.add_argument("--peer", metavar="NODE", default=None, help="the records naming one peer node")
    bundle_p.add_argument("--since", metavar="TIME", default=None, help="records at or after TIME (ISO 8601)")
    bundle_p.add_argument("--until", metavar="TIME", default=None, help="records at or before TIME (ISO 8601)")
    bundle_p.add_argument("--record", metavar="CAPSULE_ID", default=None, help="one record")
    bundle_p.add_argument(
        "--all",
        action="store_true",
        help="every record of the log up to its checkpoint, every counterparty, at citation "
        "closure depth 2, with a range proof from seq 1 when every leaf there is a record: only "
        "on purpose. A range cannot yet cover a leaf that is not a record (a padding line, which "
        "agent-action-capsule#339 will let a range cover; a ledger.jsonl's checkpoint stamps, which "
        "stay uncovered until a draft defines the stamp record), so with one the bundle carries "
        "no range, each record proven alone (INCOMPLETE), and says which leaf",
    )
    bundle_p.add_argument(
        "--interval-from",
        metavar="SEQ",
        type=int,
        default=None,
        help="with a scope: add a range proof from SEQ to the checkpoint tip, carrying every "
        "record in it (default: none, each record proven on its own)",
    )
    bundle_p.add_argument(
        "--closure-depth",
        metavar="N",
        type=int,
        default=None,
        help="with a scope: also carry the records the scoped records cite, N citation steps "
        "deep from the last one (default: 0)",
    )
    bundle_p.add_argument(
        "--signing-key",
        metavar="KEY.pem",
        default=None,
        help="mesh directory only: the node's Ed25519 key (PKCS#8 PEM) that signed the checkpoint, "
        "needed only when its checkpoint line carries no checkpoint_cose; never created",
    )
    bundle_p.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed to bundle records signed with ML-DSA; repeat for "
        "several. It only resolves the signature",
    )
    bundle_p.add_argument("-o", "--out", metavar="PATH", required=True, help="the bundle file to write (JCS JSON)")

    # evidence
    evidence_p = sub.add_parser(
        "evidence",
        help="build a Verification-stage comment (markdown) from a ledger; "
        "fail-closed — every capsule is re-verified first",
    )
    evidence_p.add_argument(
        "--public-key-file",
        dest="public_key_files",
        action="append",
        default=[],
        metavar="KEY.pem",
        help="a producer public key (PEM), needed to check an ML-DSA signature of a record signed under "
        "a key file the ledger does not name; repeat for several. It only resolves the signature",
    )
    evidence_p.add_argument(
        "capsule_files",
        nargs="*",
        metavar="CAPSULE.json",
        help="one or more capsule JSON files (mutually exclusive with --ledger/--from-run)",
    )
    evidence_p.add_argument(
        "--ledger", metavar="PATH", default=None, help="read capsules from a JSONL ledger file"
    )
    evidence_p.add_argument(
        "--from-run",
        metavar="DIR",
        default=None,
        help="read capsules from a run directory (its ledger.jsonl if present, else its *.json files)",
    )
    evidence_p.add_argument(
        "--issue",
        metavar="URL",
        default=None,
        help="the Ready issue this work implements (rendered as the Implements: line)",
    )
    evidence_p.add_argument(
        "--title", default="Verification evidence", help="comment heading (default: %(default)s)"
    )
    evidence_p.add_argument(
        "--out",
        metavar="FILE.md",
        default=None,
        help="write the markdown to FILE.md (default: stdout)",
    )
    evidence_p.add_argument(
        "--base-url",
        default=None,
        help="verify-surface base URL for the viewer link (required unless --no-viewer-link; "
        "no default), for example https://verify.agentactioncapsule.org",
    )
    evidence_p.add_argument(
        "--bundle",
        dest="bundle_file",
        metavar="FILE",
        default=None,
        help="the Evidence Bundle the viewer link carries, as it is (for example one "
        "`capsule-emit bundle` wrote, with its log proof); without it the link carries the "
        "capsules as a bundle with no log proof",
    )
    evidence_p.add_argument(
        "--no-viewer-link",
        action="store_true",
        help="omit the verify-viewer permalink (offline verify commands remain)",
    )

    # disclose
    disclose_p = sub.add_parser(
        "disclose",
        help="bundle plus selected payload content, a completeness statement, and its "
        "own sealed disclosure record — a deliberate, recorded act (bundle's conscious "
        "sibling); never a default",
    )
    disclose_p.add_argument("path", help="path to a JSONL ledger file")
    disclose_p.add_argument(
        "selector",
        metavar="id|range",
        help="a capsule_id (full or >=8-char prefix); an id1..id2 contiguous range "
        "(inclusive, ledger order — 'contiguous' completeness); or an explicit "
        "id1,id2,... list ('producer-selected' completeness)",
    )
    disclose_p.add_argument(
        "--audience",
        default=None,
        metavar="NAME",
        help="who this disclosure is for (required without --policy; with --policy the "
        "recipient id is the audience)",
    )
    disclose_p.add_argument(
        "--policy",
        metavar="FILE",
        default=None,
        action=_StoreOnce,
        help="a disclosure policy file (JSON) saying which recipient gets which fields; with "
        "--recipient ID builds that recipient's envelope and no other. The id is a label you "
        "choose, not an identity. The policy is the allowlist: not with --audience, --payloads "
        "or --suppress; --reveal supplies the originals it names",
    )
    disclose_p.add_argument(
        "--recipient",
        metavar="ID",
        default=None,
        action=_StoreOnce,
        help="the recipient id in the --policy file to build for (a label you choose, not an "
        "identity); requires --policy",
    )
    disclose_p.add_argument(
        "--payloads",
        choices=("all", "selected"),
        default=None,
        help="'all' (the default) requires a --reveal payload for every eligible field not "
        "in --suppress on every selected record, refusing to under-disclose silently; "
        "'selected' discloses exactly the --reveal payloads supplied, nothing implied",
    )
    disclose_p.add_argument(
        "--reveal",
        action="append",
        metavar="SELECTOR:FIELD=payload.json",
        default=None,
        help="disclose a field (agent_input or agent_output) for one selected record — "
        "SELECTOR is a 1-based record number (over the full ledger) or an >=8-char "
        "capsule_id prefix; repeat --reveal per field/record",
    )
    disclose_p.add_argument(
        "--suppress",
        action="append",
        metavar="FIELD",
        default=None,
        help="withhold FIELD (agent_input or agent_output) from every selected record "
        "for this audience, recorded rather than silently dropped — repeatable",
    )
    disclose_p.add_argument("--json", dest="as_json", action="store_true", help="raw JSON output")
    disclose_p.add_argument(
        "--out",
        metavar="FILE.json",
        default=None,
        help="write the disclosure to FILE.json, a new file: a path that already exists is refused "
        "and nothing is recorded. The disclosure is recorded on the ledger before the file is "
        "written; if that write fails, the record stays and the command exits 1. "
        "/dev/stdout or a pipe carries the JSON alone",
    )

    return parser


def _cmd_evidence(args: argparse.Namespace) -> int:
    from ._record_class import apart_summary
    from .permalink import PermalinkError, load_positions
    from .verification_comment import VerificationCommentError, build_verification_comment

    try:
        found, keys = load_positions(
            capsule_files=args.capsule_files or None,
            ledger_path=args.ledger,
            from_run=args.from_run,
            keys=_public_keys(args),
        )
    except (PermalinkError, ValueError, OSError) as exc:
        print(f"evidence: {exc}", file=sys.stderr)
        return 1

    records = [position for position in found if position.record is not None]

    bundle = None
    if args.bundle_file:
        try:
            with open(args.bundle_file, encoding="utf-8") as fh:
                bundle = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"evidence: {args.bundle_file}: {exc}", file=sys.stderr)
            return 1

    from ._locator import is_url

    # The name goes into the published comment: nothing of a database URL does.
    ledger_name = Path(args.ledger).name if args.ledger and not is_url(args.ledger) else "capsule-ledger"
    try:
        markdown = build_verification_comment(
            [position.record for position in records],
            classes=[position.apart for position in records],
            unreadable=[position.capsule_id for position in found if position.record is None],
            bundle=bundle,
            issue_url=args.issue,
            title=args.title,
            base_url=args.base_url,
            viewer_link=not args.no_viewer_link,
            ledger_name=ledger_name,
            keys=keys,
        )
    except VerificationCommentError as exc:
        print(f"evidence: {exc}", file=sys.stderr)
        return 1

    if args.out:
        Path(args.out).write_text(markdown)
        counted = sum(1 for position in found if position.apart is None)
        tally = f"{counted}/{counted} capsule(s) VALID" if counted else "no verified evidence"
        print(f"evidence: {tally} — wrote {args.out}")
        held = apart_summary(found)
        if held:
            print(held)
    else:
        print(markdown)
    return 0


def _witness_directory_arg(args: argparse.Namespace) -> dict | None:
    """``--witness-directory``, read and validated; ``None`` when not given.
    Raises ``ValueError`` naming every problem."""
    from .witness_directory import load_directory

    path = getattr(args, "witness_directory", None)
    return load_directory(path) if path else None


def _disclosure_file(path: str) -> bytes | None:
    """The bytes of a Disclosure file (what ``disclose --out`` writes), or
    ``None`` for any other file. A Disclosure states no kind of its own, so it
    is told by its members. Only a regular file is looked at: a pipe can be
    read once, and that read is the evidence bundle reader's."""
    try:
        if not Path(path).is_file():
            return None
        data = Path(path).read_bytes()
        value = json.loads(data)
    except (OSError, ValueError, RecursionError):
        return None
    if isinstance(value, dict) and {"disclosure_record", "bundles", "envelopes"} <= value.keys():
        return data
    return None


def _printable(text: str) -> str:
    """``text`` with every unprintable character escaped: a line quoting the
    file, such as a witness URL, can never add or overwrite a report line."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _cmd_verify_disclosure(args: argparse.Namespace, data: bytes) -> int:
    from .artifact.record import decode_strict_json
    from .disclose import Disclosure, verify_disclosure_detailed
    from .keys import load_all_public_keys
    from .ledger import DISCLOSURE_RECORD_KIND

    for given, option in ((args.require_signature, "--require-signature"), (args.witness_directory, "--witness-directory")):
        if given:
            print(f"verify: {option} does not apply to a disclosure file")
            return 1
    try:
        keys = tuple(load_all_public_keys(args.public_key_files))
    except (ValueError, OSError) as err:
        print(f"verify: {err}")
        return 1
    notices: list[str] = []
    try:
        # Strict: a repeated member would show one reader a value never checked.
        value = decode_strict_json(data)
        record = value["disclosure_record"]
        if not isinstance(record, dict) or record.get("kind") != DISCLOSURE_RECORD_KIND:
            errors = [f"disclosure_record.kind is not {DISCLOSURE_RECORD_KIND!r}"]
        else:
            disclosure = Disclosure.from_dict(value)
            _, errors, notices = verify_disclosure_detailed(disclosure, keys=keys)
    except Exception as err:  # noqa: BLE001 - any shape of a hand-edited file
        errors = [f"not a readable disclosure: {type(err).__name__}: {err}"]
    verdict = "INVALID" if errors else "VALID"
    if args.as_json:
        print(json.dumps({"kind": "disclosure", "verdict": verdict, "errors": errors, "notices": notices}, indent=2))
        return _VERDICT_EXIT[verdict]
    if errors:
        for error in errors:
            print(f"  FAIL       {_printable(error)}")
    else:
        print(f"  PASS       the disclosure record's signature verifies, for audience {disclosure.audience!r}")
        print(f"  PASS       {len(disclosure.record_ids)} record(s), each proven under a signed checkpoint")
        print("  PASS       every disclosed payload matches the digest its record commits to")
        print("  NOT SHOWN  who signed, any witness receipt, or that no other record exists")
    # After every FAIL line: what is only a notice never reads as a failure.
    for notice in notices:
        print(f"  NOTICE     {_printable(notice)}")
    print(verdict)
    return _VERDICT_EXIT[verdict]


def _verifying_keys(check: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The keys that verified a record: those that travel with their record (an
    Ed25519 ``key_id`` is the public key), and the thumbprints of the ones the
    reader supplied."""
    supplied = check.supplied_key_ids
    carried = {
        r.key_id.lower()
        for r in check.records
        if r.signature == "authored" and r.key_id and r.key_id.lower() not in supplied
    }
    return tuple(sorted(carried)), supplied


def _print_verifying_keys(check: Any, status: str, carried: tuple[str, ...], supplied: tuple[str, ...]) -> None:
    pad = "               "
    for keys, label, whose in (
        (carried, "key", "a key supplied with the record"),
        (supplied, "key thumbprint", "the key you supplied"),
    ):
        if not keys:
            continue
        if status != "pass":
            verified = sum(1 for r in check.records if r.signature == "authored" and r.key_id.lower() in keys)
            print(f"{pad}{verified} record(s) did verify with {whose}:")
        for key_id in keys:
            print(f"{pad}{label} {key_id}")
        print(
            f"{pad}signature verifies against {whose} \u2014 this shows the bytes are unaltered since "
            "signing, not who signed them"
        )


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    from .evidence_file import CHECKPOINT_CLAIMS_ORDER, check_evidence_file, load_evidence_file

    disclosure = _disclosure_file(args.bundle_path)
    if disclosure is not None:
        return _cmd_verify_disclosure(args, disclosure)
    try:
        bundle = load_evidence_file(args.bundle_path)
        directory = _witness_directory_arg(args)
        keys = _public_keys(args)
    except (ValueError, OSError) as err:
        print(f"verify: {err}")
        return 1
    check = check_evidence_file(
        bundle, require_signature=args.require_signature, witness_directory=directory, keys=keys
    )
    if args.as_json:
        print(json.dumps(check.to_dict(), indent=2))
        return _VERDICT_EXIT[check.verdict]
    if not check.kind_ok:
        print(f"verify: {args.bundle_path} — not an evidence-bundle/v2 file or a disclosure")
        return 1
    marks = {"pass": "PASS     ", "withheld": "NOT SHOWN", "fail": "FAIL     "}
    for c in check.checks:
        # A key resolves a signature and says nothing about whose it is, whether
        # the reader brought it or it travels with the record, so such a row is
        # not shown as a plain pass. A failed or incomplete row keeps its mark
        # and still says which keys verified the other records.
        carried, supplied = _verifying_keys(check) if c.name == "signatures" else ((), ())
        mark = "\u2013        " if (carried or supplied) and c.status == "pass" else marks.get(c.status, c.status)
        print(f"  {mark}  {c.plain}")
        _print_verifying_keys(check, c.status, carried, supplied)
        for finding in c.findings:
            print(f"               {finding}")
        # agent-action-capsule grades a missing ML-DSA key as invalid
        # (agent-action-capsule#859), so say what that means here.
        if c.name == "signatures" and any(
            "envelope_key_unresolved" in message for r in check.records for message in r.messages
        ):
            print(
                "               an ML-DSA record's signature could not be checked because no key for it "
                "was given, not because it is a bad signature: pass the producer's public key "
                "with --public-key-file"
            )
    if check.witness is not None:
        print(f"  {marks.get(check.witness.status, check.witness.status)}  {check.witness.plain}")
        for receipt in check.witness_receipts:
            print(f"               {receipt['ts_url']}: {receipt['reason']}")
            print(f"                 {_registration_time_line(receipt)}")
        for finding in check.witness.findings:
            if not finding.startswith(("witness_unverified:", "witness_receipt_invalid:")):
                print(f"               {finding}")
    if check.checkpoint_authenticated:
        signer = (
            "; its key signed every record"
            if check.signer_matches_checkpoint
            else "; some records name a different key"
        )
        print(
            f"\n{len(check.records)} record(s) in log {check.checkpoint.get('log_id')}, "
            f"under a checkpoint signed {check.checkpoint.get('timestamp')}{signer}"
        )
    elif any(CHECKPOINT_CLAIMS_ORDER in c.findings for c in check.checks):
        # The signature holds here: the check's own line says why it is refused.
        print(f"\n{len(check.records)} record(s); not tied to any log")
    elif any(c.name == "checkpoint" and c.status == "fail" for c in check.checks):
        print(f"\n{len(check.records)} record(s); the checkpoint does not match its signature: not tied to any log")
    else:
        print(f"\n{len(check.records)} record(s); no signed checkpoint: not tied to any committed log")
    if check.missing:
        print(f"{len(check.missing)} cited record(s) not in the file (declared by the file)")
    print(check.verdict)
    return _VERDICT_EXIT[check.verdict]


def _registration_time_line(receipt: dict[str, Any]) -> str:
    """The witness-signed time of one receipt, or why none is reported. It is
    the time the witness signed, which nothing compares with the checkpoint's
    timestamp or the current time."""
    when = receipt.get("registration_time")
    if isinstance(when, int):
        try:
            stamp = datetime.fromtimestamp(when, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):  # an iat past the platform's date range
            stamp = f"{when}s since the epoch"
        return f"witness-signed time {stamp} (not checked against the checkpoint or now)"
    reason = receipt.get("registration_time_reason")
    if reason == "binding_without_iat":  # AAC sets it only for the rekor binding
        return f"Rekor entry: time not reported ({reason})"
    return f"witness-signed time not reported ({reason})"


# VALID: everything proven. INCOMPLETE: nothing failed, something not shown.
_VERDICT_EXIT = {"VALID": 0, "INVALID": 1, "INCOMPLETE": 2}


_CAPSULE_ID_RE = re.compile(r"[0-9a-f]{64}")


def _record_name(record: dict, index: int) -> str:
    """The record's capsule id when it has the form of one, else its
    position: a line names a record without printing ledger text that could
    break the line or move the cursor."""
    cid = record.get("capsule_id")
    return cid if isinstance(cid, str) and _CAPSULE_ID_RE.fullmatch(cid) else f"record {index}"


def _checkpoint_line(path: str, keys: Iterable[bytes] = ()) -> tuple[Callable[[int], str], bool]:
    """What the ledger's own checkpoints say about the ledger as a whole, and
    whether that fails ``verify --store``: records changed, removed or
    reordered under a signed checkpoint. A ledger with no checkpoint does not
    fail; the line says deletion and reordering were not checked. The line
    takes the number of records listed, so those a checkpoint does not cover
    are counted from the same read as the listing."""
    from cll.log import CllError

    from . import sql_ledger_read
    from .artifact.record import ArtifactError
    from .keys import ledger_public_keys
    from .ledger_store import LedgerArchivedError
    from .legacy_ledger import LEDGER_MISMATCH, LegacyLedger, check_checkpoints

    unchecked = "deletion and reordering were not checked"
    if not sql_ledger_read.is_sql_ledger(path) and not Path(path).exists():
        return lambda _: f"ledger: INCOMPLETE: no signed checkpoint; {unchecked}", False
    try:
        if sql_ledger_read.is_sql_ledger(path):
            log = sql_ledger_read.ProofLog(path, keys=keys)
        else:
            log = LegacyLedger(path)
        try:
            leaves = log.leaves()
        finally:
            log.close()
        check = check_checkpoints(leaves, tuple(dict.fromkeys((*keys, *ledger_public_keys(path)))))
    except LedgerArchivedError as exc:
        message = f"ledger: INCOMPLETE: {exc}; {unchecked}"
        return lambda _: message, False
    except (CllError, ArtifactError, sql_ledger_read.CorruptLedgerError, ValueError, OSError) as exc:
        message = f"ledger: INVALID: the ledger cannot be compared with its checkpoints: {exc}"
        return lambda _: message, True
    if check.error:
        return lambda _: f"ledger: INVALID: {check.error}", True
    if check.invalid:
        return lambda _: f"ledger: INVALID: {LEDGER_MISMATCH} (a checkpoint statement does not verify)", True
    covered = sum(leaves.records[: check.covered or 0])

    def passing(listed_records: int) -> str:
        after = max(listed_records - covered, 0)
        if check.covered is None:
            why = (
                "no signed checkpoint"
                if not check.unchecked
                else f"{check.unchecked} checkpoint(s) whose signature cannot be checked here"
            )
            return f"ledger: INCOMPLETE: {why}; {unchecked}; {after} record(s) are not covered"
        skipped = f"; {check.unchecked} checkpoint(s) could not be checked here" if check.unchecked else ""
        # One that could not be checked may be newer than the one that was.
        newest = "newest checked checkpoint" if check.unchecked else "newest checkpoint"
        return (
            f"ledger: the first {check.covered} entries match the signed checkpoint; "
            f"{after} record(s) after the {newest} are not covered{skipped}. "
            "This does not show that nothing is missing: whoever can delete records can delete a checkpoint too."
        )

    return passing, False


#: What each bookkeeping id leaves out, as ``verify --store`` says it.
_NOT_COVERED = {
    "checkpoint_stamp": "a checkpoint stamp's kind, v and checkpoint_cose (the signed statement is compared "
    "with the ledger on the ledger: line)",
    "checkpoint_witness_backfill": "a witness backfill's members other than checkpoint_entry_digest and witness "
    "(the witness receipt is not verified here)",
    "disclosure_record": "a disclosure record's signature and key_id (its signature is not verified here)",
}


def _bookkeeping_lines(path: str, keys: list[bytes]) -> tuple[list[str], bool]:
    """What ``verify --store`` says about the ledger's bookkeeping lines
    (checkpoint stamps, witness backfills, disclosure records), and whether
    one fails: its content is not what the id it is filed under was computed
    from."""
    from . import legacy_ledger, sql_ledger_read
    from .artifact.record import ArtifactError
    from .ledger_store import LedgerLayoutError

    try:
        if sql_ledger_read.is_sql_ledger(path):
            found = sql_ledger_read.check_line_content(path, keys=keys)
        else:
            found = legacy_ledger.check_line_content(path)
    except (ArtifactError, LedgerLayoutError, sql_ledger_read.CorruptLedgerError, ValueError, OSError) as exc:
        return [f"bookkeeping: INVALID: the lines cannot be read: {exc}"], True
    if not found:
        return [], False
    out = []
    for line in found:
        name = legacy_ledger.BOOKKEEPING_NAMES.get(line.kind, "line")
        if line.problem:
            out.append(f"  INVALID  {line.where}: {name}: {line.problem}")
        elif line.unchecked:
            out.append(f"  NOT CHECKED  {line.where}: {name}: {line.unchecked}")
    bad = sum(1 for line in found if line.problem)
    unchecked = sum(1 for line in found if line.unchecked)
    matched = [line for line in found if not (line.problem or line.unchecked)]
    counts = f"bookkeeping: {len(matched)}/{len(found)} line(s) match their ids"
    counts += f"; {bad} INVALID" if bad else ""
    counts += f"; {unchecked} not checked" if unchecked else ""
    left_out = [text for kind, text in _NOT_COVERED.items() if any(line.kind == kind for line in matched)]
    if left_out:
        counts += ". No id covers: " + "; ".join(left_out)
    out.append(counts)
    return out, bool(bad)


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.bundle_path:
        return _cmd_verify_bundle(args)
    from ._record_class import apart_summary, listed, mark_of
    from .keys import ledger_public_keys, load_all_public_keys
    from .otel.block import OTEL_BLOCK_KEY, block_problems
    from .otel_grouping import SpanGroups
    from .status import MODE_GROUPS, mode_group, provenance_label

    path = args.store_path
    try:
        keys = list(load_all_public_keys(args.public_key_files))
    except (OSError, ValueError) as exc:
        print(f"verify: --public-key-file: {exc}", file=sys.stderr)
        return 1
    # Compared with its checkpoints before the records are read: the ledger
    # only grows, so every record a checkpoint covers is then checked below.
    line, failed = _checkpoint_line(path, keys)
    found = listed(path, require_signature=args.require_signature, keys=keys)
    # Read after the records, so every line before a record counted below is
    # checked, however the ledger grows between the two reads.
    bookkeeping, bad_line = _bookkeeping_lines(path, keys)
    checked = [position for position in found if position.record is not None]
    summary = apart_summary(found)
    if not checked:
        if summary:
            print(summary)
        print(f"verify: {_shown(path)} — empty or not found")
        for text in bookkeeping:
            print(text)
        # Every record gone with a checkpoint left behind still says so.
        if failed:
            print(line(0))
        return 1
    records = [position.record for position in checked]
    results = [position.result for position in checked]
    classes = [position.apart for position in checked]
    # A record held apart is never counted as VALID: one that passes its checks
    # is left out of the totals; one that fails stays in them as INVALID.
    fail_count = sum(1 for r in results if not r.ok)
    # verify_store_signed returns one result per record, in order. Each record
    # is grouped by its provenance mode and by the provenance it declares.
    by_mode: dict[str, list[bool]] = {}
    by_provenance: dict[str, list[bool]] = {}
    spans = SpanGroups(keys)
    for index, (record, r, apart) in enumerate(zip(records, results, classes), 1):
        status = ("checks_ok" if apart else "VALID") if r.ok else "INVALID"
        mode = mode_group(record)
        provenance = provenance_label(record)
        if not (apart and r.ok):
            by_mode.setdefault(mode, []).append(r.ok)
            by_provenance.setdefault(provenance, []).append(r.ok)
        findings = [
            f"{f.detail}" if f.check is None else f"check {f.check}: {f.detail}"
            for f in r.findings
            if f.severity == "error"
        ]
        if not r.ok:
            spans.add_failed()
        elif not apart:
            spans.add(record, f"{_record_name(record, index)} [provenance {provenance}]")
        group = "unrecognized mode" if mode == "unrecognized" else mode
        notes = [mark_of(apart)] if apart else []
        if not r.ok:
            # Its position and id, so `ledger show <id>` finds it.
            cid = _record_name(record, index)
            name = f"record {index}" if cid == f"record {index}" else f"record {index} {cid}"
            notes.append(f"{name}: {findings[0]}" if findings else name)
        else:
            notes += findings[:1]
        print(f"  {status}  [{group}; provenance {provenance}]  {'  '.join(notes)}".rstrip())
        # A malformed trace context block is not used; it never changes the
        # verdict above (capsule-emit#582). Only the problem codes are
        # printed, never the block's values.
        attestation = record.get("model_attestation")
        compute = attestation.get("compute_attestation") if isinstance(attestation, dict) else None
        if isinstance(compute, dict) and OTEL_BLOCK_KEY in compute:
            problems = block_problems(compute[OTEL_BLOCK_KEY])
            if problems:
                print(
                    f"  warning  {_record_name(record, index)}: trace context ({OTEL_BLOCK_KEY} block) "
                    f"is malformed ({', '.join(problems)}); it is not used, and the verdict above is unchanged"
                )

    def _tally(oks: list[bool]) -> str:
        bad = oks.count(False)
        return f"{len(oks) - bad}/{len(oks)} VALID" + (f"  — {bad} INVALID" if bad else "")

    print(f"\n{_tally([r.ok for r, apart in zip(results, classes) if not (apart and r.ok)])}")
    if summary:
        print(summary)
    print("by provenance mode:")
    for mode in MODE_GROUPS:
        if mode in by_mode:
            group = "unrecognized mode" if mode == "unrecognized" else mode
            print(f"  {group}: {_tally(by_mode[mode])}")
    print("by declared provenance:")
    for provenance in sorted(by_provenance, key=lambda k: (k == "not declared", k)):
        print(f"  {provenance}: {_tally(by_provenance[provenance])}")
    for text in spans.lines():
        print(text)
    unclaimed_count = sum(
        1
        for r in results
        for f in r.findings
        if f.code == "producer_signature_unclaimed" and f.severity == "warning"
    )
    if unclaimed_count:
        print(
            f"{unclaimed_count} record(s) carry no producer signature "
            "(producer_signature_unclaimed)"
        )
    _print_record_keys([r for r, result in zip(records, results) if result.ok], keys, ledger_public_keys(path))
    for text in bookkeeping:
        print(text)
    # Last, so a count of VALID records is never the last word on the ledger.
    print(line(len(checked)))
    return 1 if failed or bad_line or fail_count else 0


def _print_record_keys(verified: list[dict], given: list[bytes], beside: tuple[bytes, ...]) -> None:
    """The thumbprint of each ML-DSA key that verified a record, and what that
    signature shows: the key says nothing about whose it is."""
    from .keys import thumbprints

    named = {str(r.get("key_id", "")).lower() for r in verified}
    shown: set[str] = set()
    for keys, whose in ((given, "the key you supplied"), (beside, "a key supplied with the record")):
        for key in keys:
            for key_id in thumbprints(key):
                if key_id in named and key_id not in shown:
                    shown.add(key_id)
                    print(
                        f"key thumbprint {key_id}: signature verifies against {whose} \u2014 this shows the "
                        "bytes are unaltered since signing, not who signed them"
                    )


def _cmd_status(args: argparse.Namespace) -> int:
    from .status import compute_status, render_status

    try:
        directory = _witness_directory_arg(args)
        keys = _public_keys(args)
    except (ValueError, OSError) as err:
        print(f"status: {err}", file=sys.stderr)
        return 1
    result = compute_status(
        args.path, offline=args.offline, ts_url=args.witness_url, witness_directory=directory, keys=keys
    )

    if args.as_json:
        print(json.dumps(result, indent=2, default=str))
        return 0

    if result["capsule_count"] == 0 and result["checkpoint_count"] == 0 and not result["held_apart"]:
        print(f"status: {_shown(args.path)} — empty or not found")
        return 0

    render_status(result, verbose=args.verbose)
    return 0


_REVEALABLE_FIELDS = ("agent_input", "agent_output")


def _resolve_capsule_by_selector(capsules: list[dict], selector: str) -> dict:
    """Resolve a ``--reveal`` SELECTOR (1-based record number, or an >=8-char
    capsule_id prefix — same prefix convention as ``ledger show``) to a capsule."""
    from .permalink import PermalinkError, _capsule_id_of

    if selector.isdigit() and len(selector) < 8:
        idx = int(selector)
        if not (1 <= idx <= len(capsules)):
            raise PermalinkError(
                f"--reveal: record number {idx} out of range (1-{len(capsules)})"
            )
        return capsules[idx - 1]
    if len(selector) < 8:
        raise PermalinkError(
            f"--reveal: selector {selector!r} must be a 1-based record number or "
            "an >=8-char capsule_id prefix"
        )
    matches = [c for c in capsules if _capsule_id_of(c).startswith(selector)]
    if not matches:
        raise PermalinkError(f"--reveal: no capsule matches capsule_id prefix {selector!r}")
    if len(matches) > 1:
        raise PermalinkError(
            f"--reveal: capsule_id prefix {selector!r} matches {len(matches)} capsules — "
            "use more characters"
        )
    return matches[0]


def _parse_reveal_args(reveal: list[str], capsules: list[dict]) -> dict[str, dict]:
    """Parse ``--reveal FIELD=path.json`` (exactly one capsule) or ``--reveal
    SELECTOR:FIELD=path.json`` (bundle) entries into
    ``{capsule_id: {field: payload}}``."""
    from .permalink import PermalinkError, _capsule_id_of, _load_json_file

    disclosures: dict[str, dict] = {}
    multi = len(capsules) > 1
    for entry in reveal:
        if "=" not in entry:
            raise PermalinkError(f"--reveal {entry!r}: expected FIELD=payload.json")
        key, _, path = entry.partition("=")
        if ":" in key:
            selector, _, field = key.partition(":")
            cap = _resolve_capsule_by_selector(capsules, selector)
        elif multi:
            raise PermalinkError(
                f"--reveal {entry!r}: more than one capsule — use "
                "SELECTOR:FIELD=payload.json (SELECTOR = 1-based record number "
                "or an >=8-char capsule_id prefix)"
            )
        else:
            field = key
            cap = capsules[0]
        if field not in _REVEALABLE_FIELDS:
            raise PermalinkError(
                f"--reveal {entry!r}: field must be one of {_REVEALABLE_FIELDS}"
            )
        disclosures.setdefault(_capsule_id_of(cap), {})[field] = _load_json_file(path)
    return disclosures


def _check_reveal_digests(capsule: dict, disclosures: dict) -> list[str]:
    """Recompute each disclosed field's digest and compare to the committed one.

    Returns a list of mismatch descriptions (empty = every disclosed field
    matches). A bad disclosure must never silently ship — this is the CLI's
    own local guard, independent of what the viewer later re-checks.
    """
    from .core import _digest

    ca = (capsule.get("model_attestation") or {}).get("compute_attestation") or {}
    mismatches = []
    for field, payload in disclosures.items():
        committed = ca.get(f"{field}_digest")
        if not committed:
            mismatches.append(f"{field}: capsule has no {field}_digest to disclose against")
            continue
        recomputed = _digest(payload)
        if recomputed != committed:
            mismatches.append(f"{field}: committed {committed[:12]}… != disclosed-payload {recomputed[:12]}…")
    return mismatches


def _check_reveal_digests_per_capsule(capsules: list[dict], disclosures: dict[str, dict]) -> list[str]:
    """Run ``_check_reveal_digests`` per disclosed capsule; mismatches are
    prefixed with the capsule_id so a bundle report identifies which item
    failed."""
    from .permalink import _capsule_id_of

    by_id = {_capsule_id_of(c): c for c in capsules}
    mismatches: list[str] = []
    for cid, fields in disclosures.items():
        cap = by_id[cid]
        mismatches.extend(f"{cid[:16]}…  {m}" for m in _check_reveal_digests(cap, fields))
    return mismatches


_FRAGMENT_SIZE_WARN_BYTES = 16 * 1024


def _permalink_bundle_file(args: argparse.Namespace) -> tuple[dict, str] | None:
    """``--bundle FILE``: the file's bundle, unchanged, and its summary line;
    ``None`` after printing why it cannot be linked."""
    from .permalink import summarize

    if args.capsule_files or args.reveal or args.bundle_out:
        print(
            "permalink: --bundle links a finished bundle as it is; it takes no capsule files, "
            "--reveal or --bundle-out",
            file=sys.stderr,
        )
        return None
    try:
        with open(args.bundle_file, encoding="utf-8") as fh:
            bundle = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"permalink: {args.bundle_file}: {exc}", file=sys.stderr)
        return None
    records = bundle.get("records") if isinstance(bundle, dict) else None
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        print(f"permalink: {args.bundle_file}: not an Evidence Bundle (no records)", file=sys.stderr)
        return None
    if args.check:
        from agent_action_capsule.bundle import verify_bundle

        from .checkpoint_keys import bundle_checkpoint_keys
        from .keys import cose_keys

        try:
            keys = _public_keys(args)
        except (OSError, ValueError) as exc:
            print(f"permalink: --public-key-file: {exc}", file=sys.stderr)
            return None
        with_keys = {"candidate_keys": cose_keys(keys)} if cose_keys(keys) else {}
        trusted = bundle_checkpoint_keys(bundle, keys)
        if trusted:
            with_keys["checkpoint_keys"] = trusted
        verdict = verify_bundle(bundle, strict=True, **with_keys).verdict
        if verdict == "INVALID":
            print(
                f"permalink --check: {args.bundle_file} is INVALID under strict verification -- "
                "refusing to emit a URL (run `capsule-emit verify --bundle` for the findings)",
                file=sys.stderr,
            )
            return None
        print(f"permalink --check: {args.bundle_file} is {verdict} under strict verification")
    return bundle, summarize(records)


def _permalink_capsule_files(args: argparse.Namespace) -> tuple[dict, str] | None:
    """Capsule files: the unproven bundle they make, and its summary line;
    ``None`` after printing why there is none."""
    from agent_action_capsule.bundle import BundleBuildError, build_unproven_bundle
    from agent_action_capsule.canonical import jcs

    from .permalink import PermalinkError, _load_json_file, check_capsules, summarize

    if not args.capsule_files:
        print("permalink: no input -- pass capsule JSON file(s) or --bundle FILE", file=sys.stderr)
        return None
    try:
        capsules = [_load_json_file(p) for p in args.capsule_files]
    except (OSError, ValueError) as exc:
        print(f"permalink: {exc}", file=sys.stderr)
        return None

    if args.check:
        try:
            keys = _public_keys(args)
        except (OSError, ValueError) as exc:
            print(f"permalink: --public-key-file: {exc}", file=sys.stderr)
            return None
        results = check_capsules(capsules, keys=keys)
        failures = [(c, r) for c, r in zip(capsules, results) if not r.ok]
        if failures:
            print(
                f"permalink --check: {len(failures)}/{len(capsules)} capsule(s) FAILED "
                "verify() — refusing to emit a URL",
                file=sys.stderr,
            )
            for cap, res in failures:
                cid = (cap.get("capsule_id") or "<no-capsule_id>")[:16]
                detail = "; ".join(f"{f.check}: {f.detail}" for f in res.errors) or "verification failed"
                print(f"  {cid}  {detail}", file=sys.stderr)
            return None
        print(f"permalink --check: {len(capsules)}/{len(capsules)} capsule(s) VALID")

    disclosures = None
    if args.reveal:
        try:
            disclosures = _parse_reveal_args(args.reveal, capsules)
        except PermalinkError as exc:
            print(f"permalink: {exc}", file=sys.stderr)
            return None
        mismatches = _check_reveal_digests_per_capsule(capsules, disclosures)
        if mismatches:
            print(
                "permalink --reveal: disclosed payload does not match the committed "
                "digest — refusing to emit a URL",
                file=sys.stderr,
            )
            for m in mismatches:
                print(f"  {m}", file=sys.stderr)
            return None
        n_fields = sum(len(fields) for fields in disclosures.values())
        print(
            f"permalink --reveal: {n_fields}/{n_fields} disclosed field(s) digest-match VALID "
            f"({len(disclosures)}/{len(capsules)} capsule(s) disclosed)"
        )

    try:
        # Closure deep enough to reach every supplied record from the root.
        bundle = build_unproven_bundle(
            capsules,
            root=capsules[-1].get("capsule_id"),
            closure_depth=len(capsules),
            disclosures=disclosures,
        )
    except BundleBuildError as exc:
        print(f"permalink: {exc}", file=sys.stderr)
        return None
    if args.bundle_out:
        Path(args.bundle_out).write_bytes(jcs(bundle))
    return bundle, summarize(capsules)


def _cmd_permalink(args: argparse.Namespace) -> int:
    from .permalink import PermalinkError, build_url

    built = _permalink_bundle_file(args) if args.bundle_file else _permalink_capsule_files(args)
    if built is None:
        return 1
    bundle, summary = built
    try:
        url = build_url(bundle, base_url=args.base_url, bundle_locations=args.bundle_location)
    except PermalinkError as exc:
        print(f"permalink: {exc}", file=sys.stderr)
        return 1
    frag_len = len(url.split("#", 1)[1].encode())
    if frag_len > _FRAGMENT_SIZE_WARN_BYTES:
        print(
            f"permalink: warning — URL fragment is {frag_len:,} bytes "
            f"(over the ~{_FRAGMENT_SIZE_WARN_BYTES // 1024}KB flag threshold); "
            "some browsers/proxies/shell history truncate or choke on URLs this long",
            file=sys.stderr,
        )
    print(summary)
    print(url)
    return 0


def _mesh_fields(capsule: dict) -> dict:
    """The exchange and peers a Mesh-LLM capsule names."""
    compute = (capsule.get("model_attestation") or {}).get("compute_attestation") or {}
    poc = compute.get("x-mesh-poc-v1") or {}
    serving = poc.get("serving_provenance") or {}
    settlement = compute.get("x-mesh-settlement-v1") or {}
    return {
        "exchange_id": serving.get("exchange_id") or settlement.get("exchange_id"),
        "peers": {p for p in (serving.get("served_by_node_id"), serving.get("requesting_party")) if p},
    }


def _in_scope(capsule: dict, args: argparse.Namespace) -> bool:
    if args.all:
        return True
    if args.record:
        return capsule.get("capsule_id") == args.record
    if args.exchange:
        return _mesh_fields(capsule)["exchange_id"] == args.exchange
    if args.peer:
        return args.peer in _mesh_fields(capsule)["peers"]
    stamp = capsule.get("timestamp") or ""
    return (not args.since or stamp >= args.since) and (not args.until or stamp <= args.until)


def _records_in_scope(
    log, args: argparse.Namespace, up_to_seq: int | None = None
) -> tuple[list, int, tuple[int, str, str] | None]:
    """The records of ``log`` in scope, in ledger order; how many in-scope
    records lie past ``up_to_seq`` and were left out; and the first leaf at or
    below ``up_to_seq`` that is not a record ``(seq, what, until)``, which no
    range can cover yet; ``until`` says what would let one. Without ``up_to_seq`` the records past the checkpoint are
    included (the producer refuses those by name)."""
    seen: set = set()
    selected: list = []
    left_out = 0
    non_record: tuple[int, str, str] | None = None
    after = 0
    while True:
        page = log.scan_entries(after, 1000)
        if not page:
            return selected, left_out, non_record
        after = page[-1].seq
        for entry in page:
            within = up_to_seq is not None and entry.seq <= up_to_seq
            capsule_id = entry.value.hex()
            if capsule_id in seen:
                if within and non_record is None:
                    # agent-action-capsule#339 leaves a repeated leaf out of scope.
                    non_record = (entry.seq, "repeats an earlier leaf", "a range over a repeated leaf stays refused")
                continue
            seen.add(capsule_id)
            try:
                record = log.get(capsule_id)
            except Exception as exc:  # the artifact-store contract's not-found code
                if getattr(exc, "code", None) == "not_found":
                    if within and non_record is None:
                        non_record = (
                            entry.seq,
                            "is a padding or checkpoint-stamp leaf, not a record",
                            "a range over padding waits for agent-action-capsule#339; over a checkpoint "
                            "stamp, for a draft that defines the stamp record",
                        )
                    continue
                raise
            capsule = json.loads(record.capsule)
            if not _in_scope(capsule, args):
                continue
            if up_to_seq is not None and entry.seq > up_to_seq:
                left_out += 1
            else:
                selected.append(capsule)


def _public_keys(args: argparse.Namespace) -> tuple[bytes, ...]:
    """The keys in ``--public-key-file``; ``ValueError`` or ``OSError`` for one
    that cannot be read."""
    from .keys import load_all_public_keys

    return tuple(load_all_public_keys(args.public_key_files))


def _open_bundle_log(args: argparse.Namespace, keys: tuple[bytes, ...] = ()):
    from .evidence_bundle import MeshLedgerLog
    from .ledger import is_ledger_store
    from .legacy_ledger import LegacyLedger
    from .sql_ledger_read import ProofLog, is_sql_ledger

    if is_sql_ledger(args.ledger):
        if args.signing_key is not None:
            raise ValueError("--signing-key applies to a mesh ledger directory; a SQL ledger carries its own COSE checkpoints")
        return ProofLog(args.ledger, keys=keys)
    path = Path(args.ledger)
    if is_ledger_store(path):
        if args.signing_key is not None:
            raise ValueError("--signing-key applies to a mesh ledger directory; a ledger store carries its own COSE checkpoints")
        return LegacyLedger(path, keys=keys)
    if path.is_dir():
        if not (path / "checkpoints.jsonl").is_file():
            raise ValueError(f"{path}: not a mesh ledger directory (no checkpoints.jsonl)")
        return MeshLedgerLog(path, signing_key=args.signing_key, keys=keys)
    if not path.is_file():
        raise ValueError(f"{path}: no ledger there")
    if args.signing_key is not None:
        raise ValueError("--signing-key applies to a mesh ledger directory; a ledger.jsonl carries its own COSE checkpoints")
    return LegacyLedger(path, keys=keys)


class _PinnedLog:
    """A log whose checkpoint state is read once: record selection and the
    proofs then describe the same checkpoint even while the log is written."""

    def __init__(self, log) -> None:
        self._log = log
        self._state = log.load_cll()

    @property
    def inner(self):
        return self._log

    def load_cll(self):
        return self._state

    def scan_entries(self, after_seq: int, limit: int):
        return self._log.scan_entries(after_seq, limit)

    def get(self, capsule_id: str):
        return self._log.get(capsule_id)


def _cmd_bundle(args: argparse.Namespace) -> int:
    from agent_action_capsule.bundle import (
        BundleBuildError,
        build_evidence_bundle,
        proof_source_from_cll,
        verify_bundle,
    )
    from agent_action_capsule.canonical import jcs
    from cll.log import CllError

    from .artifact.record import ArtifactError
    from .checkpoint_keys import statement_checkpoint_keys
    from .evidence_bundle import checkpoint_witnesses
    from .keys import cose_keys, ledger_public_keys, thumbprints

    scopes = [bool(args.exchange), bool(args.peer), bool(args.since or args.until), bool(args.record), args.all]
    if sum(scopes) != 1:
        print(
            "bundle: name exactly one scope: --exchange ID, --peer NODE, --since/--until TIME, "
            "--record ID, or --all (the whole log, every counterparty)",
            file=sys.stderr,
        )
        return 1
    if args.all and (args.interval_from is not None or args.closure_depth is not None):
        print(
            "bundle: --all proves the whole log (range from seq 1, closure depth 2); "
            "--interval-from and --closure-depth apply to a scoped bundle",
            file=sys.stderr,
        )
        return 1
    try:
        keys = tuple(dict.fromkeys((*_public_keys(args), *ledger_public_keys(args.ledger))))
        candidates = cose_keys(keys)
        # Passed only when there are keys: agent-action-capsule's bundle
        # producer takes none without them.
        with_keys = {"candidate_keys": candidates} if candidates else {}
        log = _PinnedLog(_open_bundle_log(args, keys))
        # An ML-DSA checkpoint verifies only under the public key of its log.
        state = log.load_cll()
        trusted = statement_checkpoint_keys(state.checkpoint.bytes, keys) if state.checkpoint else None
        if trusted:
            with_keys["checkpoint_keys"] = trusted
        # --all proves the log up to its checkpoint: records appended since
        # are left out (named below), not refused.
        checkpoint = log.load_cll().checkpoint if args.all else None
        selected, left_out, non_record = _records_in_scope(log, args, checkpoint.indexed_seq if checkpoint else None)
        if not selected:
            reason = "no record covered by the checkpoint yet" if left_out else "no record in scope"
            print(f"bundle: {reason}", file=sys.stderr)
            return 1
        ids = [capsule["capsule_id"] for capsule in selected]
        # --all keeps the range from seq 1 when every leaf up to the checkpoint
        # is a record. A range cannot yet cover any other leaf (padding waits
        # for agent-action-capsule#339; checkpoint stamps for a draft that
        # defines the stamp record), so without one each record is proven
        # alone and the bundle reads INCOMPLETE.
        interval_from = args.interval_from
        if args.all:
            interval_from = None if non_record else 1
        bundle = build_evidence_bundle(
            proof_source_from_cll(log, log),
            root=ids[-1],
            include=ids[:-1],
            interval_from=interval_from,
            closure_depth=2 if args.all else (args.closure_depth if args.closure_depth is not None else 0),
            **with_keys,
        )
        # The producer takes no witness receipts: carry the ones the ledger
        # holds for the checkpoint this bundle proves against.
        witnesses = checkpoint_witnesses(args.ledger, log.inner, bundle["checkpoint"], keys)
        if witnesses:
            bundle["checkpoint"]["witnesses"] = witnesses
    except (BundleBuildError, CllError, ArtifactError, ValueError, OSError) as exc:
        print(f"bundle: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_bytes(jcs(bundle))
    verdict = verify_bundle(bundle, strict=True, **with_keys).verdict
    print(f"bundle: {len(bundle['records'])} record(s), {verdict} under strict verification -- wrote {args.out}")
    named = {str(r.get("key_id", "")).lower() for r in bundle["records"]}
    for key_id in sorted({found for key in keys for found in thumbprints(key)} & named):
        print(f"bundle: key thumbprint {key_id}; give a counterparty that public key with the bundle")
    for trusted_key in with_keys.get("checkpoint_keys", ()):
        named = str(bundle["checkpoint"].get("key_id", "")).lower()
        for key_id in sorted(set(thumbprints(trusted_key.public_key)) & {named}):
            print(f"bundle: checkpoint key thumbprint {key_id}; give a counterparty that public key with the bundle (it checks the checkpoint signature only)")
    if args.all and non_record:
        seq, what, until = non_record
        print(f"bundle: no range: seq {seq} {what}; each record is proven alone ({until})")
    if left_out:
        print(f"bundle: {left_out} record(s) past the checkpoint left out; bundle again after the next checkpoint")
    return 0


def _open_out(out: str) -> tuple[int, bool]:
    """A descriptor to write ``out`` through, and whether this call created the
    file. It never writes into an existing file: ``out`` is created, or is a
    pipe or device such as ``/dev/stdout``. An existing regular file, the
    ledger under any name included, raises ``FileExistsError`` untouched."""
    try:
        return os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666), True
    except FileExistsError:
        # No O_CREAT or O_TRUNC, and what it is, is read from the open
        # descriptor, so it cannot change between the check and the write.
        fd = os.open(out, os.O_WRONLY)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise
        return fd, False


def _find_record(ledger: str, record_id: str) -> str:
    """The command that prints the ledger line of one disclosure record, which
    ``ledger view`` does not list. ``ledger export`` does not read a flat
    file."""
    if os.path.isfile(ledger):
        return f"grep {record_id} {shlex.quote(ledger)}"
    return f"capsule-emit ledger export --jsonl {shlex.quote(ledger)} | grep {record_id}"


def _is_open_on(stream: Any, target: os.stat_result) -> bool:
    """Whether ``stream`` writes to the file ``target`` describes."""
    try:
        held = os.fstat(stream.fileno())
    except (AttributeError, OSError, ValueError):
        return False
    return (held.st_dev, held.st_ino) == (target.st_dev, target.st_ino)


def _cmd_disclose(args: argparse.Namespace) -> int:
    from .disclose import DiscloseError
    from .disclose import disclose as _disclose_fn
    from .ledger import read_ledger
    from .permalink import PermalinkError

    capsules = read_ledger(args.path)
    if not capsules:
        print(f"disclose: {_shown(args.path)} — empty or not found", file=sys.stderr)
        return 1

    policy_text = None
    if args.policy is not None:
        try:
            # Bytes that are not UTF-8 become lone surrogates, which agent-action-capsule's
            # reader refuses with its own code (policy_malformed) instead of a read error here.
            policy_text = Path(args.policy).read_bytes().decode("utf-8", errors="surrogateescape")
        except OSError as exc:
            print(f"disclose: cannot read policy file {args.policy}: {exc}", file=sys.stderr)
            return 1

    reveal = None
    if args.reveal:
        try:
            reveal = _parse_reveal_args(args.reveal, capsules)
        except PermalinkError as exc:
            print(f"disclose: {exc}", file=sys.stderr)
            return 1
        # With a policy, only the members it names are checked, by agent-action-capsule's
        # builder; a payload for a withheld field is never read, so it cannot refuse.
        mismatches = [] if policy_text is not None else _check_reveal_digests_per_capsule(capsules, reveal)
        if mismatches:
            print(
                "disclose --reveal: disclosed payload does not match the committed "
                "digest — refusing to disclose",
                file=sys.stderr,
            )
            for m in mismatches:
                print(f"  {m}", file=sys.stderr)
            return 1

    # --out is created once every check has passed, just before the ledger
    # append. Nothing at --out is ever deleted: after a later failure the file
    # stays, and the message says it is incomplete.
    opened: dict[str, Any] = {}

    def open_out(record_id: str) -> None:
        opened["record_id"] = record_id
        try:
            opened["fd"], opened["created"] = _open_out(args.out)
        except OSError as exc:
            opened["refused"] = exc
            raise

    def incomplete() -> str:
        return f" {args.out} is incomplete; delete it or choose another name." if opened["created"] else ""

    try:
        d = _disclose_fn(
            args.path,
            args.selector,
            audience=args.audience,
            reveal=reveal,
            suppress=args.suppress,
            policy_text=policy_text,
            recipient=args.recipient,
            **({"payloads": args.payloads} if args.payloads is not None else {}),
            **({"_before_record": open_out} if args.out else {}),
        )
    except DiscloseError as exc:
        print(f"disclose: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        refused = opened.get("refused")
        if isinstance(refused, FileExistsError):
            print(f"disclose: {args.out} already exists; choose another name. Nothing was recorded.", file=sys.stderr)
        elif refused is not None:
            print(f"disclose: cannot write {args.out}: {refused.strerror or refused}. Nothing was recorded.", file=sys.stderr)
        elif "fd" in opened:
            os.close(opened["fd"])
            # The append can fail after its line has landed (the read back, a
            # lost database connection), so this never says it did not.
            print(
                f"disclose: could not record the disclosure: {exc}. It may or may not be on the ledger; "
                f"to see, run: {_find_record(args.path, opened['record_id'])}"
                + (f"\n{incomplete().strip()}" if incomplete() else ""),
                file=sys.stderr,
            )
        else:
            raise
        return 1

    streamed, report = False, sys.stdout
    if args.out:
        streamed = not opened["created"]
        target = os.fstat(opened["fd"])
        # The ledger record is written first, on purpose: it is the act, and
        # the file is a copy of it.
        try:
            with os.fdopen(opened["fd"], "w") as file:
                file.write(json.dumps(d.to_dict(), indent=2, default=str))
        except OSError as exc:
            print(
                f"disclose: could not write {args.out}: {exc.strerror or exc}.{incomplete()} The disclosure is "
                f"already recorded on the ledger as {d.disclosure_record['capsule_id']}.",
                file=sys.stderr,
            )
            return 1
        if streamed:
            # A pipe or /dev/stdout carries the disclosure alone: the report
            # goes to a standard stream that is not that one, if there is one.
            report = next((s for s in (sys.stderr, sys.stdout) if not _is_open_on(s, target)), None)

    if streamed and (args.as_json or report is None):
        return 0

    if args.as_json:
        print(json.dumps(d.to_dict(), indent=2, default=str))
        return 0

    n_fields = sum(len(env.get("disclosures") or {}) for env in d.envelopes.values())
    print(
        f"disclose: {len(d.record_ids)} record(s) → audience={d.audience!r}  "
        f"{n_fields} payload field(s) disclosed",
        file=report,
    )
    print(f"  records:  {d.completeness['records_note']}", file=report)
    print(f"  payloads: {d.completeness['payloads_note']}", file=report)
    print(f"  disclosure record: {d.disclosure_record['capsule_id']}", file=report)
    if args.out:
        print(f"  wrote {args.out}", file=report)
    return 0


def _check_disclose_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Usage errors for ``disclose`` that argparse cannot state; nothing is read or written."""
    if args.policy is None and args.recipient is None:
        if args.audience is None:
            parser.error("the following arguments are required: --audience")
        return
    if args.policy is None or args.recipient is None:
        parser.error("--policy and --recipient go together")
    if args.audience is not None or args.payloads is not None or args.suppress:
        parser.error("--policy is the allowlist: do not combine it with --audience, --payloads or --suppress")


def main(argv: list[str] | None = None) -> int:
    from .sql_ledger import SqlLedgerError

    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return _dispatch(parser, args)
    except SqlLedgerError as exc:  # a message that never holds a database URL
        print(f"capsule-emit {args.command}: {exc}", file=sys.stderr)
        return 1


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    if args.command == "ledger":
        if args.ledger_cmd == "view":
            return _cmd_ledger_view(args)
        if args.ledger_cmd == "show":
            return _cmd_ledger_show(args)
        if args.ledger_cmd == "append-result":
            return _cmd_ledger_append_result(args)
        if args.ledger_cmd == "import":
            return _cmd_ledger_import(args)
        if args.ledger_cmd == "export":
            return _cmd_ledger_export(args)

    if args.command == "task-request":
        return _cmd_task_request(args)

    if args.command == "verify":
        return _cmd_verify(args)

    if args.command == "status":
        return _cmd_status(args)

    if args.command == "permalink":
        return _cmd_permalink(args)

    if args.command == "evidence":
        return _cmd_evidence(args)

    if args.command == "disclose":
        _check_disclose_options(parser, args)
        return _cmd_disclose(args)

    if args.command == "bundle":
        return _cmd_bundle(args)

    parser.error(f"unknown command {args.command!r}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
