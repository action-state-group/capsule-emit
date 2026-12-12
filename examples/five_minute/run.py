#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Five-minute example: RECORD, ASK, VERIFY and SHOW across two parties.

A buyer agent and a seller agent each seal their half of one order under
their own Ed25519 key, and each keeps the other's signed half in its own log
(bilateral attestation). An auditor then sends an Evidence Request
(draft-mih-agent-evidence-request) to each party and to the carrier. It gets
back the three answers: a bundle it can verify, a signed refusal, and a
recorded absence. It checks them offline, trusting no sender, and writes one
local HTML page that shows both halves side by side.

Run:
    pip install capsule-emit
    python run.py              # exit 0: bundle VALID, refusal valid and signed
    python run.py --tamper     # one byte of the bundle changed: INVALID, exit 1

Nothing leaves the machine: no witness is configured, so each log's
checkpoint is signed by its own key and no witness receipt is shown.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import html
import io
import json
import os
import secrets
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path

from agent_action_capsule.bundle import build_evidence_bundle, proof_source_from_cll
from agent_action_capsule.canonical import jcs
from agent_action_capsule.contracts import ReferenceEntry
from agent_action_capsule.evidence_request import (
    REASON_NOT_AUTHORIZED,
    Anchor,
    Envelope,
    Refusal,
    VerificationError,
    answer,
    check_refusal,
    parse_reply,
    record_outcome,
    request_digest,
    sign_envelope,
    sign_refusal,
    verify_refusal_offline,
)
from cll.checkpoint import leaf_count, verify_checkpoint_cose_offline

from capsule_emit import append_to_ledger, push, seal
from capsule_emit.evidence_file import check_evidence_file
from capsule_emit.legacy_ledger import LegacyLedger
from capsule_emit.signing import LocalKeypairSigner

ORDER = "order-1001"
COLOR = sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def green(text: str) -> str:
    return paint(text, "32")


def red(text: str) -> str:
    return paint(text, "31")


def short(hex_id: str) -> str:
    return hex_id[:12] + "…"


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextlib.contextmanager
def quiet():
    """capsule-emit prints a one-time notice when no witness is configured;
    the module docstring says the same thing in one line."""
    with contextlib.redirect_stderr(io.StringIO()):
        yield


# --- RECORD -------------------------------------------------------------------------


@dataclass
class Party:
    """One organization's agent: its own log, its own Ed25519 key, and the
    originals of what it sealed or was shown (the log keeps only digests)."""

    name: str
    ledger: Path
    originals: dict = field(default_factory=dict)  # capsule_id -> payload

    @cached_property
    def signer(self) -> LocalKeypairSigner:
        # Ed25519: this key also signs the party's Evidence Request replies,
        # and that profile is Ed25519 (a new key is otherwise ML-DSA-65).
        return LocalKeypairSigner(f"{self.ledger}.signing_key.pem", algorithm="EdDSA")

    def seal(self, payload: dict, action: str, **kwargs):
        with quiet():
            capsule = seal(payload, action=action, operator=self.name, developer=f"{self.name}-agent@1",
                           ledger=self.ledger, signer=self.signer, **kwargs)
        self.originals[capsule.capsule_id] = payload
        return capsule

    def keep_counterparty_half(self, capsule, payload: dict) -> None:
        """Bilateral attestation: keep the other side's signed half in this log."""
        append_to_ledger(capsule.capsule, self.ledger)
        self.originals[capsule.capsule_id] = payload

    def checkpoint(self) -> None:
        with quiet():
            push(self.ledger)


def record(workdir: Path) -> tuple[Party, Party, list]:
    buyer = Party("buyer.example", workdir / "buyer-log")
    seller = Party("seller.example", workdir / "seller-log")

    order = {"correlation_id": ORDER, "item": "industrial sensor", "quantity": "4", "unit_price": "120.00",
             "currency": "EUR"}
    placed = buyer.seal(order, "place_order")

    acceptance = {"correlation_id": ORDER, "accepted": True, "ship_by": "2026-12-15"}
    accepted = seller.seal(acceptance, "accept_order", references=(
        ReferenceEntry(type="agent-action-capsule", digest_alg="SHA-256", digest=placed.capsule_id,
                       citation_purpose="counterparty_half"),
    ))

    buyer.keep_counterparty_half(accepted, acceptance)
    seller.keep_counterparty_half(placed, order)
    buyer.checkpoint()
    seller.checkpoint()
    return buyer, seller, [placed, accepted]


# --- ASK ----------------------------------------------------------------------------


class OrderStore:
    """The responder side of the Evidence Request over one party's log: the
    agent_action_capsule.evidence_request.EvidenceStore protocol. It serves a
    correlation subject as an Evidence Bundle proven against the log's latest
    signed checkpoint."""

    def __init__(self, party: Party):
        self.party = party
        log = LegacyLedger(party.ledger)
        self.source = proof_source_from_cll(log, log)
        cose = bytes(self.source.checkpoint())
        signed = verify_checkpoint_cose_offline(cose).decoded
        self.anchor = Anchor(digest=hashlib.sha256(cose).hexdigest(), size=leaf_count(signed.mmr_size),
                             issued_at=signed.timestamp)

    def holds_record(self, digest):
        return digest in self.party.originals

    def holds_correlation(self, correlation_id):
        return any(p.get("correlation_id") == correlation_id for p in self.party.originals.values())

    def cites_exchange(self, half_digest):
        return False

    def positional_ordering(self):
        return True

    def anchors(self):
        return [self.anchor]

    def derivation_forms(self, derivation):
        return None

    def artifact(self, subject, derivation, resolution):
        ids = [cid for cid, p in self.party.originals.items() if p.get("correlation_id") == subject.content]
        bundle = build_evidence_bundle(
            self.source, root=ids[-1], include=ids[:-1], interval_from=1, closure_depth=2,
            # Reveal the order's contents: the verifier checks each against the
            # digest its record commits to.
            disclosures={cid: {"agent_input": self.party.originals[cid]} for cid in ids},
        )
        return jcs(bundle)


def respond(party: Party, request_bytes: bytes, *, discloses: bool) -> bytes:
    """One party answers one request: an envelope carrying a bundle, or a
    signed refusal. The seller's policy here is to disclose only to its
    counterparty, so it refuses the auditor."""
    signer = party.signer
    if not discloses:
        refusal = sign_refusal(request_digest(request_bytes), REASON_NOT_AUTHORIZED, signer=signer,
                               issued_at=now())
        return jcs(refusal.to_dict())
    store = OrderStore(party)
    result = answer(request_bytes, store=store, signer=signer)
    if isinstance(result, Refusal):
        return jcs(result.to_dict())
    envelope = sign_envelope(request_bytes, result.subject, result.anchor, result.body, signer=signer,
                             issued_at=now(), freshness=store.anchor.size)
    return envelope.encode("json")


def tamper_one_byte(reply: bytes) -> bytes:
    """Change one byte of the bundle inside the buyer's reply, as if in transit."""
    envelope = json.loads(reply)
    bundle = base64.urlsafe_b64decode(envelope["artifact"] + "=" * (-len(envelope["artifact"]) % 4))
    at = bundle.index(b'"operator":"buyer.example"') + len('"operator":"')
    bundle = bundle[:at] + b"c" + bundle[at + 1:]  # buyer.example -> cuyer.example
    envelope["artifact"] = base64.urlsafe_b64encode(bundle).rstrip(b"=").decode("ascii")
    return json.dumps(envelope, separators=(",", ":")).encode()


# --- VERIFY -------------------------------------------------------------------------


@dataclass
class Verdict:
    party: str
    answer: str  # bundle | refusal | recorded_absence
    ok: bool
    lines: list
    detail: dict = field(default_factory=dict)


def verify_bundle_reply(party: str, reply: bytes, request_bytes: bytes, pinned_key: str, keys: dict) -> Verdict:
    """Offline, from the reply bytes and the key pinned for the party: the
    envelope is the party's and answers this request, the bundle hashes to
    what the party signed, and every check of the bundle itself passes."""
    lines, detail = [], {}
    try:
        envelope = parse_reply(reply)
    except VerificationError as err:
        return Verdict(party, "bundle", False, [f"the reply cannot be read: {err}"])
    if not isinstance(envelope, Envelope):
        return Verdict(party, "bundle", False, ["expected a bundle, got a refusal"])
    ok = True
    try:
        envelope.verify_for(request_bytes, pinned_key)
        envelope_error = None
    except VerificationError as err:
        ok = False
        envelope_error = f"envelope: {err}"
        lines.append(envelope_error)
    try:
        bundle = json.loads(envelope.artifact)
    except ValueError:
        bundle = None
    check = check_evidence_file(bundle)
    detail["checks"] = [(c.name, c.status, c.plain) for c in check.checks]
    if check.verdict == "VALID":
        lines.append(f"{len(check.records)} records, both halves: ids, signatures, checkpoint and log proofs all pass")
    else:
        ok = False
        lines += [f"bundle: {c.plain}" for c in check.checks if c.status != "pass"]
    if isinstance(bundle, dict) and check.kind_ok:
        cose = bundle["checkpoint"]["cose"]
        cose = base64.urlsafe_b64decode(cose + "=" * (-len(cose) % 4))
        if hashlib.sha256(cose).hexdigest() != envelope.anchor_digest or check.checkpoint.get("key_id") != pinned_key:
            ok = False
            lines.append("the bundle's checkpoint is not the one the envelope names, or not the party's key")
        signatures = {r.capsule_id: r.signature for r in check.records}
        halves = []
        for record in bundle["records"]:
            owner = next((n for n, k in keys.items() if k == record.get("key_id")), None)
            if owner is None:
                ok = False
                lines.append(f"record {short(record['capsule_id'])} is signed by a key no party pinned")
            disclosed = (bundle.get("disclosures") or {}).get(record["capsule_id"], {}).get("agent_input")
            halves.append({"owner": owner, "record": record, "disclosed": disclosed,
                           "signature": signatures.get(record["capsule_id"])})
        detail["halves"] = halves
    if envelope_error is None:
        lines.append(f"signed by the {party} key, in answer to this request")
    return Verdict(party, "bundle", ok, lines, detail)


def verify_refusal_reply(party: str, reply: bytes, request_bytes: bytes, pinned_key: str) -> Verdict:
    """A signed refusal is an answer, not a failure: it holds when it is
    signed by the party's pinned key over this request's digest."""
    try:
        refusal = parse_reply(reply)
    except VerificationError as err:
        return Verdict(party, "refusal", False, [f"the reply cannot be read: {err}"])
    if not isinstance(refusal, Refusal):
        return Verdict(party, "refusal", False, ["expected a refusal"])
    checked = check_refusal(refusal.to_dict())
    signed = verify_refusal_offline(refusal)
    ours = refusal.key_id == pinned_key and refusal.request_digest == request_digest(request_bytes)
    state = record_outcome("refusal", window_open=False, refusal=checked)
    ok = signed and ours and state == "refusal"
    line = (f"{refusal.reason}, signed by the {party} key: an answer, not a failure"
            if ok else f"refusal does not hold: outcome {state}, key and request match: {ours}")
    return Verdict(party, "refusal", ok, [line], {"refusal": refusal.to_dict()})


def record_absence(auditor: Party, party: str, request_bytes: bytes) -> Verdict:
    """Nothing came back before the window closed: the auditor seals its own
    record that nothing arrived."""
    state = record_outcome("nothing", window_open=False)
    capsule = auditor.seal({"responder": party, "request_digest": request_digest(request_bytes),
                            "outcome": state}, "evidence_request_outcome")
    return Verdict(party, "recorded_absence", state == "recorded_absence",
                   ["nothing arrived; the auditor seals its own record of that"],
                   {"capsule_id": capsule.capsule_id})


# --- SHOW ---------------------------------------------------------------------------

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Order {order}: two halves, three answers</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#1b1f24}}
h1{{font-size:1.4rem}} h2{{font-size:1.1rem;margin-top:2rem}}
.cols{{display:grid;grid-template-columns:1fr 1fr;gap:1rem}}
@media (max-width:40rem){{.cols{{grid-template-columns:1fr}}}}
.card{{border:1px solid #d0d7de;border-radius:8px;padding:1rem}}
.ok{{color:#1a7f37;font-weight:600}} .bad{{color:#cf222e;font-weight:600}} .muted{{color:#57606a}}
code{{font-size:12px;word-break:break-all}} table{{border-collapse:collapse}}
td{{padding:2px 8px 2px 0;vertical-align:top}}
</style></head><body>
<h1>Order {order}: two halves, three answers</h1>
<p>Verdict: {verdict}. Checked offline by the auditor, trusting no sender: only the keys it pinned for each party.</p>
<h2>The two halves (from the buyer's bundle)</h2>
<div class="cols">{halves}</div>
<h2>The three answers</h2>
<div class="cols">{answers}</div>
<h2>What was checked</h2>
<table>{checks}</table>
<p class="muted">No witness is configured in this example, so no witness receipt is checked; each log's checkpoint
is signed by its own key. Records are signed and digest-committed, not encrypted.</p>
</body></html>
"""


def esc(value) -> str:
    return html.escape(str(value))


def mark(ok: bool, yes: str, no: str) -> str:
    return f'<span class="ok">{esc(yes)}</span>' if ok else f'<span class="bad">{esc(no)}</span>'


def render(path: Path, verdicts: list, ok: bool) -> None:
    bundle = verdicts[0]
    halves = []
    for half in bundle.detail.get("halves", []):
        rec = half["record"]
        rows = "".join(f"<tr><td>{esc(k)}</td><td>{esc(v if isinstance(v, str) else json.dumps(v))}</td></tr>"
                       for k, v in (half["disclosed"] or {}).items())
        action = str(rec.get("action_id", "")).split("/")[0]
        halves.append(
            f'<div class="card"><b>{esc(half["owner"] or "unknown key")}</b>: {esc(action)}'
            f'<table>{rows}</table>'
            f'<p>signature: {mark(half["signature"] == "authored", "checks", str(half["signature"]))}<br>'
            f'capsule_id <code>{esc(rec["capsule_id"])}</code><br>key_id <code>{esc(rec.get("key_id"))}</code><br>'
            f'<span class="muted">{esc(rec.get("timestamp"))}</span></p></div>')
    if not halves:
        halves.append(f'<div class="card"><span class="bad">No halves shown: {esc("; ".join(bundle.lines))}</span></div>')
    answers = []
    for v in verdicts:
        body = "<br>".join(esc(line) for line in v.lines)
        if v.answer == "refusal" and "refusal" in v.detail:
            r = v.detail["refusal"]
            body += (f'<br>issued {esc(r["issued_at"])}'
                     f'<br>request_digest <code>{esc(r["request_digest"])}</code><br>key_id <code>{esc(r["key_id"])}</code>')
        if v.answer == "recorded_absence":
            body += f'<br>the auditor\'s record: capsule_id <code>{esc(v.detail["capsule_id"])}</code>'
        label = {"bundle": "a bundle it can verify", "refusal": "a signed refusal",
                 "recorded_absence": "a recorded absence"}[v.answer]
        answers.append(f'<div class="card"><b>{esc(v.party)}</b>: {esc(label)}<br>'
                       f'{mark(v.ok, "holds", "does not hold")}<br>{body}</div>')
    checks = "".join(f"<tr><td>{mark(s != 'fail', s.upper(), s.upper())}</td><td>{esc(plain)}</td></tr>"
                     for _, s, plain in bundle.detail.get("checks", []))
    page = PAGE.format(order=ORDER, verdict=mark(ok, "VALID", "INVALID"), halves="".join(halves),
                       answers="".join(answers), checks=checks)
    path.write_text(page, encoding="utf-8")


# --- run ----------------------------------------------------------------------------


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--tamper", action="store_true", help="change one byte of the bundle in transit")
    parser.add_argument("--out", help="directory to write into (default: a new temporary directory)")
    args = parser.parse_args(argv)
    # No witness: checkpoints form locally and nothing is sent anywhere.
    # capsule-emit reads these on every seal() and push().
    os.environ["CAPSULE_WITNESS"] = "stub"
    os.environ.pop("CAPSULE_WITNESS_URL", None)
    workdir = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="five-minute-"))
    workdir.mkdir(parents=True, exist_ok=True)

    buyer, seller, (placed, accepted) = record(workdir)
    auditor = Party("auditor.example", workdir / "auditor-log")
    print(f"RECORD  buyer and seller each seal their half of {ORDER}, each under its own Ed25519 key")
    print(f"  buyer   place_order   {short(placed.capsule_id)}  key {short(buyer.signer.key_id)}")
    print(f"  seller  accept_order  {short(accepted.capsule_id)}  key {short(seller.signer.key_id)}"
          "  cites the buyer's half")
    print("  each keeps the other's signed half in its own log (bilateral attestation)")

    # The auditor knows each party's public key from the order's terms, not
    # from anything a reply says.
    keys = {"buyer.example": buyer.signer.key_id, "seller.example": seller.signer.key_id}
    request = jcs({"subject": {"correlation": ORDER}, "coverage": {"min_freshness": 1},
                   "nonce": secrets.token_hex(16)})
    buyer_reply = respond(buyer, request, discloses=True)
    seller_reply = respond(seller, request, discloses=False)
    if args.tamper:
        buyer_reply = tamper_one_byte(buyer_reply)
    print()
    print(f"ASK     the auditor sends one Evidence Request (correlation {ORDER}) to each party")
    print("  buyer   -> a bundle" + ("  (one byte changed in transit)" if args.tamper else ""))
    print("  seller  -> a signed refusal")
    print("  carrier -> nothing before the window closed")

    verdicts = [
        verify_bundle_reply("buyer", buyer_reply, request, keys["buyer.example"], keys),
        verify_refusal_reply("seller", seller_reply, request, keys["seller.example"]),
        record_absence(auditor, "carrier", request),
    ]
    ok = all(v.ok for v in verdicts)
    print()
    print("VERIFY  offline, trusting no sender")
    for v in verdicts:
        status = {"bundle": "VALID" if v.ok else "INVALID", "refusal": "SIGNED REFUSAL" if v.ok else "INVALID",
                  "recorded_absence": "RECORDED ABSENCE"}[v.answer]
        status = f"{status:<18}"
        print(f"  {v.party:<8}{green(status) if v.ok else red(status)}{v.lines[0]}")
        for line in v.lines[1:]:
            print(f"  {'':<26}{line}")

    page = workdir / "five-minute.html"
    render(page, verdicts, ok)
    print()
    print("SHOW    both halves, the refusal and what was checked, in one local page:")
    print(f"  {page.resolve()}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
