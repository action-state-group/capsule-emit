# SPDX-License-Identifier: Apache-2.0
"""Write the disclosure pack profile v0 vectors (docs/disclosure-pack-profile-v0.md).

    python3 testdata/disclosure-pack/generate.py testdata/disclosure-pack

Expected results are written here by hand from the profile; only digests and
signatures are computed. The signing seeds are public test values. Needs
``cryptography`` and ``rfc8785``.
"""
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT = Path(sys.argv[1])

STRANGER = ["checkpoints", "checkpoint_range", "history_card/1", "history_card/2"]
BASELINE = ["amounts", "counterparty_identities", "exact_timestamps", "free_text", "other_customers",
            "payload_content", "reasoning"]
PERSON_ADDS = ["name", "contact", "asked_of_you_log", "shop_purchases", "pre_book_history"]
COUNTERPARTY = ["record", "exchange", "correlation", "deal_half", "adjudication"]
# The definition documents these vectors treat as held (Mesh's exchange_corroboration/1,
# service_history/3 and /4), and one well-formed digest nothing resolves.
# Each is the SHA-256 of the JCS form of the named file in Mesh-LLM/capsules-plugin at
# 3398f9774190cbae6c7e2d1a5af00d54d6b809f5.
CORROBORATION = "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8"
SERVICE_3 = "1021d0c12dbea1c1ff288edc30d4f05197c64e7615796f41d17ade7467ea5780"
SERVICE_4 = "33321827c0e8678cc16cd41f54e9e6bcb0f9d9dcd71e4d4019c39ecbdf6a3d3b"
UNRESOLVED = "ab" * 32
KNOWN = [{"digest": d, "definition": f"Mesh-LLM/capsules-plugin derivations/{f}"}
         for d, f in [(CORROBORATION, "exchange-corroboration-1.json"), (SERVICE_3, "service-history-3.json"),
                      (SERVICE_4, "service-history-4.json")]]


def budget(asks=None, shared=None):
    b = {"asks": asks, "per": "P7D", "placeholder": True}
    return b if shared is None else {**b, "shared": shared}


PERSON = {
    "profile": "disclosure-pack/0",
    "baseline": "disclosure-baseline@1",
    "private": BASELINE + PERSON_ADDS,
    "tiers": {
        "stranger": {"answers": STRANGER, "budget": budget(3, True)},
        "identified": {"answers": ["standard_history/5"], "budget": budget()},
        "counterparty": {"answers": COUNTERPARTY, "budget": budget()},
        "under_contract": {"answers": []},
    },
    "judged": [],
    "max_request_bytes": 65536,
}


def edit(base, fn):
    m = copy.deepcopy(base)
    fn(m)
    return m


def put(*path):
    """An edit that sets path[-1] at path[:-1]."""
    def fn(m):
        for k in path[:-2]:
            m = m[k]
        m[path[-2]] = path[-1]
    return fn


def drop(*path):
    def fn(m):
        for k in path[:-1]:
            m = m[k]
        del m[path[-1]]
    return fn


NODE = edit(PERSON, put("private", BASELINE))
NODE["tiers"]["stranger"]["budget"] = budget()
NODE["tiers"]["identified"]["answers"] = [CORROBORATION]


def valid(name, member, adoptable=True, why=None):
    case = {"name": name, "adoptable": adoptable, "member": member}
    return case if why is None else {**case, "why": why}


VALID = [
    valid("person default", PERSON),
    valid("node default", NODE),
    valid("narrowed, with holder settings", edit(PERSON, lambda m: (
        m["private"].append("delivery_address"),
        m["tiers"]["counterparty"].update(answers=["record"]),
        m.update(settings={"window": "3", "round": 2})))),
    valid("goose lists history_card/2 only", edit(PERSON, put("tiers", "stranger", "answers", ["history_card/2"]))),
    valid("past the answer size limit", edit(PERSON, put("tiers", "stranger", "answers",
                                                         ["checkpoint_range", "history_card/2"]))),
    valid("known definition digests", edit(NODE, put("tiers", "identified", "answers",
                                                     [CORROBORATION, SERVICE_3, SERVICE_4]))),
    valid("unresolved definition digest", edit(NODE, put("tiers", "identified", "answers", [UNRESOLVED])),
          False, "a signer or adopter refuses a digest whose definition it does not hold"),
    valid("a judged row", edit(PERSON, put("judged", [{"id": "purpose-fits-ask", "pack": "example-judge",
                                                       "version": "0.1.0", "digest": "cd" * 32}])),
          False, "no responder can run a row yet"),
    valid("under_contract listed, with its budget", edit(PERSON, put("tiers", "under_contract",
                                                                      {"answers": ["range"], "budget": budget()})),
          False, "evidence_obligations is not specified yet, so under_contract is signed empty"),
    valid("empty under_contract with a budget", edit(PERSON, put("tiers", "under_contract",
                                                                 {"answers": [], "budget": budget()}))),
    valid("unlimited stranger budget without shared", edit(PERSON, put("tiers", "stranger", "budget", budget()))),
]


def refused(name, at, fn, base=PERSON):
    return {"name": name, "at": at, "member": edit(base, fn)}


S = ("tiers", "stranger")
REFUSED = [
    refused("another profile token", "profile", put("profile", "disclosure-pack/1")),
    refused("another baseline", "baseline", put("baseline", "disclosure-baseline@2")),
    *[refused(f"private without {c}", "private", lambda m, c=c: m["private"].remove(c)) for c in BASELINE],
    refused("a private class listed twice", "private", lambda m: m["private"].append("amounts")),
    refused("an unknown member", "", put("never", [])),
    refused("no tiers", "", drop("tiers")),
    refused("no max_request_bytes", "", drop("max_request_bytes")),
    refused("a fifth tier", "tiers", put("tiers", "peers", {"answers": []})),
    refused("no under_contract tier", "tiers", drop("tiers", "under_contract")),
    refused("record for strangers", "tiers/stranger/answers", lambda m: m["tiers"]["stranger"]["answers"].append("record")),
    refused("record for the identified", "tiers/identified/answers",
            lambda m: m["tiers"]["identified"]["answers"].append("record")),
    refused("standard_history/1 is retired", "tiers/identified/answers",
            lambda m: m["tiers"]["identified"]["answers"].append("standard_history/1")),
    refused("a digest for strangers", "tiers/stranger/answers",
            lambda m: m["tiers"]["stranger"]["answers"].append(CORROBORATION)),
    refused("a short digest", "tiers/identified/answers",
            put("tiers", "identified", "answers", ["ab" * 31])),
    refused("range for a counterparty", "tiers/counterparty/answers",
            lambda m: m["tiers"]["counterparty"]["answers"].append("range")),
    refused("record under contract", "tiers/under_contract/answers",
            put("tiers", "under_contract", {"answers": ["record"], "budget": budget()})),
    refused("an answer listed twice", "tiers/stranger/answers",
            lambda m: m["tiers"]["stranger"]["answers"].append("checkpoints")),
    refused("no stranger budget", "tiers/stranger", drop(*S, "budget")),
    refused("under_contract answers without a budget", "tiers/under_contract",
            put("tiers", "under_contract", {"answers": ["range"]})),
    refused("a budget without placeholder", "tiers/stranger/budget", drop(*S, "budget", "placeholder")),
    refused("placeholder false", "tiers/counterparty/budget",
            put("tiers", "counterparty", "budget", "placeholder", False)),
    refused("a finite stranger budget without shared", "tiers/stranger/budget", drop(*S, "budget", "shared")),
    refused("a stranger budget that is not shared", "tiers/stranger/budget", put(*S, "budget", "shared", False)),
    refused("shared above the stranger tier", "tiers/identified/budget",
            put("tiers", "identified", "budget", "shared", True)),
    refused("negative asks", "tiers/stranger/budget/asks", put(*S, "budget", "asks", -1)),
    refused("a zero period", "tiers/stranger/budget/per", put(*S, "budget", "per", "PT0S")),
    refused("a period with a trailing newline", "tiers/stranger/budget/per", put(*S, "budget", "per", "P7D\n")),
    refused("a period in other digits", "tiers/stranger/budget/per", put(*S, "budget", "per", "P\u0661D")),
    refused("asks past 2^53-1", "tiers/stranger/budget/asks", put(*S, "budget", "asks", 2**53)),
    refused("a digest with a trailing newline", "tiers/identified/answers",
            put("tiers", "identified", "answers", [CORROBORATION + "\n"])),
    refused("a period in weeks", "tiers/stranger/budget/per", put(*S, "budget", "per", "P1W")),
    refused("no request bytes", "max_request_bytes", put("max_request_bytes", 0)),
    refused("a judged row without a digest", "judged/0",
            put("judged", [{"id": "purpose-fits-ask", "pack": "example-judge", "version": "0.1.0"}])),
]


# Digests: a signed file, the same member re-signed by another key, and one member changed.
def signed(seed, member):
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    key_id = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    doc = {"profile": "disclosure-policy/0", "key_id": key_id, "policy": member}
    value = base64.urlsafe_b64encode(key.sign(rfc8785.dumps(doc))).rstrip(b"=").decode()
    doc["sig"] = {"alg": "Ed25519", "canon": "jcs", "value": value}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def sha(octets):
    return hashlib.sha256(octets).hexdigest()


FILES = {"base.json": (1, PERSON), "resigned.json": (2, PERSON),
         "changed.json": (1, edit(PERSON, put("max_request_bytes", 32768)))}
DIGESTS = []
(OUT / "digests").mkdir(parents=True, exist_ok=True)
for name, (seed, member) in FILES.items():
    octets = signed(seed, member)
    (OUT / "digests" / name).write_bytes(octets)
    DIGESTS.append({"file": f"digests/{name}", "file_digest": sha(octets), "policy_digest": sha(rfc8785.dumps(member))})


# The earlier shapes, and what profile section 7 says each member states.
def mesh(**over):
    return {"advertise_evidence_requests": "off", "share_adjudications": "deliver_to_subjects",
            "share_exchange_corroboration": "on", "share_history_segments": "counterparties",
            "share_record_at_completion": "counterparty", "share_standard_history": "off",
            "stranger_safe": STRANGER, **over}


def share_policy(**over):
    return {"record_at_completion": "counterparty", "history_segments": "counterparties",
            "adjudications": "deliver_to_subjects", **over}


NEVER = ["name", "contact", "items", "amounts_beyond_bands", "counterparties_except_to_themselves", "messages",
         "rules", "asked_of_you_log", "shop_purchases", "pre_book_history", "forum_exception_holders_own_copy_only"]


def disclosure(name, holder, **over):
    p = {"name": name, "holder": holder, "round": 0, "standard_history": "on", "window": "3", "staple": "off",
         "more_than_standard": "ask_me", "receipt": "always", "unsigned_asks_per_week": 3, "under_contract": "none",
         "asked_log_retention_days": 0, "never": NEVER}
    if holder == "node":
        p.update(window="12", staple="on", more_than_standard="operator_decides", unsigned_asks_per_week=0)
    return {**p, **over}


ALL_RECORDS = ["record", "exchange", "correlation"]


def shape(name, policy, **reads):
    return {"name": name, "policy": policy, "policy_digest": sha(rfc8785.dumps(policy)), "reads": reads}


def person_reads(budget_asks, name="evidencebook default v1", holder="person"):
    held = disclosure(name, holder)
    return {"settings": {k: held[k] for k in ["name", "holder", "round", "window", "staple", "more_than_standard",
                                              "receipt", "asked_log_retention_days"]},
            "private_adds": PERSON_ADDS, "stranger_budget": budget(budget_asks, True) if budget_asks else budget(),
            "identified": ["standard_history/5"], "counterparty": ["deal_half"], "under_contract": []}


SHAPES = [
    shape("mesh plugin default", mesh(), stranger=STRANGER, identified=[CORROBORATION],
          counterparty=ALL_RECORDS + ["deal_half", "adjudication", CORROBORATION],
          kept_as_settings=["advertise_evidence_requests"]),
    shape("mesh plugin, all off", mesh(share_history_segments="off", share_record_at_completion="off",
                                       share_adjudications="off", share_exchange_corroboration="off"),
          stranger=STRANGER, identified=[], counterparty=[CORROBORATION], kept_as_settings=["advertise_evidence_requests"]),
    shape("capsule-cli", {"stranger_safe": ["history_card/2"]}, stranger=["history_card/2"]),
    shape("capsule-cli with the deal half", {"stranger_safe": ["history_card/2"], "share_deal_half": "counterparty"},
          stranger=["history_card/2"], counterparty=["deal_half"]),
    shape("goose example", {"stranger_safe": ["history_card/2"], "share_deal_file": "counterparty"},
          stranger=["history_card/2"], counterparty=["deal_half"]),
    # A node join.sh makes is answered by `capsulectl book respond`, which has no
    # standard-history source, so it lists none, though the setting defaults to on
    # (section 7).
    shape("loop join.sh default SharePolicy", share_policy(), identified=[],
          counterparty=ALL_RECORDS + ["deal_half", "adjudication"]),
    shape("SharePolicy set to peers", share_policy(history_segments="peers", standard_history="off"), identified=[],
          counterparty=ALL_RECORDS + ["deal_half", "adjudication"], narrowed=["history_segments"]),
    shape("SharePolicy all off", share_policy(history_segments="off", record_at_completion="off",
                                              adjudications="off", standard_history="off"),
          identified=[], counterparty=[]),
    shape("DisclosurePolicy person default", disclosure("evidencebook default v1", "person"), **person_reads(3)),
    shape("DisclosurePolicy sealed under the earlier default name", disclosure("Action State default v1", "person"),
          **person_reads(3, "Action State default v1")),
    shape("DisclosurePolicy node default", disclosure("evidencebook default v1", "node"),
          **person_reads(0, holder="node")),
    shape("DisclosurePolicy named_by_contract", disclosure("evidencebook default v1", "person",
                                                           under_contract="named_by_contract"), **person_reads(3)),
]


# policy_mismatch cases (profile section 6). `retained` is what the asker kept at ask time.
PLUGIN_SUBJECTS = ["checkpoints", "checkpoint_range", "full_history", "record", "exchange", "correlation"]
H = "ab" * 32


def retained(policy, subjects=PLUGIN_SUBJECTS):
    return {"policy_digest": sha(signed(1, policy)), "subjects": subjects, "policy": policy}


def request(form, value=None, derivation=None, v1=False):
    r = {"subject": {form: value}, "coverage": {"min_freshness": 1}}
    if derivation:
        r["derivation"] = derivation
    if v1:
        r["profile"] = "evidence-interop/1"
    return r


def held(counterparty="asker", signed_by="responder", record=H):
    return {"record": record, "signed_by": signed_by, "counterparty": counterparty}


PIN = "ef" * 32
LOG = "1a" * 32  # the log of the checkpoint the retained commitment carries


def of_log(kept, log_id=LOG):
    return {**kept, "log_id": log_id}


def pinned(req, checkpoint=PIN):
    return {**req, "coverage": {"expected_pin": checkpoint}}


def signed_checkpoint(signed_by="responder", checkpoint=PIN, log_id=LOG):
    return {"checkpoint": checkpoint, "signed_by": signed_by, "log_id": log_id}


def case(name, kept, req, reason, expect, **evidence):
    c = {"name": name, "retained": kept, "request": req, "reason": reason, "expect": expect}
    if expect == "MISMATCH":  # the finding names the policy file in force at ask time
        c["finding"] = {"policy_digest": kept["policy_digest"]}
    if evidence:
        c["evidence"] = evidence
    return c


P = retained(mesh())
PAST_CAP = retained(mesh(stranger_safe=["history_card/2", "checkpoint_range"]),
                    ["checkpoint_range", "full_history", "record", "exchange", "correlation"])
OFF = retained(mesh(share_history_segments="off"), ["checkpoints", "checkpoint_range", "full_history"])
CARD = request("full_history", derivation="history_card/1")
CARD_V1 = request("full_history", derivation="history_card/1", v1=True)
CHECKS = []
for reason in ["derivation_unsupported", "no_such_subject"]:
    CHECKS += [
        case(f"plugin: history_card/1 withheld ({reason})", P, CARD, reason, "MISMATCH"),
        case(f"plugin: checkpoints withheld ({reason})", P, request("checkpoints"), reason, "MISMATCH"),
        case(f"plugin: history_card/1 over checkpoints withheld ({reason})", P,
             request("checkpoints", derivation="history_card/1"), reason, "MISMATCH"),
    ]
CHECKS += [
    case("plugin: a checkpoint range withheld", P, request("checkpoint_range", [0, 1]), "derivation_unsupported",
         "MISMATCH"),
    case("plugin: past the size limit, a range is still held to", PAST_CAP, request("checkpoint_range", [0, 1]),
         "derivation_unsupported", "MISMATCH"),
    case("plugin: past the size limit, checkpoints are no longer answered", PAST_CAP, request("checkpoints"),
         "no_such_subject", "MATCH"),
]
# policy_declined does not say why under any member shape (evidencebook#1559).
for reason, under_v1 in [("policy_declined", "NOT_CHECKED"), ("not_authorized", "MISMATCH")]:
    CHECKS += [
        case(f"plugin: {reason} under evidence-interop/0", P, CARD, reason, "NOT_CHECKED"),
        case(f"plugin: {reason} under evidence-interop/1", P, CARD_V1, reason, under_v1),
    ]
CHECKS += [
    case("plugin: policy_declined of a history card pinned to a checkpoint the responder signed", of_log(P),
         pinned(CARD_V1), "policy_declined", "MISMATCH", checkpoints=[signed_checkpoint()]),
    case("plugin: policy_declined, pinned, and the commitment shows no log", P, pinned(CARD_V1),
         "policy_declined", "NOT_CHECKED", checkpoints=[signed_checkpoint()]),
    case("plugin: policy_declined of a pinned checkpoint range", of_log(P),
         pinned(request("checkpoint_range", [0, 1], v1=True)), "policy_declined", "NOT_CHECKED",
         checkpoints=[signed_checkpoint()]),
    case("plugin: capacity_exceeded under /0", P, CARD, "capacity_exceeded", "NOT_CHECKED"),
    case("plugin: capacity_exceeded under /1", P, CARD_V1, "capacity_exceeded", "NOT_CHECKED"),
    case("plugin: request_unauthenticated blames the request", P, CARD_V1, "request_unauthenticated", "MATCH"),
    # Pinned and proven, so only the size limit keeps it from a MISMATCH.
    case("plugin: policy_declined of a request over the size limit", of_log(P),
         {**pinned(CARD_V1), "nonce": "x" * 16384}, "policy_declined", "NOT_CHECKED",
         checkpoints=[signed_checkpoint()]),
    case("plugin: a record refused under /1 depends on who asks", P, request("record", H, v1=True), "not_authorized",
         "NOT_CHECKED"),
    *[case(f"plugin: {r} blames the request", P, CARD, r, "MATCH")
      for r in ["request_malformed", "deadline_unmet", "coverage_unsatisfiable", "retention_expired"]],
    case("plugin: standard_history/1 is not stranger safe", P, request("full_history", derivation="standard_history/1"),
         "no_such_subject", "NOT_CHECKED"),
    case("plugin: a subject form the commitment does not answer", OFF, request("record", H), "no_such_subject", "MATCH"),
    case("plugin: no commitment held", None, CARD, "no_such_subject", "NOT_CHECKED"),
    case("plugin: whether a counterparty is answered", P, request("record", H), "no_such_subject", "NOT_CHECKED"),
]
SEG_OFF = retained(mesh(share_history_segments="off"))
SEG_PEERS = retained(mesh(share_history_segments="peers"), PLUGIN_SUBJECTS + ["range"])
EXCHANGE = request("exchange", H, v1=True)
CHECKS += [
    case("plugin: bodies shared with counterparties depend on who asks", P, EXCHANGE, "not_authorized", "NOT_CHECKED"),
    case("plugin: bodies given to no one", SEG_OFF, EXCHANGE, "not_authorized", "MATCH"),
    case("plugin: bodies given to no one, under /0", SEG_OFF, request("exchange", H), "not_authorized", "NOT_CHECKED"),
    case("plugin: a range goes to no one", SEG_PEERS, request("range", [0, 3], v1=True), "not_authorized", "MATCH"),
    case("plugin: a derivation has its own rules", SEG_OFF,
         request("correlation", H, CORROBORATION, v1=True), "not_authorized", "NOT_CHECKED"),
    case("plugin: a correlation without a derivation, bodies off", SEG_OFF, request("correlation", H, v1=True),
         "not_authorized", "MATCH"),
]

K = of_log(retained(PERSON))
REC = request("record", H, v1=True)
CHECKS += [
    case("counterparty of the subject: record refused", K, REC, "derivation_unsupported", "MISMATCH",
         authenticated=True, subject_records=[H], records=[held()]),
    case("counterparty of the subject: no_such_subject it signed", K, REC, "no_such_subject", "MISMATCH",
         authenticated=True, subject_records=[H], records=[held()], carriage_authenticated=True),
    # A request the asker signed but sent unauthenticated is answered as a stranger's (capsule-evidence#829).
    case("counterparty of the subject: no_such_subject it signed, the carriage did not authenticate", K, REC,
         "no_such_subject", "NOT_CHECKED", authenticated=True, subject_records=[H], records=[held()]),
    case("counterparty of one deal asks about another", K, REC, "no_such_subject", "NOT_CHECKED",
         authenticated=True, subject_records=[H], records=[held(record="cd" * 32)]),
    case("a subject naming two counterparties", K, request("correlation", H, v1=True), "no_such_subject",
         "NOT_CHECKED", authenticated=True, subject_records=[H, "cd" * 32],
         records=[held(), held("other", record="cd" * 32)]),
    case("a subject naming two counterparties is the identified tier", K, request("correlation", H, v1=True),
         "not_authorized", "MATCH", authenticated=True, subject_records=[H, "cd" * 32],
         records=[held(), held("other", record="cd" * 32)]),
    case("a record only the asker sealed", K, REC, "no_such_subject", "NOT_CHECKED", authenticated=True,
         subject_records=[H], records=[held(signed_by="asker")]),
    case("a subject the responder does not hold", K, REC, "no_such_subject", "NOT_CHECKED", authenticated=True,
         subject_records=[H], records=[]),
    # No v0 entry requires a purpose, so one given or not changes nothing.
    case("no purpose given, none required", K, REC, "derivation_unsupported", "MISMATCH", authenticated=True,
         subject_records=[H], records=[held()]),
    case("a purpose given, none required", K, {**REC, "purpose": "settle a dispute"}, "derivation_unsupported",
         "MISMATCH", authenticated=True, subject_records=[H], records=[held()]),
]
STD = request("full_history", derivation="standard_history/5", v1=True)
LIMITED = of_log(retained(edit(PERSON, put("tiers", "identified", "budget", budget(10)))))
CHECKS += [
    case("policy_declined under a finite budget (lost, delayed or refused at the limit)", LIMITED, STD,
         "policy_declined", "NOT_CHECKED", authenticated=True),
    case("policy_declined of standard_history/5, a derivation over records, under asks: null", K, pinned(STD), "policy_declined",
         "NOT_CHECKED", authenticated=True, checkpoints=[signed_checkpoint()]),
    case("policy_declined of a stranger tier answer, never counted", K, pinned(CARD_V1), "policy_declined",
         "MISMATCH", checkpoints=[signed_checkpoint()]),
    case("identified tier needs an authenticated request", K, STD, "derivation_unsupported", "MATCH"),
    case("a counterparty asks standard_history/1, which no tier lists", retained(edit(PERSON, put("tiers", "identified",
                                                                                         "answers", []))),
         request("full_history", derivation="standard_history/1", v1=True), "derivation_unsupported", "MATCH",
         authenticated=True, subject_records=[H], records=[held()]),
]
# A counterparty is answered Service History only where the member commits to it.
SERVES = of_log(retained(edit(PERSON, lambda m: m["tiers"]["counterparty"]["answers"].append(SERVICE_4))))
HISTORY = request("full_history", derivation=SERVICE_4, v1=True)
CHECKS += [
    case("a counterparty asks Service History the member lists", SERVES, HISTORY, "derivation_unsupported",
         "MISMATCH", authenticated=True, subject_records=[H], records=[held()]),
    case("a counterparty asks Service History the member does not list", K, HISTORY, "derivation_unsupported",
         "MATCH", authenticated=True, subject_records=[H], records=[held()]),
]
# policy_declined does not say why, so it is read as policy only when the asker's evidence leaves no
# other cause: a pin to a checkpoint the responder signed, on an ask that checkpoint always answers.
CHECKPOINTS = request("checkpoints", v1=True)
RANGE = request("checkpoint_range", [0, 1], v1=True)
HELD = {"checkpoints": [signed_checkpoint()]}
CHECKS += [
    case("policy_declined of checkpoints at a pin the responder signed", K, pinned(CHECKPOINTS), "policy_declined",
         "MISMATCH", **HELD),
    case("policy_declined of history_card/2 over checkpoints at a pin the responder signed", K,
         pinned(request("checkpoints", derivation="history_card/2", v1=True)), "policy_declined", "MISMATCH", **HELD),
    case("policy_declined of a pin the asker cannot show the responder signed", K, pinned(CHECKPOINTS, "cd" * 32),
         "policy_declined", "NOT_CHECKED", **HELD),
    case("policy_declined of a pin to a checkpoint another party signed", K, pinned(CHECKPOINTS), "policy_declined",
         "NOT_CHECKED", checkpoints=[signed_checkpoint("asker")]),
    case("policy_declined of a pin, with no checkpoint held", K, pinned(CHECKPOINTS), "policy_declined",
         "NOT_CHECKED"),
    case("policy_declined of a pin to an earlier log, after a window roll", of_log(K, "2b" * 32),
         pinned(CHECKPOINTS), "policy_declined", "NOT_CHECKED", **HELD),
    case("policy_declined of a pin, when the retained commitment shows no log", retained(PERSON), pinned(CHECKPOINTS),
         "policy_declined", "NOT_CHECKED", **HELD),
    case("policy_declined of a freshness floor the responder may be unable to meet", K, CHECKPOINTS,
         "policy_declined", "NOT_CHECKED", **HELD),
    case("policy_declined of a history card under a freshness floor", K, CARD_V1, "policy_declined", "NOT_CHECKED",
         **HELD),
    case("policy_declined of a checkpoint range, which may reach past the pin", K, pinned(RANGE), "policy_declined",
         "NOT_CHECKED", **HELD),
    case("policy_declined of a history card over a subject it does not answer", K,
         pinned(request("checkpoint_range", [0, 1], "history_card/1", v1=True)), "policy_declined", "NOT_CHECKED",
         **HELD),
    case("policy_declined of a record body, which the responder may not hold", K, pinned(REC), "policy_declined",
         "NOT_CHECKED", authenticated=True, subject_records=[H], records=[held()], **HELD),
    case("policy_declined of a request with both a pin and a freshness floor", K,
         {**CHECKPOINTS, "coverage": {"expected_pin": PIN, "min_freshness": 1}}, "policy_declined", "NOT_CHECKED",
         **HELD),
    # Member names are exact: the responder reads the floor, so a pin under another name proves nothing.
    case("policy_declined of a freshness floor beside a Coverage member naming a pin", K,
         {**CHECKPOINTS, "Coverage": {"expected_pin": PIN}}, "policy_declined", "NOT_CHECKED", **HELD),
    case("policy_declined of a pin beside a Coverage member, which is not the coverage", K,
         {**pinned(CHECKPOINTS), "Coverage": {"min_freshness": 1}}, "policy_declined", "MISMATCH", **HELD),
    case("policy_declined of checkpoints beside a Derivation member naming another answer", K,
         {**pinned(CHECKPOINTS), "Derivation": "standard_history/5"}, "policy_declined", "NOT_CHECKED",
         authenticated=True, **HELD),
    case("policy_declined of a pinned history card a finite budget counts", LIMITED, pinned(CARD_V1),
         "policy_declined", "NOT_CHECKED", authenticated=True, **HELD),
]
# A definition may require policy_declined for a request it does not serve (Service History: no pin,
# a subject other than full_history, a pin off a period boundary), and the check reads no definition.
COUNTERPARTY_OF = {"authenticated": True, "subject_records": [H], "records": [held()]}
CHECKS += [
    case("Service History declined: asked with a freshness floor, not a pin", SERVES, HISTORY, "policy_declined",
         "NOT_CHECKED", **COUNTERPARTY_OF),
    case("Service History declined: a subject other than full_history", SERVES,
         pinned(request("checkpoints", derivation=SERVICE_4, v1=True)), "policy_declined", "NOT_CHECKED",
         **COUNTERPARTY_OF, **HELD),
    case("Service History declined: a pin off a period boundary", SERVES, pinned(HISTORY), "policy_declined",
         "NOT_CHECKED", **COUNTERPARTY_OF, **HELD),
]
BEFORE, AFTER = retained(PERSON), retained(edit(PERSON, put("tiers", "identified", "answers", [])))
CHECKS += [
    case("policy changed later: the ask made before it", BEFORE, STD, "derivation_unsupported", "MISMATCH",
         authenticated=True),
    case("policy changed later: the ask made after it", AFTER, STD, "derivation_unsupported", "MATCH",
         authenticated=True),
    case("a judged row that could cap the request", retained(VALID[7]["member"]), STD, "derivation_unsupported",
         "NOT_CHECKED", authenticated=True),
    case("an earlier shape above the stranger tier", retained({"stranger_safe": ["history_card/2"],
                                                              "share_deal_file": "counterparty"}),
         REC, "not_authorized", "NOT_CHECKED", authenticated=True, subject_records=[H], records=[held()]),
    case("a definition digest the checker holds", retained(NODE),
         request("correlation", H, CORROBORATION, v1=True), "derivation_unsupported", "MISMATCH",
         authenticated=True),
    case("a definition digest the checker cannot resolve",
         retained(edit(NODE, put("tiers", "identified", "answers", [UNRESOLVED]))),
         request("full_history", derivation=UNRESOLVED, v1=True), "derivation_unsupported", "NOT_CHECKED",
         authenticated=True),
]

# A derivation that does not apply to the subject asked is promised by no policy, so a refusal of it
# withholds nothing (capsule-evidence#820): history cards answer full_history and checkpoints
# (ER -03 section 8.1), standard_history and Service History full_history, exchange_corroboration/1
# correlation, and a subject form's name sent as a derivation is no derivation. Every other
# definition digest a member may list is a Service History.
SUBJECT_VALUES = {"checkpoints": None, "checkpoint_range": [0, 1], "full_history": None, "record": H,
                  "exchange": H, "correlation": H, "range": [0, 3]}


def over(subject, derivation):
    return request(subject, SUBJECT_VALUES[subject], derivation, v1=True)


LISTS_ALL = of_log(retained(edit(edit(PERSON, lambda m: m["tiers"]["counterparty"]["answers"].extend(
    [SERVICE_3, SERVICE_4])), lambda m: m["tiers"]["identified"]["answers"].append(CORROBORATION)),
    list(SUBJECT_VALUES)))
APPLIES = [
    ("history_card/1", "history_card/1", ["full_history", "checkpoints"]),
    ("history_card/2", "history_card/2", ["full_history", "checkpoints"]),
    ("standard_history/5", "standard_history/5", ["full_history"]),
    ("exchange_corroboration/1", CORROBORATION, ["correlation"]),
    ("service_history/3", SERVICE_3, ["full_history"]),
    ("service_history/4", SERVICE_4, ["full_history"]),
    ("the subject form name record", "record", []),
    ("the subject form name checkpoint_range", "checkpoint_range", []),
    ("the answer name deal_half", "deal_half", []),
]
for label, derivation, applies in APPLIES:
    for subject in SUBJECT_VALUES:
        CHECKS.append(case(f"{label} over {subject}: {'withheld' if subject in applies else 'does not apply'}",
                           LISTS_ALL, over(subject, derivation), "derivation_unsupported",
                           "MISMATCH" if subject in applies else "MATCH", **COUNTERPARTY_OF))
CHECKS += [
    *[case(f"{card} over a checkpoint range, refused no_such_subject", K, over("checkpoint_range", card),
           "no_such_subject", "MATCH") for card in ["history_card/1", "history_card/2"]],
    # The same asks as the MISMATCH cases above of a record the responder signed, with a history card
    # on them: the card answers no record, so the responder must refuse it.
    *[case(f"counterparty of the subject: {card} over that record, refused {reason}", K,
           {**REC, "derivation": card}, reason, "MATCH", **COUNTERPARTY_OF)
      for card in ["history_card/1", "history_card/2"]
      for reason in ["no_such_subject", "derivation_unsupported"]],
    case("an earlier member: a subject form name sent as a derivation", P,
         request("checkpoints", derivation="checkpoint_range", v1=True), "derivation_unsupported", "MATCH"),
    case("exchange_corroboration/1 over full_history, which it does not answer", retained(NODE),
         request("full_history", derivation=CORROBORATION, v1=True), "derivation_unsupported", "MATCH",
         authenticated=True),
]
# An exchange or correlation names every record the responder holds for it, and a counterparty is
# answered only when all of them name it. The asker's list may leave one out, so a refusal that rests
# on that list is not checked (capsule-evidence#822). A record subject names itself, so it is held.
for subject in ["exchange", "correlation"]:
    CHECKS += [
        case(f"{subject}: {reason}, resting on the asker's own list of its records", K,
             request(subject, H, v1=True), reason, "NOT_CHECKED", **COUNTERPARTY_OF)
        for reason in ["not_authorized", "no_such_subject", "derivation_unsupported"]
    ]
# A refusal that depends on a signed tier needs the carriage to have authenticated the request, and
# where only a counterparty is answered, a record naming the asker in the log that answered, for
# not_authorized as for policy_declined (capsule-evidence#829).
IN_LOG = {"checkpoints": [signed_checkpoint()], "included": [{"record": H, "checkpoint": PIN}]}
CHECKS += [
    case("a record subject names itself: not_authorized to its counterparty is a withholding", K, REC,
         "not_authorized", "MISMATCH", **COUNTERPARTY_OF, **IN_LOG, carriage_authenticated=True),
    case("a record subject names itself: not_authorized, the carriage did not authenticate", K, REC,
         "not_authorized", "NOT_CHECKED", **COUNTERPARTY_OF, **IN_LOG),
    case("a record subject names itself: not_authorized, no record shown in the log that answered", K, REC,
         "not_authorized", "NOT_CHECKED", **COUNTERPARTY_OF, carriage_authenticated=True),
]
# A windowed responder knows an asker from one window's log, and counts it in that log's tier
# (capsule-evidence#789).
COUNTERPARTY_CARD = of_log(retained(edit(edit(PERSON, put("tiers", "stranger", "answers", ["checkpoints"])),
                                         put("tiers", "counterparty", "answers",
                                             COUNTERPARTY + ["history_card/2"]))))
CARD2 = request("full_history", derivation="history_card/2", v1=True)
CHECKS += [
    case("policy_declined of a card only a counterparty is answered: another window's record may prove it",
         COUNTERPARTY_CARD, pinned(CARD2), "policy_declined", "NOT_CHECKED", **COUNTERPARTY_OF, **HELD),
    case("not_authorized of a card only a counterparty is answered", COUNTERPARTY_CARD, CARD2, "not_authorized",
         "MISMATCH", **COUNTERPARTY_OF, **IN_LOG, carriage_authenticated=True),
    case("not_authorized of a card only a counterparty is answered, the carriage did not authenticate",
         COUNTERPARTY_CARD, CARD2, "not_authorized", "NOT_CHECKED", **COUNTERPARTY_OF, **IN_LOG),
    case("not_authorized of a card only a counterparty is answered, no record shown in the log that answered",
         COUNTERPARTY_CARD, CARD2, "not_authorized", "NOT_CHECKED", **COUNTERPARTY_OF, carriage_authenticated=True),
    case("derivation_unsupported of a card only a counterparty is answered", COUNTERPARTY_CARD, CARD2,
         "derivation_unsupported", "MISMATCH", **COUNTERPARTY_OF),
    case("policy_declined to a shown counterparty when the identified budget is finite", LIMITED, pinned(CARD_V1),
         "policy_declined", "NOT_CHECKED", **COUNTERPARTY_OF, **HELD),
    case("policy_declined to an unproven asker when the counterparty budget is finite",
         of_log(retained(edit(PERSON, put("tiers", "counterparty", "budget", budget(10))))), pinned(CARD_V1),
         "policy_declined", "NOT_CHECKED", authenticated=True, **HELD),
]

# The asker shows what puts the question past the windows (capsule-evidence#823): a record naming
# it is in the log that answered, under a checkpoint of that log the responder signed, and the
# carriage authenticated this request as it. Each case below removes one of the three things that
# have to hold: that record, that authentication, or no budget that could explain the refusal.
LATER = "cd" * 32  # a later checkpoint of the same log than the pinned one
COUNTERPARTY_CARD_BUDGETED = of_log(retained(edit(json.loads(json.dumps(COUNTERPARTY_CARD["policy"])),
                                                  put("tiers", "identified", "budget", budget(10)))))


def included(checkpoint=PIN, record=H):
    return [{"record": record, "checkpoint": checkpoint}]


def shown(name, expect, kept=COUNTERPARTY_CARD, checkpoints=None, carriage=True, inclusion=None):
    evidence = {**COUNTERPARTY_OF, "checkpoints": checkpoints or [signed_checkpoint()],
                "included": included() if inclusion is None else inclusion}
    if carriage:
        evidence["carriage_authenticated"] = True
    return case("a card only a counterparty is answered, " + name, kept, pinned(CARD2), "policy_declined",
                expect, **evidence)


CHECKS += [
    shown("its record is under the pinned checkpoint", "MISMATCH"),
    shown("its record is under a later checkpoint of the log that answered", "MISMATCH",
          checkpoints=[signed_checkpoint(), signed_checkpoint(checkpoint=LATER)], inclusion=included(LATER)),
    shown("no record is shown in the log", "NOT_CHECKED", inclusion=[]),
    shown("the carriage did not authenticate the request", "NOT_CHECKED", carriage=False),
    shown("the identified budget could explain it", "NOT_CHECKED", kept=COUNTERPARTY_CARD_BUDGETED),
    shown("its record is under a checkpoint of another log", "NOT_CHECKED",
          checkpoints=[signed_checkpoint(), signed_checkpoint(checkpoint=LATER, log_id="2b" * 32)],
          inclusion=included(LATER)),
    shown("its record is under a checkpoint the asker signed", "NOT_CHECKED",
          checkpoints=[signed_checkpoint(), signed_checkpoint("asker", checkpoint=LATER)],
          inclusion=included(LATER)),
    shown("its record is under a checkpoint the asker does not hold", "NOT_CHECKED", inclusion=included(LATER)),
    shown("the record in the log is not one naming the asker", "NOT_CHECKED",
          inclusion=included(record="12" * 32)),
]

# An identified-tier answer (standard_history/5) is refused the same way: a stranger is refused it
# honestly, so only an authenticated carriage makes it a broken promise. A refusal of what a stranger
# is answered, and derivation_unsupported, which the responder sends before it reads any tier, do not
# depend on the carriage; a derivation no policy promises over the subject withholds nothing either way.
CHECKS += [
    case("not_authorized of standard_history/5 to an identified asker", K, STD, "not_authorized", "MISMATCH",
         authenticated=True, carriage_authenticated=True),
    case("not_authorized of standard_history/5, the carriage did not authenticate", K, STD, "not_authorized",
         "NOT_CHECKED", authenticated=True),
    case("not_authorized of a stranger tier answer to a signed asker, the carriage not shown", K, CARD_V1,
         "not_authorized", "MISMATCH", authenticated=True),
    case("a derivation no policy promises over this subject, the carriage not shown", COUNTERPARTY_CARD,
         request("record", H, derivation="history_card/2", v1=True), "not_authorized", "MATCH", **COUNTERPARTY_OF),
]
# The same for an identified-tier answer refused with policy_declined: no counterparty record is
# needed, only the carriage.
IDENT_CARD = of_log(retained(edit(edit(PERSON, put("tiers", "stranger", "answers", ["checkpoints"])),
                                  put("tiers", "identified", "answers", ["standard_history/5", "history_card/2"]))))
CHECKS += [
    case("policy_declined of a card an identified asker is answered", IDENT_CARD, pinned(CARD2), "policy_declined",
         "MISMATCH", authenticated=True, carriage_authenticated=True, **HELD),
    case("policy_declined of a card an identified asker is answered, the carriage did not authenticate", IDENT_CARD,
         pinned(CARD2), "policy_declined", "NOT_CHECKED", authenticated=True, **HELD),
]


def write(name, doc):
    (OUT / name).write_text(json.dumps(doc, indent=1) + "\n")


write("members.json", {"valid": VALID, "refused": REFUSED})
write("digests.json", DIGESTS)
write("shapes.json", SHAPES)
write("check-cases.json", {"known_definitions": KNOWN, "cases": CHECKS})
