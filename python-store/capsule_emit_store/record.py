# SPDX-License-Identifier: Apache-2.0
"""Records: the header a book commits for each entry, and its vocabulary.

The header's JCS is what a record capsule commits (its
``agent_input_digest``), so every member here is fixed at commit. Member
names and omission rules are those of Go's ``evidencebook.Header``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .errors import InvalidError

__all__ = [
    "HEADER_VERSION",
    "EPISTEMIC_TYPES",
    "LINK_TYPES",
    "OBSERVED_EVENT",
    "PRODUCER_CLAIM",
    "DERIVED_METRIC",
    "ADJUDICATION",
    "CITES",
    "AVAILABLE",
    "COMMIT_ALG_NONCE256",
    "FIELD_NAME",
    "RECORD_TYPE_REQUEST",
    "RECORD_TYPE_REQUEST_ANSWERED",
    "RECORD_TYPE_RESPONSE",
    "RECORD_TYPE_ABSENCE",
    "RECORD_TYPE_INDEX_ROOT",
    "RECORD_TYPE_DISCLOSURE",
    "RECORD_TYPE_RETENTION_COMMITMENT",
    "Link",
    "Correlation",
    "Entry",
    "Header",
    "Record",
]

HEADER_VERSION = 1

OBSERVED_EVENT = "observed_event"
PRODUCER_CLAIM = "producer_claim"
DERIVED_METRIC = "derived_metric"
ADJUDICATION = "adjudication"
#: The closed epistemic_type set, in registry order (Evidence Layer §4.1).
EPISTEMIC_TYPES = (
    OBSERVED_EVENT,
    "system_of_record_fact",
    PRODUCER_CLAIM,
    "human_report",
    "semantic_judgment",
    DERIVED_METRIC,
    ADJUDICATION,
    "obligation_reference",
)

CITES = "cites"
#: The closed typed-link vocabulary, in registry order
#: (draft-mih-agent-evidence-layer-01, "Typed Links"). A store gives amends,
#: disputes and resolves no meaning: it admits them by token and target digest
#: only. The draft's resolves target rule (the target carries a disputes link
#: naming the same resolving process) is the reader's check, so admission is
#: not validation.
LINK_TYPES = (CITES, "adjudicates", "supersedes", "amends", "acknowledges", "rebuts", "disputes", "resolves", "closes")

AVAILABLE = "AVAILABLE"

# Record types this package writes itself; record_type is open vocabulary.
RECORD_TYPE_REQUEST = "evidence_request"
RECORD_TYPE_REQUEST_ANSWERED = "evidence_request_answered"
RECORD_TYPE_RESPONSE = "evidence_response"
RECORD_TYPE_ABSENCE = "recorded_absence"
RECORD_TYPE_INDEX_ROOT = "index_root"
RECORD_TYPE_DISCLOSURE = "disclosure"
RECORD_TYPE_RETENTION_COMMITMENT = "retention_commitment"

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")

#: The salted per-field commitment a header's field_commitments use
#: (agent-action-capsule spec/presentation-contract-v0.md §7.2):
#: ``lowercase_hex(SHA-256(JCS({"nonce": N, "text": T})))``, N 32 fresh
#: random bytes in lowercase hex per committed text.
COMMIT_ALG_NONCE256 = "sha256-jcs-nonce256"

#: The only clock and time rung a ``placement`` names (evidencebook#1325): the
#: caller stated the time, and a stated time is never witnessed.
PLACEMENT_CLOCK_STATED = "stated"
PLACEMENT_RUNG_SELF_ATTESTED = "self_attested"


_STRICT_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:(\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})\Z")


def _strict_time_ns(text: str) -> int | None:
    """The one syntax of a placement member's times in every implementation:
    an upper case T and Z (or a numeric offset), a "." fraction, no leap second."""
    from ._time import parse_rfc3339_ns

    m = _STRICT_TIME.match(text)
    if m is None or int(m.group(1)) > 59:
        return None
    return parse_rfc3339_ns(text)


def check_placement(committed_at: str, clock: str, time_rung: str, actual_commit_at: str) -> None:
    """Go's placement checks: the marker's two values, both times RFC 3339,
    and the actual commit not before the stated ``committed_at``."""
    if clock != PLACEMENT_CLOCK_STATED or time_rung != PLACEMENT_RUNG_SELF_ATTESTED:
        raise InvalidError(f"placement is {{clock {clock!r}, time_rung {time_rung!r}}}, not {{{PLACEMENT_CLOCK_STATED!r}, {PLACEMENT_RUNG_SELF_ATTESTED!r}}}")
    committed, actual = _strict_time_ns(committed_at), _strict_time_ns(actual_commit_at)
    if committed is None or actual is None:
        raise InvalidError(f"placement actual_commit_at {actual_commit_at!r} or committed_at {committed_at!r} is not an RFC 3339 time")
    if actual < committed:
        raise InvalidError(f"placement actual_commit_at {actual_commit_at} is before the stated committed_at {committed_at}")


def check_placed_records(placed_records: int, record_type: str, placed: bool, seq: int) -> None:
    """Go's rules: a Close is never placed; ``placed_records`` is a count on a
    Close only, never on a placed record, and fewer than the records before it."""
    if placed and record_type in ("close", "book_close"):
        raise InvalidError(f"a {record_type} is committed at the book's clock, never placed")
    if placed_records < 0 or (placed_records > 0 and (record_type != "close" or placed)):
        raise InvalidError("placed_records is a count on a Close only")
    if placed_records > 0 and placed_records >= seq:
        raise InvalidError(f"placed_records {placed_records} is more than the {seq - 1} records before the Close")
#: A field name: 1-56 of [a-z0-9_], starting with a letter or digit, so its
#: opening's original name, ``opening.<field>``, fits capsule-emit's 64.
FIELD_NAME = re.compile(r"[a-z0-9][a-z0-9_]{0,55}\Z")


@dataclass(frozen=True)
class Link:
    """A typed, directed reference to another record by its record id."""

    type: str
    target: str

    def value(self) -> dict:
        return {"type": self.type, "target": self.target}


@dataclass(frozen=True)
class Correlation:
    """The exchange correlation keys pairing two halves of one interaction."""

    exchange_id: str = ""
    request_digest: str = ""
    twin_bracket_id: str = ""

    def empty(self) -> bool:
        return not (self.exchange_id or self.request_digest or self.twin_bracket_id)

    def value(self) -> dict:
        out = {}
        for name in ("exchange_id", "request_digest", "twin_bracket_id"):
            if getattr(self, name):
                out[name] = getattr(self, name)
        return out


@dataclass(frozen=True)
class Entry:
    """What a caller asks the book to record. ``statement`` is a JSON value;
    ``payloads`` are octets the record commits by digest and the store keeps."""

    record_type: str
    epistemic_type: str
    event_time_claim: datetime | None = None
    payloads: tuple[bytes, ...] = ()
    links: tuple[Link, ...] = ()
    subject_ref: str = ""
    principal_ref: str = ""
    counterparty_ref: str = ""
    correlation: Correlation = field(default_factory=Correlation)
    statement: Any = None
    #: Texts the record commits field by field (Go ``Entry.Fields``): each
    #: becomes a salted ``sha256-jcs-nonce256`` commitment in the header's
    #: ``field_commitments`` and its opening an original of the record, so
    #: the text leaves only when disclosed.
    fields: dict[str, str] = field(default_factory=dict)
    #: Further top-level members of the record's Capsule, by name, each a
    #: JSON value (Go ``Entry.Members``): a profile's own member, such as the
    #: settlement leg draft-mih-agent-settlement-records puts there. The
    #: Capsule's id and signature cover them; the header does not, and a
    #: base-profile name is refused. Only a Capsule the book seals carries
    #: them: a caller-sealed record refuses them.
    members: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Header:
    """The durable, privacy-minimized record header (Evidence Layer §4)."""

    book_id: str
    seq: int
    record_type: str
    epistemic_type: str
    committed_at: str
    links: tuple[Link, ...] = ()
    event_time_claim: str = ""
    payload_commitments: tuple[str, ...] = ()
    retention_state: str = ""
    subject_ref: str = ""
    principal_ref: str = ""
    counterparty_ref: str = ""
    correlation: Correlation | None = None
    statement: Any = None
    v: int = HEADER_VERSION
    #: Salted per-field commitments, as ``(name, commitment)`` pairs in name
    #: order, under ``commit_alg`` (:data:`COMMIT_ALG_NONCE256`).
    field_commitments: tuple[tuple[str, str], ...] = ()
    commit_alg: str = ""
    #: The ``reproduction`` marker's clock (``"caller"``) of a reproduced
    #: scratch book (evidencebook#232), or ``""`` when absent. Part of the
    #: digested header: a reader that drops it would compute another identity.
    reproduction: str = ""
    #: The ``placement`` marker of a placed record (evidencebook#1325) as
    #: ``(clock, time_rung, actual_commit_at)``, or ``None`` when absent. Part of
    #: the digested header, like ``reproduction``.
    placement: tuple[str, str, str] | None = None
    #: On a Close only: how many records of its window carry a placement; zero
    #: (absent) when none.
    placed_records: int = 0

    def value(self) -> dict:
        """The header as a JSON value, members omitted as Go omits them."""
        out: dict[str, Any] = {
            "v": self.v,
            "book_id": self.book_id,
            "seq": self.seq,
            "record_type": self.record_type,
            "epistemic_type": self.epistemic_type,
            "committed_at": self.committed_at,
            "links": [link.value() for link in self.links],
        }
        for name in ("event_time_claim", "retention_state", "subject_ref", "principal_ref", "counterparty_ref"):
            if getattr(self, name):
                out[name] = getattr(self, name)
        if self.payload_commitments:
            out["payload_commitments"] = list(self.payload_commitments)
        if self.field_commitments:
            out["field_commitments"] = dict(self.field_commitments)
        if self.commit_alg:
            out["commit_alg"] = self.commit_alg
        if self.correlation is not None:
            out["correlation"] = self.correlation.value()
        if self.reproduction:
            out["reproduction"] = {"clock": self.reproduction}
        if self.placement is not None:
            out["placement"] = {"clock": self.placement[0], "time_rung": self.placement[1], "actual_commit_at": self.placement[2]}
        if self.placed_records:
            out["placed_records"] = self.placed_records
        if self.statement is not None:
            out["statement"] = self.statement
        return out

    @classmethod
    def from_value(cls, value: dict) -> Header:
        correlation = value.get("correlation")
        return cls(
            v=value.get("v", 0),
            book_id=value.get("book_id", ""),
            seq=value.get("seq", 0),
            record_type=value.get("record_type", ""),
            epistemic_type=value.get("epistemic_type", ""),
            committed_at=value.get("committed_at", ""),
            links=tuple(Link(link["type"], link["target"]) for link in value.get("links") or ()),
            event_time_claim=value.get("event_time_claim", ""),
            payload_commitments=tuple(value.get("payload_commitments") or ()),
            retention_state=value.get("retention_state", ""),
            subject_ref=value.get("subject_ref", ""),
            principal_ref=value.get("principal_ref", ""),
            counterparty_ref=value.get("counterparty_ref", ""),
            correlation=Correlation(**correlation) if correlation is not None else None,
            statement=value.get("statement"),
            field_commitments=tuple(sorted((value.get("field_commitments") or {}).items())),
            commit_alg=value.get("commit_alg", ""),
            reproduction=cls._reproduction_clock(value.get("reproduction")),
            placement=cls._placement(value.get("placement")),
            placed_records=value.get("placed_records", 0),
        )

    @staticmethod
    def _reproduction_clock(marker: Any) -> str:
        """The clock of a ``reproduction`` member; any other shape is refused,
        as Go and Rust refuse it, since dropping it would change the identity."""
        if marker is None:
            return ""
        if not isinstance(marker, dict) or set(marker) != {"clock"} or not isinstance(marker["clock"], str) or not marker["clock"]:
            raise InvalidError(f"reproduction {marker!r} is not {{\"clock\": ...}}")
        return marker["clock"]

    @staticmethod
    def _placement(marker: Any) -> tuple[str, str, str] | None:
        """The members of a ``placement``; any other shape is refused, since
        dropping it would change the identity."""
        if marker is None:
            return None
        names = ("clock", "time_rung", "actual_commit_at")
        if not isinstance(marker, dict) or set(marker) != set(names) or not all(isinstance(marker[n], str) for n in names):
            raise InvalidError(f"placement {marker!r} is not {{clock, time_rung, actual_commit_at}}")
        return (marker["clock"], marker["time_rung"], marker["actual_commit_at"])

    def links_to(self, link_type: str) -> list[str]:
        """The targets of every link of type ``link_type``."""
        return [link.target for link in self.links if link.type == link_type]

    def validate(self) -> None:
        if self.v != HEADER_VERSION:
            raise InvalidError(f"header version {self.v}")
        if not (self.book_id and self.seq and self.record_type and self.committed_at):
            raise InvalidError("book_id, seq, record_type and committed_at are required")
        if self.epistemic_type not in EPISTEMIC_TYPES:
            raise InvalidError(f"epistemic_type {self.epistemic_type!r} is not registered")
        if (self.payload_commitments or self.field_commitments) and self.retention_state != AVAILABLE:
            raise InvalidError("retention_state is required with payload_commitments or field_commitments")
        if bool(self.field_commitments) != bool(self.commit_alg):
            raise InvalidError("commit_alg is present exactly when field_commitments are")
        if self.reproduction and self.reproduction != "caller":
            raise InvalidError(f"reproduction clock {self.reproduction!r} is not 'caller'")
        if self.placement is not None:
            if self.reproduction:
                raise InvalidError("a record is placed or reproduced, not both")
            check_placement(self.committed_at, *self.placement)
        check_placed_records(self.placed_records, self.record_type, self.placement is not None, self.seq)
        if self.commit_alg and self.commit_alg != COMMIT_ALG_NONCE256:
            raise InvalidError(f"commit_alg {self.commit_alg!r} is not {COMMIT_ALG_NONCE256}")
        for name, digest in self.field_commitments:
            if not isinstance(name, str) or not FIELD_NAME.match(name) or not isinstance(digest, str) or not _HEX64.match(digest):
                raise InvalidError(f"field commitment {name!r} is not a field name with a lowercase SHA-256 digest")
        for digest in self.payload_commitments:
            if not _HEX64.match(digest):
                raise InvalidError(f"payload commitment {digest!r} is not a lowercase SHA-256 digest")
        for link in self.links:
            if link.type not in LINK_TYPES:
                raise InvalidError(f"link type {link.type!r} is not registered")
            if not isinstance(link.target, str) or not _HEX64.match(link.target):
                raise InvalidError(f"link target {link.target!r} is not a record id")
            if link.type == "adjudicates" and self.epistemic_type != ADJUDICATION:
                raise InvalidError("a record carrying an adjudicates link must have epistemic_type adjudication")


@dataclass(frozen=True)
class Record:
    """One committed entry: its identity (the record capsule's id, the value
    the log commits), its position, and its header."""

    record_id: str
    seq: int
    header: Header
