"""The time marker member of a record's Capsule (evidencebook#1330; Go
``TimeMarkerMember`` and ``ReadTimeMarker``).

A record's ``placement``, a Close's ``placed_records`` and a reproduced
record's ``reproduction`` live in its header, which a withheld bundle never
shows. The sealer copies them onto the Capsule itself, in the top-level
member :data:`TIME_MARKER_MEMBER`, which the Capsule id (so the Producer
Envelope signature) covers and every bundle carries. Its value is
``{"rule": 1}`` plus the markers the header carries: ``"placement": "stated"``,
``"placed_records": n`` (n >= 1), ``"reproduction": "caller"``.

``"rule": 1`` says the member is authoritative. A Capsule without the member
proves nothing: a record sealed before the rule keeps its markers only in its
header, so it is not :attr:`TimeMarker.known`, never "unmarked".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import InvalidError

TIME_MARKER_MEMBER = "evidence_time_marker"

# The largest integer every implementation reads exactly (2^53 - 1, the JCS limit).
_MAX_SAFE = 2**53 - 1
_KEYS = frozenset({"rule", "placement", "placed_records", "reproduction"})


@dataclass(frozen=True)
class TimeMarker:
    """What a Capsule's time marker member says. ``known`` is false when the
    Capsule has no member: nothing is then known about its record's time."""

    known: bool = False
    placed: bool = False
    placed_records: int = 0
    reproduced: bool = False


def time_marker_for(header: Any, rule: bool = False) -> dict | None:
    """The member's value for ``header``: every marker it carries. A header
    with none gets ``{"rule": 1}`` only when ``rule`` is set, and no member
    otherwise. A book's sealer always sets it (evidencebook#1336)."""
    if header.placement is None and not header.placed_records and not header.reproduction and not rule:
        return None
    member: dict = {"rule": 1}
    if header.placement is not None:
        member["placement"] = "stated"
    if header.placed_records:
        member["placed_records"] = header.placed_records
    if header.reproduction:
        member["reproduction"] = "caller"
    return member


def _is_int(value: Any) -> bool:
    # bool is an int in Python, and a JSON true is not a count.
    return isinstance(value, int) and not isinstance(value, bool)


def parse_time_marker(value: Any) -> TimeMarker:
    """Read a decoded member, refusing any shape no sealer writes."""
    w = TIME_MARKER_MEMBER
    if not isinstance(value, dict):
        raise InvalidError(f"{w} is not an object")
    for key in value:
        if key not in _KEYS:
            raise InvalidError(f"{w} has the unknown member {key!r}")
    if not _is_int(value.get("rule")) or value["rule"] != 1:
        raise InvalidError(f"{w} rule is not 1")
    placed = reproduced = False
    placed_records = 0
    if "placement" in value:
        if value["placement"] != "stated":
            raise InvalidError(f'{w} placement is not "stated"')
        placed = True
    if "reproduction" in value:
        if value["reproduction"] != "caller":
            raise InvalidError(f'{w} reproduction is not "caller"')
        reproduced = True
    if "placed_records" in value:
        n = value["placed_records"]
        if not _is_int(n) or not 1 <= n <= _MAX_SAFE:
            raise InvalidError(f"{w} placed_records is not a count of at least 1")
        placed_records = n
    # No header carries these together: a Close is never placed, and a
    # reproduction book takes no placed records.
    if placed and (reproduced or placed_records):
        raise InvalidError(f"{w} names markers no record carries together")
    return TimeMarker(True, placed, placed_records, reproduced)


def read_time_marker(capsule: Any) -> TimeMarker:
    """Read the member from a decoded Capsule. A Capsule without it returns
    the default marker (``known`` false), never "no markers"."""
    if not isinstance(capsule, dict) or TIME_MARKER_MEMBER not in capsule:
        return TimeMarker()
    return parse_time_marker(capsule[TIME_MARKER_MEMBER])


def _check_parts(marker: TimeMarker, placed: bool, placed_records: int, reproduced: bool) -> None:
    if marker.placed != placed or marker.placed_records != placed_records or marker.reproduced != reproduced:
        raise InvalidError(f"{TIME_MARKER_MEMBER} disagrees with the record header's placement, "
                           "placed_records or reproduction")


def check_time_marker_header(marker: TimeMarker, header: Any) -> None:
    """A member must say what the header it summarises says: the same
    markers, none more, none fewer."""
    _check_parts(marker, header.placement is not None, header.placed_records or 0, bool(header.reproduction))


def check_time_marker_value(marker: TimeMarker, header: dict) -> None:
    """The same check against a header read as members (a bundle's disclosed
    header)."""
    n = header.get("placed_records", 0)
    _check_parts(marker, "placement" in header, n if _is_int(n) else 0, "reproduction" in header)
