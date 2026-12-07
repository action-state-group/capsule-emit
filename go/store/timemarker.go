// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"fmt"
	"math"
)

// TimeMarkerMember is the top-level Capsule member through which the book's
// sealer copies a record's time markers out of its header (evidencebook#1330).
// The header is the capsule's agent_input, which a withheld bundle never
// shows, and holds the record's statement; the Capsule itself is always
// carried, and its id (so the Producer Envelope signature) covers every
// member. The member is the one place a reader of a withheld bundle learns
// that a record's time was stated (placement), that a Close covers placed
// records, or that a book was reproduced (caller-timed), without any
// statement or other header content.
//
// Its value is a JCS object: "rule":1 plus the markers the header carries,
//
//	"placement":"stated"       a placed record (Header.Placement)
//	"placed_records":n         a Close with Header.PlacedRecords = n >= 1
//	"reproduction":"caller"    a reproduced record (Header.Reproduction)
//
// "rule":1 says the member is authoritative: the record was sealed under the
// rule that the book's sealer states every marker here, so a capsule carrying
// {"rule":1} alone is provably unmarked. The sealer writes the member on every
// record it seals (evidencebook#1336), a plain live book's included. A capsule
// without the member proves nothing: it was sealed before that change (a plain
// live book's records between #1330 and #1336 included), or is caller-sealed
// (AppendCapsule, whose rule stays TimeMarkerFor's), or comes from another
// producer, so a reader that does not show the header cannot tell it from an
// unmarked record (ReadTimeMarker reports it as not Known). Stored records
// never change.
//
// Only the sealer sets it. The member is a function of the record's final
// header (TimeMarkerFor); an entry's Members, a sent record's members and a
// caller-sealed capsule may not carry any other value of it.
const TimeMarkerMember = "evidence_time_marker"

const (
	timeMarkerRule               = 1
	timeMarkerPlacementStated    = "stated"
	timeMarkerReproductionCaller = "caller"
)

// TimeMarker is what a Capsule's TimeMarkerMember says. Known is false when
// the Capsule has no member: nothing is then known about its record's time.
type TimeMarker struct {
	Known         bool
	Placed        bool
	PlacedRecords int
	Reproduced    bool
}

type timeMarkerWire struct {
	Rule          int    `json:"rule"`
	Placement     string `json:"placement,omitempty"`
	PlacedRecords int    `json:"placed_records,omitempty"`
	Reproduction  string `json:"reproduction,omitempty"`
}

// timeMarkerFor is the member's value for header: every marker the header
// carries. A header with none gets {"rule":1} only when rule is set, and no
// member otherwise. The book's sealer always sets it; a caller-sealed capsule's
// rule is TimeMarkerFor's.
func timeMarkerFor(h Header, rule bool) (json.RawMessage, error) {
	if h.Placement == nil && h.PlacedRecords == 0 && h.Reproduction == nil && !rule {
		return nil, nil
	}
	wire := timeMarkerWire{Rule: timeMarkerRule, PlacedRecords: h.PlacedRecords}
	if h.Placement != nil {
		wire.Placement = timeMarkerPlacementStated
	}
	if h.Reproduction != nil {
		wire.Reproduction = timeMarkerReproductionCaller
	}
	return canonicalJSON(wire)
}

// TimeMarkerFor is the value of TimeMarkerMember the book requires on the
// Capsule of a caller-sealed record carrying header, nil when it carries no
// member: {"rule":1} alone only for a book opened with AllowPlacement or
// Reproduction, so a plain book's caller-sealed record stays unmarked
// (evidencebook#1336 changes the book's own sealer, not this rule). A CapsuleSealer (AppendCapsule) adds it as the Capsule member
// TimeMarkerMember; the book refuses a sealed Capsule whose member differs.
func (b *Book) TimeMarkerFor(h Header) (json.RawMessage, error) {
	return timeMarkerFor(h, b.allowPlacement || b.reproduction)
}

// parseTimeMarker reads a decoded TimeMarkerMember value, refusing any shape
// no sealer writes.
func parseTimeMarker(value any) (TimeMarker, error) {
	fields, ok := value.(map[string]any)
	if !ok {
		return TimeMarker{}, fmt.Errorf("%w: %s is not an object", ErrInvalid, TimeMarkerMember)
	}
	for key := range fields {
		switch key {
		case "rule", "placement", "placed_records", "reproduction":
		default:
			return TimeMarker{}, fmt.Errorf("%w: %s has the unknown member %q", ErrInvalid, TimeMarkerMember, key)
		}
	}
	node := jsonNode{value: value}
	if n, ok := node.get("rule").uint(); !ok || n != timeMarkerRule {
		return TimeMarker{}, fmt.Errorf("%w: %s rule is not %d", ErrInvalid, TimeMarkerMember, timeMarkerRule)
	}
	marker := TimeMarker{Known: true}
	if node.has("placement") {
		if s, _ := node.get("placement").str(); s != timeMarkerPlacementStated {
			return TimeMarker{}, fmt.Errorf("%w: %s placement is not %q", ErrInvalid, TimeMarkerMember, timeMarkerPlacementStated)
		}
		marker.Placed = true
	}
	if node.has("reproduction") {
		if s, _ := node.get("reproduction").str(); s != timeMarkerReproductionCaller {
			return TimeMarker{}, fmt.Errorf("%w: %s reproduction is not %q", ErrInvalid, TimeMarkerMember, timeMarkerReproductionCaller)
		}
		marker.Reproduced = true
	}
	if node.has("placed_records") {
		n, ok := node.get("placed_records").uint()
		if !ok || n < 1 || n > math.MaxInt {
			return TimeMarker{}, fmt.Errorf("%w: %s placed_records is not a count of at least 1", ErrInvalid, TimeMarkerMember)
		}
		marker.PlacedRecords = int(n)
	}
	// No header carries these together: a Close is never placed, and a
	// reproduction book takes no placed records.
	if marker.Placed && (marker.Reproduced || marker.PlacedRecords > 0) {
		return TimeMarker{}, fmt.Errorf("%w: %s names markers no record carries together", ErrInvalid, TimeMarkerMember)
	}
	return marker, nil
}

// ReadTimeMarker reads TimeMarkerMember from a Capsule's JSON. A Capsule
// without the member returns the zero TimeMarker (Known false), never "no
// markers": see TimeMarkerMember. A malformed member is ErrInvalid.
func ReadTimeMarker(capsule []byte) (TimeMarker, error) {
	decoded, err := decodeJSON(capsule)
	if err != nil {
		return TimeMarker{}, err
	}
	fields, ok := decoded.(map[string]any)
	if !ok {
		return TimeMarker{}, fmt.Errorf("%w: capsule is not a JSON object", ErrInvalid)
	}
	member, ok := fields[TimeMarkerMember]
	if !ok {
		return TimeMarker{}, nil
	}
	return parseTimeMarker(member)
}

// checkTimeMarkerHeader requires a member to agree with the header it
// summarises: the same markers, none more, none fewer.
func checkTimeMarkerHeader(m TimeMarker, h Header) error {
	if m.Placed != (h.Placement != nil) || m.PlacedRecords != h.PlacedRecords || m.Reproduced != (h.Reproduction != nil) {
		return fmt.Errorf("%s disagrees with the record header's placement, placed_records or reproduction", TimeMarkerMember)
	}
	return nil
}
