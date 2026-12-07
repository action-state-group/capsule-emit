// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import "sort"

// SpanRef is the span a record's block names, as the SHA-256 digests of its
// trace id and span id. A block that holds the ids in clear gives the same
// SpanRef as one that holds their digests.
type SpanRef struct{ TraceDigest, SpanDigest string }

// SpanStatus says whether a record line names a span.
type SpanStatus int

const (
	// SpanNamed: the block is one a producer could have sealed.
	SpanNamed SpanStatus = iota
	// SpanNoBlock: the record carries no block.
	SpanNoBlock
	// SpanMalformed: the block has BlockProblems and is not used.
	SpanMalformed
)

// RecordSpan reads the span one record line's block names. It checks nothing
// about the record itself: group only records VerifyRecordTrusted accepted.
func RecordSpan(line []byte) (SpanRef, SpanStatus) {
	value, present, decoded := recordBlock(line)
	switch {
	case !present:
		return SpanRef{}, SpanNoBlock
	case !decoded || len(BlockProblems(value)) > 0:
		return SpanRef{}, SpanMalformed
	}
	// BlockProblems accepted the block: an object with both ids as strings,
	// each a digest or clear hex.
	block := value.(map[string]any)
	return SpanRef{digestID(block["trace_id"].(string)), digestID(block["span_id"].(string))}, SpanNamed
}

// digestID is the digest of an id: the value itself when it is one already.
// A clear id is never as long as a digest.
func digestID(id string) string {
	if digestPattern.MatchString(id) {
		return id
	}
	return Digest(id)
}

// SpanMember is one record of a span: where it was read and what it declares.
type SpanMember struct {
	Source     string
	Line       int
	CapsuleID  string
	Provenance string
}

// SpanGroup is the records that name one span. Their being together says only
// that: none of them is evidence for another.
type SpanGroup struct {
	Span    SpanRef
	Members []SpanMember
}

// SpanGroups collects records by the span they name. The zero value is ready.
type SpanGroups struct {
	groups []SpanGroup
	index  map[SpanRef]int
}

// Add puts member with the other records of span.
func (g *SpanGroups) Add(span SpanRef, member SpanMember) {
	i, ok := g.index[span]
	if !ok {
		if g.index == nil {
			g.index = map[SpanRef]int{}
		}
		i = len(g.groups)
		g.index[span] = i
		g.groups = append(g.groups, SpanGroup{Span: span})
	}
	g.groups[i].Members = append(g.groups[i].Members, member)
}

// Groups returns the spans with the most records first, spans with equally
// many in the order first seen, and each span's members in the order added.
func (g *SpanGroups) Groups() []SpanGroup {
	sorted := append([]SpanGroup(nil), g.groups...)
	sort.SliceStable(sorted, func(i, j int) bool { return len(sorted[i].Members) > len(sorted[j].Members) })
	return sorted
}
