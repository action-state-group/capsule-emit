// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// CloseRecordVersion is the record_version of the Close body Book.Close
// seals: agent-action-capsule's close/v1 (schemas/judge/close-v1.json).
const CloseRecordVersion = "close/v1"

// closeV1SchemaJSON is a byte-for-byte copy of schemas/judge/close-v1.json in
// action-state-group/agent-action-capsule at
// a5c3e7746fd055e3daed0d968190cb8908093b7e, which ReadClose validates a
// close/v1 body against. ReadClose admits every link type it lists; the store
// gives amends, disputes and resolves no meaning.
//
//go:embed schemas/vendor/close-v1.json
var closeV1SchemaJSON []byte

var closeV1Schema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(closeV1SchemaJSON))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("close-v1.json", doc); err != nil {
		return nil, err
	}
	return c.Compile("close-v1.json")
})

// ClosePeriod is the period a Close states, as RFC 3339 instants.
type ClosePeriod struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// CloseReconcile is a close/v1 Close's reconcile block. Status is the
// Close's own belief when sealed, always UNILATERAL here; a Close's status
// is read from the counterparty's links (StatusOfClose), never from it.
type CloseReconcile struct {
	Tallies ResultTallies `json:"tallies"`
	Status  CloseStatus   `json:"status"`
}

// CloseStatement is the close/v1 body of a Close record.
//
// RecordID is a locator, "<book_id>#<seq>" (the record capsule's action_id):
// the record's identity is its capsule id, a digest over the header that
// carries this body, so the body cannot name it. Head and every link target
// are record ids, never locators.
//
// Head and CountsByKind describe the own window the Close binds: Head is the
// record at the window's last position, CountsByKind every record in the
// window by record_type. The window can begin before Period.Start when a
// caller chose it so (capsulectl's --since-last); Window recovers it.
type CloseStatement struct {
	RecordVersion string         `json:"record_version"`
	RecordID      string         `json:"record_id"`
	EpistemicType EpistemicType  `json:"epistemic_type"`
	ClosedAt      string         `json:"closed_at"`
	Period        ClosePeriod    `json:"period"`
	CountsByKind  map[string]int `json:"counts_by_kind"`
	Head          EvidenceRef    `json:"head"`
	// Reconcile is present exactly when the Close cites the peer's Close,
	// the one cites link in EvidenceLinks.
	Reconcile     *CloseReconcile `json:"reconcile,omitempty"`
	EvidenceLinks []Link          `json:"x-evidence-links,omitempty"`
}

// LegacyCloseStatement is the body Closes carried before close/v1: no
// record_version, the book's whole reconciliation, and the profile string
// the caller named.
type LegacyCloseStatement struct {
	Counterparty   string         `json:"counterparty"`
	Profile        string         `json:"profile"`
	Reconciliation Reconciliation `json:"reconciliation"`
	Reason         string         `json:"reason,omitempty"`
}

// CloseInput states what a Close binds. The book computes the
// reconciliation itself from Reconcile; a caller never supplies tallies.
// Reconcile's own window (FromSeq, ToSeq, zero leaving an end open) is the
// window the Close binds. PeerClose names the counterparty's Close for the
// same period, which the reconciliation answers; without it the Close seals
// counts only, with no reconcile block. Supersedes names a prior Close this
// one adjusts; the prior Close is never rewritten.
type CloseInput struct {
	Reconcile    ReconcileInput
	Counterparty string
	Period       ClosePeriod
	PeerClose    string
	Supersedes   string
}

// Close reconciles, then seals a close/v1 Close record: a closes link to
// every own record the reconciliation placed, the period, the window's
// counts by record type and its head, and, when a peer Close is named, the
// tallies and a cites link to that Close. Its status is read later from the
// links other records make to it.
//
// A Close naming a peer Close relies on the peer bundle for its tallies, so
// it holds the bundle in full (evidencebook#116): the peer bundle must carry
// its Bytes, the reconcile is computed from those bytes re-read, and a
// held_bundle record holding them is appended after the window and before
// the Close, which cites it in its header. If the Close then fails, a later
// Close of the same bundle for the same counterparty reuses that held_bundle
// rather than appending another, and an open window ends before it.
func (b *Book) Close(ctx context.Context, in CloseInput) (Record, error) {
	if in.Counterparty == "" {
		return Record{}, fmt.Errorf("%w: a Close names its counterparty", ErrInvalid)
	}
	if in.Period.Start.IsZero() || !in.Period.Start.Before(in.Period.End) {
		return Record{}, fmt.Errorf("%w: a Close states a period whose start is before its end", ErrInvalid)
	}
	if in.PeerClose != "" && !hex64.MatchString(in.PeerClose) {
		return Record{}, fmt.Errorf("%w: peer Close %q is not a record id", ErrInvalid, in.PeerClose)
	}
	if in.PeerClose != "" {
		peer, err := heldPeerBundle(in.Reconcile.Peer)
		if err != nil {
			return Record{}, err
		}
		in.Reconcile.Peer = peer
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return Record{}, ErrReleased
	}
	// The window, head, counts and closes links are taken against the log
	// the Close lands in, so a stored record awaiting its append goes first.
	if err := b.flushPendingLocked(ctx); err != nil {
		return Record{}, err
	}
	size := uint64(len(b.log))
	if size == 0 {
		return Record{}, fmt.Errorf("%w: a Close needs a record before it to name as its head", ErrInvalid)
	}
	// The resolved window feeds the counts and the head only: the
	// reconciliation takes its input as given, so Close and Reconcile keep
	// one completeness rule for an open window.
	from, to := max(in.Reconcile.FromSeq, 1), in.Reconcile.ToSeq
	// A held bundle an earlier attempt of this Close left uncited is
	// reused; when it is the log's last record, an open window ends before
	// it, so the held bundle stays outside the window it is evidence for.
	var reuse *Record
	if in.PeerClose != "" {
		reuse = b.uncitedHeldLocked(in.Reconcile.Peer, in.Counterparty, HeldBundleReliedByClose)
	}
	if to == 0 {
		to = size
		if reuse != nil && reuse.Seq == size {
			to = size - 1
		}
	}
	if to == 0 {
		return Record{}, fmt.Errorf("%w: a Close needs a record before it to name as its head", ErrInvalid)
	}
	if to > size || from > to+1 {
		return Record{}, fmt.Errorf("%w: window %d to %d is not within this book's %d records", ErrInvalid, in.Reconcile.FromSeq, in.Reconcile.ToSeq, size)
	}
	links := []Link{}
	if in.Supersedes != "" {
		prior, ok := b.records[in.Supersedes]
		if !ok || prior.Header.RecordType != RecordTypeClose {
			return Record{}, fmt.Errorf("%w: %s is not a Close in this book", ErrNotFound, in.Supersedes)
		}
		links = append(links, Link{Type: Supersedes, Target: in.Supersedes})
	}
	recon, err := b.reconcileLocked(ctx, in.Reconcile)
	if err != nil {
		return Record{}, err
	}
	for _, pair := range recon.Pairs {
		if pair.A != "" {
			links = append(links, Link{Type: Closes, Target: pair.A})
		}
	}
	statement := CloseStatement{
		RecordVersion: CloseRecordVersion, EpistemicType: ProducerClaim,
		Period:       ClosePeriod{Start: in.Period.Start.UTC(), End: in.Period.End.UTC()},
		CountsByKind: map[string]int{},
		Head:         EvidenceRef{Digest: b.log[to-1].RecordID, DigestAlg: "SHA-256"},
	}
	placed := 0
	for seq := from; seq <= to; seq++ {
		statement.CountsByKind[b.log[seq-1].Header.RecordType]++
		if b.log[seq-1].Header.Placement != nil {
			placed++
		}
	}
	if in.PeerClose != "" {
		statement.Reconcile = &CloseReconcile{Tallies: recon.Tallies.result(), Status: Unilateral}
		statement.EvidenceLinks = []Link{{Type: Cites, Target: in.PeerClose}}
		// The tallies rely on the peer bundle, so it is held in full, after
		// the window it does not belong to, and cited.
		var held string
		if reuse != nil && reuse.Seq > to {
			held = reuse.RecordID
		} else {
			// A window in its grace takes the held_bundle only for a Close
			// it would take, so the Close is checked against the window
			// first: a held_bundle no Close cites would be a finding in the
			// window's chain for good.
			if err := b.closeAdmittedLocked(statement); err != nil {
				return Record{}, err
			}
			if held, err = b.appendHeldLocked(ctx, in.Reconcile.Peer, in.Counterparty, HeldBundleReliedByClose); err != nil {
				return Record{}, err
			}
		}
		links = append(links, Link{Type: Cites, Target: held})
	}
	entry := Entry{RecordType: RecordTypeClose, EpistemicType: ProducerClaim, Links: links, CounterpartyRef: in.Counterparty, placedRecords: placed}
	return b.commitEntryLocked(ctx, entry, nil, nil, func(seq uint64, committedAt string) (json.RawMessage, error) {
		statement.RecordID, statement.ClosedAt = recordLocator(b.id, seq), committedAt
		return json.Marshal(statement)
	})
}

// recordLocator is "<book_id>#<seq>": a record capsule's action_id, and a
// close/v1 Close's record_id.
func recordLocator(bookID string, seq uint64) string {
	return fmt.Sprintf("%s#%d", bookID, seq)
}

// ReadClose reads a Close record's body, dispatching on record_version: a
// close/v1 body fills v1, a body without record_version (a Close sealed
// before close/v1) fills legacy, and any other version, null included, is
// refused. A v1 body must validate against the close/v1 schema and agree
// with its own header: record_id is the header's book_id#seq, closed_at its
// committed_at, the header's epistemic_type producer_claim, and the period's
// start before its end.
func ReadClose(h Header) (v1 *CloseStatement, legacy *LegacyCloseStatement, err error) {
	if h.RecordType != RecordTypeClose {
		return nil, nil, fmt.Errorf("%w: record %d is a %s, not a Close", ErrInvalid, h.Seq, h.RecordType)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(h.Statement, &members); err != nil || members == nil {
		return nil, nil, fmt.Errorf("%w: Close %d statement is not an object", ErrInvalid, h.Seq)
	}
	raw, versioned := members["record_version"]
	if !versioned {
		legacy = &LegacyCloseStatement{}
		if err := json.Unmarshal(h.Statement, legacy); err != nil {
			return nil, nil, fmt.Errorf("%w: Close %d statement: %v", ErrInvalid, h.Seq, err)
		}
		return nil, legacy, nil
	}
	var version string
	if err := json.Unmarshal(raw, &version); err != nil || string(raw) == "null" || version != CloseRecordVersion {
		return nil, nil, fmt.Errorf("%w: Close %d has record_version %s, not %s", ErrInvalid, h.Seq, raw, CloseRecordVersion)
	}
	schema, err := closeV1Schema()
	if err != nil {
		return nil, nil, fmt.Errorf("close/v1 schema: %w", err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(h.Statement))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: Close %d statement: %v", ErrInvalid, h.Seq, err)
	}
	if err := schema.Validate(value); err != nil {
		return nil, nil, fmt.Errorf("%w: Close %d is not a close/v1 body: %v", ErrInvalid, h.Seq, err)
	}
	v1 = &CloseStatement{}
	if err := json.Unmarshal(h.Statement, v1); err != nil {
		return nil, nil, fmt.Errorf("%w: Close %d statement: %v", ErrInvalid, h.Seq, err)
	}
	switch {
	case v1.RecordID != recordLocator(h.BookID, h.Seq):
		err = fmt.Errorf("record_id %q is not %q", v1.RecordID, recordLocator(h.BookID, h.Seq))
	case v1.ClosedAt != h.CommittedAt:
		err = fmt.Errorf("closed_at %q is not its committed_at %q", v1.ClosedAt, h.CommittedAt)
	case h.EpistemicType != ProducerClaim:
		err = fmt.Errorf("a close/v1 Close is a producer_claim, not %s", h.EpistemicType)
	case !v1.Period.Start.Before(v1.Period.End):
		err = fmt.Errorf("period start is not before its end")
	case h.PlacedRecords > closeTotal(v1, h.Seq-1):
		err = fmt.Errorf("placed_records %d is more than the records its window counts", h.PlacedRecords)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: Close %d: %v", ErrInvalid, h.Seq, err)
	}
	return v1, nil, nil
}

// Window recovers the own window [from, to] a v1 Close binds, given the seq
// of its head record and the Close's own seq: to is the head's seq, and the
// counts cover every position from from to to. A body whose counts do not
// fit under its head (a negative count, more records than the head's
// position, or a head at or after the Close) is refused: a signed body is
// not proof that its counts are consistent. An empty window has from = to+1.
func (s CloseStatement) Window(headSeq, closeSeq uint64) (from, to uint64, err error) {
	if headSeq == 0 || headSeq >= closeSeq {
		return 0, 0, fmt.Errorf("%w: head at position %d is not before the Close at %d", ErrInvalid, headSeq, closeSeq)
	}
	var total uint64
	for kind, n := range s.CountsByKind {
		if n < 0 {
			return 0, 0, fmt.Errorf("%w: counts_by_kind[%q] is negative", ErrInvalid, kind)
		}
		// Checked before adding, so the sum never passes headSeq and cannot
		// wrap.
		if uint64(n) > headSeq-total {
			return 0, 0, fmt.Errorf("%w: counts_by_kind sums past the head's position %d", ErrInvalid, headSeq)
		}
		total += uint64(n)
	}
	return headSeq - total + 1, headSeq, nil
}

// result returns the tallies under the lowercase keys close/v1 and Result v0
// use.
func (t Tallies) result() ResultTallies {
	return ResultTallies{Matched: t.Matched, AOnly: t.AOnly, BOnly: t.BOnly, Conflicting: t.Conflicting, Insufficient: t.Insufficient, Unresolved: t.Unresolved}
}

// closeAdmittedLocked checks that this book's window would take a Close
// with statement after one more record, before anything is appended for
// it: the held_bundle a citing Close appends first is only admitted in a
// window's grace for a Close the window takes.
func (b *Book) closeAdmittedLocked(statement CloseStatement) error {
	if b.window == nil {
		return nil
	}
	seq := uint64(len(b.log)) + 2
	at := b.now().UTC().Truncate(time.Microsecond)
	statement.RecordID, statement.ClosedAt = recordLocator(b.id, seq), at.Format(time.RFC3339Nano)
	raw, err := json.Marshal(statement)
	if err != nil {
		return err
	}
	return b.window.admits(Header{Version: HeaderVersion, BookID: b.id, Seq: seq, RecordType: RecordTypeClose, EpistemicType: ProducerClaim, CommittedAt: statement.ClosedAt, Statement: raw}, at, false)
}

// closeTotal is the number of records a close/v1 statement counts, held to
// limit (the records before the Close): counts that are negative or sum past
// it count nothing, so no placed_records fits under them.
func closeTotal(v1 *CloseStatement, limit uint64) int {
	var n uint64
	for _, c := range v1.CountsByKind {
		if c < 0 || uint64(c) > limit || n+uint64(c) > limit {
			return 0
		}
		n += uint64(c)
	}
	return int(n)
}
