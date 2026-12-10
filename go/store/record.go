// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HeaderVersion is the version of the record header wire form this package
// writes and accepts.
const HeaderVersion = 1

// EpistemicType states how a record's content came to be known. It is a
// closed set (Evidence Layer §4.1), assigned once at commit and never
// upgraded by anything attached to the record later.
type EpistemicType string

const (
	ObservedEvent       EpistemicType = "observed_event"
	SystemOfRecordFact  EpistemicType = "system_of_record_fact"
	ProducerClaim       EpistemicType = "producer_claim"
	HumanReport         EpistemicType = "human_report"
	SemanticJudgment    EpistemicType = "semantic_judgment"
	DerivedMetric       EpistemicType = "derived_metric"
	Adjudication        EpistemicType = "adjudication"
	ObligationReference EpistemicType = "obligation_reference"
)

// EpistemicTypes returns the closed value set in registry order.
func EpistemicTypes() []EpistemicType {
	return []EpistemicType{ObservedEvent, SystemOfRecordFact, ProducerClaim, HumanReport, SemanticJudgment, DerivedMetric, Adjudication, ObligationReference}
}

// Valid reports whether t is one of the eight registered values.
func (t EpistemicType) Valid() bool {
	for _, known := range EpistemicTypes() {
		if t == known {
			return true
		}
	}
	return false
}

// LinkType is the closed typed-link vocabulary (draft-mih-agent-evidence-layer-01,
// "Typed Links"). The store admits a link by its token and target digest only:
// it gives no type a meaning beyond what its own methods write and read. In
// particular it does not check that a resolves target carries a disputes link
// naming the same resolving process; the draft leaves that to the reader, so
// admission is not validation.
type LinkType string

const (
	Cites        LinkType = "cites"
	Adjudicates  LinkType = "adjudicates"
	Supersedes   LinkType = "supersedes"
	Amends       LinkType = "amends"
	Acknowledges LinkType = "acknowledges"
	Rebuts       LinkType = "rebuts"
	Disputes     LinkType = "disputes"
	Resolves     LinkType = "resolves"
	Closes       LinkType = "closes"
)

// LinkTypes returns the closed link vocabulary in registry order.
func LinkTypes() []LinkType {
	return []LinkType{Cites, Adjudicates, Supersedes, Amends, Acknowledges, Rebuts, Disputes, Resolves, Closes}
}

// Valid reports whether t is a registered link type.
func (t LinkType) Valid() bool {
	for _, known := range LinkTypes() {
		if t == known {
			return true
		}
	}
	return false
}

// RetentionState names whether a record's payload can currently be resolved
// (Evidence Layer §6.1).
type RetentionState string

const (
	Available RetentionState = "AVAILABLE"
	Partial   RetentionState = "PARTIAL"
	Withheld  RetentionState = "WITHHELD"
	Deleted   RetentionState = "DELETED"
	LegalHold RetentionState = "LEGAL_HOLD"
)

// Valid reports whether s is a registered retention state.
func (s RetentionState) Valid() bool {
	switch s {
	case Available, Partial, Withheld, Deleted, LegalHold:
		return true
	}
	return false
}

// Record types this package writes itself. Callers may use any other token;
// record_type is open vocabulary.
const (
	RecordTypeClose           = "close"
	RecordTypeDisclosure      = "disclosure"
	RecordTypeLifecycle       = "lifecycle"
	RecordTypeIndexRoot       = "index_root"
	RecordTypeRequest         = "evidence_request"
	RecordTypeRequestAnswered = "evidence_request_answered"
	RecordTypeResponse        = "evidence_response"
	RecordTypeAbsence         = "recorded_absence"
	RecordTypeAcknowledgement = "acknowledgement"
	RecordTypeRebuttal        = "rebuttal"
)

// RecordTypeEvidenceResult is a sealed Evidence Result v0. SealResult names
// it; the caller's add writes it.
const RecordTypeEvidenceResult = "evidence_result"

// Link is a typed, directed reference to another record by its record id.
// A link is committed inside the carrying record and never mutates its target.
type Link struct {
	Type   LinkType `json:"type"`
	Target string   `json:"target"`
}

// Correlation carries the exchange correlation keys used to pair two halves
// of one interaction across independently held books. Join order is
// ExchangeID, then RequestDigest; TwinBracketID is recorded, never joined on.
type Correlation struct {
	ExchangeID    string `json:"exchange_id,omitempty"`
	RequestDigest string `json:"request_digest,omitempty"`
	TwinBracketID string `json:"twin_bracket_id,omitempty"`
}

func (c Correlation) empty() bool {
	return c == Correlation{}
}

// ReproductionClockCaller is the only clock a Reproduction names: the
// caller gave the times.
const ReproductionClockCaller = "caller"

// Reproduction is the header marker of a reproduced scratch book
// (evidencebook#232).
type Reproduction struct {
	Clock string `json:"clock"`
}

// Placement clock and time rung: the only values a Placement names.
const (
	PlacementClockStated      = "stated"
	PlacementRungSelfAttested = "self_attested"
)

// Placement is the header marker of a placed record (evidencebook#1325): its
// committed_at is a time the caller stated (a backfilled case's source time),
// not the time the book committed it, and ActualCommitAt is when it was
// committed. The member is part of the digested header, so it cannot be
// stripped without changing the record's identity, and a reader that sees it
// must not read committed_at as a real commit time or as the day anything
// was observed. The stated time never rises above self_attested. Unlike
// Reproduction a placed book is not a dead end: records committed at the
// book's own clock follow its placed ones, unmarked, and a placed record never
// follows one of them.
type Placement struct {
	Clock          string `json:"clock"`
	TimeRung       string `json:"time_rung"`
	ActualCommitAt string `json:"actual_commit_at"`
}

// Header is the durable, privacy-minimized record header (Evidence Layer §4).
// Its canonical JSON is committed as the record capsule's agent_input_digest,
// so every field below is fixed at commit.
type Header struct {
	Version            int           `json:"v"`
	BookID             string        `json:"book_id"`
	Seq                uint64        `json:"seq"`
	RecordType         string        `json:"record_type"`
	EpistemicType      EpistemicType `json:"epistemic_type"`
	CommittedAt        string        `json:"committed_at"`
	EventTimeClaim     string        `json:"event_time_claim,omitempty"`
	PayloadCommitments []string      `json:"payload_commitments,omitempty"`
	// FieldCommitments are the record's salted per-field commitments, by
	// field name, under CommitAlg (CommitAlgNonce256). Their openings are
	// originals in the artifact store, never in the record. Presentation
	// contract §7.2 records carry the same values as `<name>_commitment`
	// members; here they are one map, and the values are identical.
	FieldCommitments map[string]string `json:"field_commitments,omitempty"`
	CommitAlg        string            `json:"commit_alg,omitempty"`
	RetentionState   RetentionState    `json:"retention_state,omitempty"`
	Links            []Link            `json:"links"`
	SubjectRef       string            `json:"subject_ref,omitempty"`
	PrincipalRef     string            `json:"principal_ref,omitempty"`
	CounterpartyRef  string            `json:"counterparty_ref,omitempty"`
	Correlation      *Correlation      `json:"correlation,omitempty"`
	// Reproduction marks a record of a reproduced scratch book: its
	// committed_at (and the book's checkpoint times) were given by the
	// caller, not read from a clock, so no reader may take them as a real
	// commit time. It is part of the digested header, so it cannot be
	// stripped without changing the record's identity. Absent in a book that
	// stamps the wall clock.
	Reproduction *Reproduction `json:"reproduction,omitempty"`
	// Placement marks a record whose committed_at the caller stated
	// (evidencebook#1325); see Placement. Absent in every other record.
	Placement *Placement `json:"placement,omitempty"`
	// PlacedRecords is, on a Close only, the number of records of its own
	// window that carry a Placement, so a Close read alone says that its
	// window held placed records. Absent (zero) for a window with none.
	PlacedRecords int             `json:"placed_records,omitempty"`
	Statement     json.RawMessage `json:"statement,omitempty"`
}

// Record is one committed entry: its identity, position, and header.
// RecordID is the Capsule ID of the sealed record capsule and is the exact
// 32-byte value appended to the commitment substrate.
type Record struct {
	RecordID string
	Seq      uint64
	Header   Header
}

// detached returns r with its own copies of the header's maps and slices, so
// a caller holding it cannot change the book's record: the book trusts its
// own records' commitments (reconcile marks its own halves trusted).
func (r Record) detached() Record {
	h := &r.Header
	h.PayloadCommitments = slices.Clone(h.PayloadCommitments)
	h.FieldCommitments = maps.Clone(h.FieldCommitments)
	h.Links = slices.Clone(h.Links)
	h.Statement = slices.Clone(h.Statement)
	if h.Correlation != nil {
		correlation := *h.Correlation
		h.Correlation = &correlation
	}
	if h.Reproduction != nil {
		reproduction := *h.Reproduction
		h.Reproduction = &reproduction
	}
	if h.Placement != nil {
		placement := *h.Placement
		h.Placement = &placement
	}
	return r
}

// Entry is what a caller asks the book to record. Seq, CommittedAt, BookID and
// the record identity are assigned by the book.
type Entry struct {
	RecordType     string
	EpistemicType  EpistemicType
	EventTimeClaim time.Time
	Payloads       [][]byte
	// Fields are texts committed with a fresh nonce each (CommitAlgNonce256),
	// by field name: the header carries the commitments, the artifact store
	// the openings.
	Fields          map[string]string
	Links           []Link
	SubjectRef      string
	PrincipalRef    string
	CounterpartyRef string
	Correlation     Correlation
	Statement       json.RawMessage
	// Members are further top-level members of the record's Capsule, by
	// name, each a JSON value (a profile's own member, such as the
	// settlement leg draft-mih-agent-settlement-records puts there). The
	// Capsule's id and signature cover them; the header does not, and a
	// base-profile name is refused. Only a Capsule the book or SealSent
	// seals carries them: AppendCapsule refuses them, since the caller
	// seals that Capsule itself.
	Members map[string]json.RawMessage
	// PlacedAt, when set, places the record at the caller's stated time: its
	// committed_at is PlacedAt and its header carries a Placement with the
	// real commit time. Only a Book opened with Config.AllowPlacement takes
	// it; the time may not be after the book's clock nor before its last
	// record's committed_at.
	PlacedAt time.Time
	// placedRecords is set by Close alone (Header.PlacedRecords).
	placedRecords int
}

func validateHeader(h Header) error {
	if h.Version != HeaderVersion {
		return fmt.Errorf("%w: header version %d", ErrInvalid, h.Version)
	}
	if h.BookID == "" || h.Seq == 0 || h.RecordType == "" || h.CommittedAt == "" {
		return fmt.Errorf("%w: book_id, seq, record_type and committed_at are required", ErrInvalid)
	}
	if !h.EpistemicType.Valid() {
		return fmt.Errorf("%w: epistemic_type %q is not registered", ErrInvalid, h.EpistemicType)
	}
	if (len(h.PayloadCommitments) > 0 || len(h.FieldCommitments) > 0) && !h.RetentionState.Valid() {
		return fmt.Errorf("%w: retention_state is required with payload_commitments or field_commitments", ErrInvalid)
	}
	if (len(h.FieldCommitments) > 0) != (h.CommitAlg != "") {
		return fmt.Errorf("%w: commit_alg is present exactly when field_commitments are", ErrInvalid)
	}
	if h.CommitAlg != "" && h.CommitAlg != CommitAlgNonce256 {
		return fmt.Errorf("%w: commit_alg %q is not %s", ErrInvalid, h.CommitAlg, CommitAlgNonce256)
	}
	for name, digest := range h.FieldCommitments {
		if !fieldName.MatchString(name) || !hex64.MatchString(digest) {
			return fmt.Errorf("%w: field commitment %q is not a field name with a lowercase SHA-256 digest", ErrInvalid, name)
		}
	}
	for _, digest := range h.PayloadCommitments {
		if !hex64.MatchString(digest) {
			return fmt.Errorf("%w: payload commitment %q is not a lowercase SHA-256 digest", ErrInvalid, digest)
		}
	}
	if h.Reproduction != nil && h.Reproduction.Clock != ReproductionClockCaller {
		return fmt.Errorf("%w: reproduction clock %q is not %q", ErrInvalid, h.Reproduction.Clock, ReproductionClockCaller)
	}
	if h.Placement != nil {
		if h.Reproduction != nil {
			return fmt.Errorf("%w: a record is placed or reproduced, not both", ErrInvalid)
		}
		if h.Placement.Clock != PlacementClockStated || h.Placement.TimeRung != PlacementRungSelfAttested {
			return fmt.Errorf("%w: placement is {clock %q, time_rung %q}, not {%q, %q}", ErrInvalid, h.Placement.Clock, h.Placement.TimeRung, PlacementClockStated, PlacementRungSelfAttested)
		}
		committed, errC := parseStrictTime(h.CommittedAt)
		actual, errA := parseStrictTime(h.Placement.ActualCommitAt)
		if errC != nil || errA != nil {
			return fmt.Errorf("%w: placement actual_commit_at %q or committed_at %q is not an RFC 3339 time", ErrInvalid, h.Placement.ActualCommitAt, h.CommittedAt)
		}
		if actual.Before(committed) {
			return fmt.Errorf("%w: placement actual_commit_at %s is before the stated committed_at %s", ErrInvalid, h.Placement.ActualCommitAt, h.CommittedAt)
		}
	}
	if h.Placement != nil && (h.RecordType == RecordTypeClose || h.RecordType == RecordTypeBookClose) {
		return fmt.Errorf("%w: a %s is committed at the book's clock, never placed", ErrInvalid, h.RecordType)
	}
	if h.PlacedRecords < 0 || (h.PlacedRecords > 0 && (h.RecordType != RecordTypeClose || h.Placement != nil)) {
		return fmt.Errorf("%w: placed_records is a count on a Close only", ErrInvalid)
	}
	if h.PlacedRecords > 0 && uint64(h.PlacedRecords) >= h.Seq {
		return fmt.Errorf("%w: placed_records %d is more than the %d records before the Close", ErrInvalid, h.PlacedRecords, h.Seq-1)
	}
	if h.Links == nil {
		return fmt.Errorf("%w: links must be present, possibly empty", ErrInvalid)
	}
	for _, link := range h.Links {
		if !link.Type.Valid() {
			return fmt.Errorf("%w: link type %q is not registered", ErrInvalid, link.Type)
		}
		if !hex64.MatchString(link.Target) {
			return fmt.Errorf("%w: link target %q is not a record id", ErrInvalid, link.Target)
		}
		if link.Type == Adjudicates && h.EpistemicType != Adjudication {
			return fmt.Errorf("%w: a record carrying an adjudicates link must have epistemic_type adjudication", ErrInvalid)
		}
	}
	return nil
}

// LinksTo returns the targets of every link of type t in h.
func (h Header) LinksTo(t LinkType) []string {
	var out []string
	for _, link := range h.Links {
		if link.Type == t {
			out = append(out, link.Target)
		}
	}
	return out
}

// strictTime is the one time syntax of the placement member in every
// implementation: RFC 3339 with an upper case T, an upper case Z or a numeric
// offset, a "." fraction and no leap second.
var strictTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)

func parseStrictTime(s string) (time.Time, error) {
	if !strictTime.MatchString(s) {
		return time.Time{}, fmt.Errorf("%q is not an RFC 3339 time", s)
	}
	return time.Parse(time.RFC3339Nano, s)
}
