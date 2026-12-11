// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
)

// DefaultDeveloper is the AAC developer value a book writes when none is set.
const DefaultDeveloper = "evidencebook"

// Config assembles a book. Store, Substrate, Originals and Signer are
// required; every index defaults to the reference implementation.
type Config struct {
	BookID    string
	Operator  string
	Developer string

	Store     Store
	Substrate Substrate
	// Originals is the artifact store that holds every record's payload
	// bytes (ArtifactStore). It must trust the key that seals the records:
	// Signer's, or RecordIdentity's (and still Signer's to read records it
	// sealed earlier).
	Originals ArtifactStore
	Signer    Signer
	// RecordIdentity, when set, seals the records' Producer Envelopes in
	// place of Signer: an ML-DSA-65 or ML-DSA-87 identity
	// (emit.NewMLDSA65SigningIdentity and its siblings). Signer still signs
	// everything else, replies and card statements included. Originals must
	// trust its public key (artifact.TrustMLDSA). Its Evidence Bundles and
	// reports carry the records this identity signed, and verify with its
	// public key; it cannot be closed for windows yet.
	RecordIdentity *emit.SigningIdentity

	Operational   OperationalIndex
	Authenticated []AuthenticatedIndex
	Discovery     DiscoveryIndex

	// CheckpointEvery checkpoints after every N appends; zero checkpoints
	// only when Checkpoint is called or an answer requires it.
	CheckpointEvery uint64
	Now             func() time.Time
	// Reproduction makes this a reproduced scratch book: Now is the
	// caller's given time, not a clock, and every record carries the
	// Reproduction marker. It requires Now. A book is one or the other for
	// its whole history: opened the other way, its writes are refused
	// (ErrInvalid), checkpoints included, so a reproduction can be compared but
	// never extended as a live book. A live book is not protected from a
	// caller-supplied Now by this alone; capsulectl-book gives Now only to a
	// Reproduction book.
	Reproduction bool
	// AllowPlacement lets the book take entries with PlacedAt: records
	// committed at a stated past time and marked with a Placement
	// (evidencebook#1325). It is for a backfill path only; a book without it
	// refuses every placed entry (ErrInvalid), and it cannot be a
	// Reproduction book.
	AllowPlacement bool

	// Responder is the responder's cost and abuse policy for Respond
	// (FR-37). The zero value answers uniformly (policy_declined) with no rate
	// limit; RefusalPolicySpecific is an explicit opt-in.
	Responder ResponderPolicy
	// StandardHistory, when set, has Respond answer standard_history/1 to
	// authenticated requesters (StandardHistorySource).
	StandardHistory *StandardHistorySource
}

// Book is an evidence store: records, typed links, payload separation, three
// index classes and request/reconcile mechanics over an embedded commitment
// substrate. The substrate is never exposed; callers get records, bundles and
// answers, and the book composes every proof itself.
type Book struct {
	mu sync.Mutex
	// answering is held shared by every Respond in progress, which reads
	// the store and substrate without mu, and exclusively by Release, so
	// Release closes them only once the answers already started are done.
	answering sync.RWMutex

	id, operator, developer string
	checkpointEvery         uint64
	now                     func() time.Time
	reproduction            bool
	allowPlacement          bool

	store          Store
	commitments    Substrate
	index          []AuthenticatedIndex
	operational    OperationalIndex
	discovery      DiscoveryIndex
	originals      ArtifactStore
	signer         Signer
	recordIdentity *emit.SigningIdentity

	// unsignedAsks counts the asks of askers that do not sign, against the
	// disclosure policy's weekly limit; a changed limit keeps the count.
	unsignedAsks *WindowLimiter
	// budgets counts the asks under a host member's budgets
	// (ResponderPolicy.Pack); a shelf's books share one.
	budgets *askBudgets

	records map[string]Record
	// log is the committed records in seq order, the one source of record
	// order; it grows only in admitLocked and recover.
	// It is append-only and its elements are never changed, so a prefix
	// taken under mu (logLocked) stays a consistent view of the log after mu
	// is released: Respond answers from one without holding the lock.
	log   []Record
	roots map[string]IndexRoot
	// commitEmptyRoot names the index whose empty root the checkpoint in
	// progress commits although it is lazy (proveKeyRangeLocked).
	commitEmptyRoot string
	// recommitRoot names the index whose root the checkpoint in progress
	// commits again even when unchanged, so its index_root record covers
	// the whole log (a subject bundle's proof, subjectFullLocked).
	recommitRoot string
	// forgeSubjects turns off the subject convention's admission checks, so
	// a test can write the dishonest book a verifier must catch. Nothing
	// outside the package's tests sets it.
	forgeSubjects bool
	// subjects are the subjects the book holds (subject.go), kept with the
	// log in admitLocked and recover.
	subjects []subjectOf
	// pending is a record already in the store whose substrate append
	// failed. It holds the next position until the append succeeds, so a
	// transient substrate error never lets two records claim one seq.
	pending *Record
	// checkpointing suppresses the automatic checkpoint while the book is
	// committing index roots inside a checkpoint.
	checkpointing bool
	// closing is set while CloseForWindows appends the book's book_close
	// record, the one caller that may (evidencebook#808).
	closing bool

	responder       ResponderPolicy
	standardHistory *StandardHistorySource
	derivations     map[string]derivationEntry
	// reportMu serializes ReportFromDerivation's look-up and seal of a
	// Result, which SealResult leaves to its caller (result_seal.go).
	reportMu sync.Mutex
	// released is set by Release; every write refuses with ErrReleased.
	released bool
	// window bounds a window book's records (Shelf.Current); nil for any
	// other book.
	window *bookWindow
}

// Open validates cfg, reconciles the record store with the substrate, and
// rebuilds every index from the committed history.
func Open(ctx context.Context, cfg Config) (*Book, error) {
	if cfg.BookID == "" || cfg.Operator == "" {
		return nil, fmt.Errorf("%w: book id and operator are required", ErrInvalid)
	}
	if cfg.Store == nil || cfg.Substrate == nil || cfg.Originals == nil || cfg.Signer == nil {
		return nil, fmt.Errorf("%w: store, substrate, originals and signer are required", ErrInvalid)
	}
	if cfg.Reproduction && cfg.AllowPlacement {
		return nil, fmt.Errorf("%w: a reproduction book takes no placed records", ErrInvalid)
	}
	if cfg.Reproduction && cfg.Now == nil {
		return nil, fmt.Errorf("%w: a reproduction book needs the caller's time (Now)", ErrInvalid)
	}
	if err := cfg.Responder.validate(); err != nil {
		return nil, err
	}
	pack, err := clonePack(cfg.Responder.Pack)
	if err != nil {
		return nil, err
	}
	cfg.Responder.Pack = pack
	if err := cfg.StandardHistory.validate(); err != nil {
		return nil, err
	}
	identity, err := recordIdentity(cfg.RecordIdentity)
	if err != nil {
		return nil, err
	}
	b := &Book{
		recordIdentity: identity,
		responder:      cfg.Responder, standardHistory: cfg.StandardHistory, derivations: make(map[string]derivationEntry),
		budgets: &askBudgets{},
		id:      cfg.BookID, operator: cfg.Operator, developer: cfg.Developer,
		checkpointEvery: cfg.CheckpointEvery, now: cfg.Now, reproduction: cfg.Reproduction, allowPlacement: cfg.AllowPlacement,
		store: cfg.Store, commitments: cfg.Substrate, originals: cfg.Originals, signer: cfg.Signer,
		operational: cfg.Operational, index: cfg.Authenticated, discovery: cfg.Discovery,
		records: make(map[string]Record), roots: make(map[string]IndexRoot),
	}
	if b.developer == "" {
		b.developer = DefaultDeveloper
	}
	if b.now == nil {
		b.now = time.Now
	}
	if b.operational == nil {
		operational, err := OpenSQLiteIndex("")
		if err != nil {
			return nil, err
		}
		b.operational = operational
	}
	if b.index == nil {
		b.index = []AuthenticatedIndex{NewRecordIDIndex(), NewSubjectIndex(), NewSubjectIDIndex()}
	}
	if b.discovery == nil {
		b.discovery = NewTokenIndex()
	}
	if err := b.recover(ctx); err != nil {
		return nil, err
	}
	if err := b.rebuildIndexes(ctx); err != nil {
		return nil, err
	}
	return b, nil
}

// recover loads stored records, checks each against the substrate position it
// claims, and re-appends any record stored but not yet committed (a crash
// between the two writes). A committed identity with no stored record is
// corruption: the book could never produce it.
func (b *Book) recover(ctx context.Context) error {
	stored, err := b.store.Records(ctx)
	if err != nil {
		return err
	}
	for i, sr := range stored {
		if sr.Seq != uint64(i)+1 {
			return fmt.Errorf("%w: stored records are not dense at seq %d", ErrCorrupt, sr.Seq)
		}
		record, err := decodeStored(sr)
		if err != nil {
			return err
		}
		if record.Header.BookID != b.id {
			return fmt.Errorf("%w: record %s belongs to book %q", ErrCorrupt, record.RecordID, record.Header.BookID)
		}
		if err := refuseLegacySubjectRoot(record); err != nil {
			return err
		}
		b.records[record.RecordID] = record
		b.log = append(b.log, record)
		b.trackSubjectLocked(record)
	}
	committed, err := b.commitments.Size(ctx)
	if err != nil {
		return err
	}
	if committed > uint64(len(b.log)) {
		return fmt.Errorf("%w: substrate holds %d identities, store holds %d records", ErrCorrupt, committed, len(b.log))
	}
	for after := uint64(0); after < committed; {
		entries, err := b.commitments.Entries(ctx, after, 0)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return fmt.Errorf("%w: substrate scan stopped at %d of %d", ErrCorrupt, after, committed)
		}
		for _, entry := range entries {
			if entry.Seq > committed || b.log[entry.Seq-1].RecordID != entry.RecordID {
				return fmt.Errorf("%w: substrate seq %d is not stored record %s", ErrCorrupt, entry.Seq, b.log[entry.Seq-1].RecordID)
			}
			after = entry.Seq
		}
	}
	for _, record := range b.log[committed:] {
		if err := b.commitLocked(ctx, record); err != nil {
			return err
		}
	}
	for _, record := range b.log {
		if h := record.Header; h.RecordType == RecordTypeIndexRoot {
			var root IndexRoot
			if err := json.Unmarshal(h.Statement, &root); err != nil {
				return fmt.Errorf("%w: index_root record %s: %v", ErrCorrupt, record.RecordID, err)
			}
			b.roots[root.Index] = root
		}
	}
	return nil
}

// commitLocked appends a stored record's identity to the substrate at the
// time the record says it was committed, and requires it to land at its seq.
func (b *Book) commitLocked(ctx context.Context, record Record) error {
	at, err := time.Parse(time.RFC3339Nano, record.Header.CommittedAt)
	if err != nil {
		return fmt.Errorf("%w: committed_at of %s: %v", ErrCorrupt, record.RecordID, err)
	}
	seq, err := b.commitments.Append(ctx, record.RecordID, at)
	if err != nil {
		return err
	}
	if seq != record.Seq {
		return fmt.Errorf("%w: record %s landed at %d, not %d", ErrCorrupt, record.RecordID, seq, record.Seq)
	}
	return nil
}

// flushPendingLocked retries the substrate append of a stored record whose
// first append failed. Until it succeeds the book appends nothing new.
func (b *Book) flushPendingLocked(ctx context.Context) error {
	if b.pending == nil {
		return nil
	}
	record := *b.pending
	if err := b.commitLocked(ctx, record); err != nil {
		return fmt.Errorf("record %s is stored but not yet committed: %w", record.RecordID, err)
	}
	b.pending = nil
	return b.admitLocked(ctx, record)
}

// admitLocked makes a committed record visible: cache, log and indexes.
func (b *Book) admitLocked(ctx context.Context, record Record) error {
	b.records[record.RecordID] = record
	b.log = append(b.log, record)
	b.trackSubjectLocked(record)
	if err := errors.Join(b.operational.Add(ctx, record), b.discovery.Add(ctx, record), b.addAuthenticated(record)); err != nil {
		return fmt.Errorf("index record %s: %w", record.RecordID, err)
	}
	return nil
}

// logLocked is the committed log as of now. Its capacity is its length, so
// nothing appended to the book later can reach its backing array through it.
func (b *Book) logLocked() []Record {
	return b.log[:len(b.log):len(b.log)]
}

// decodeStored re-derives a record from its durable form and checks that the
// header bytes are canonical and are what the capsule commits.
func decodeStored(sr StoredRecord) (Record, error) {
	var header Header
	if err := json.Unmarshal(sr.Header, &header); err != nil {
		return Record{}, fmt.Errorf("%w: header of %s: %v", ErrCorrupt, sr.RecordID, err)
	}
	canonical, err := canonicalJSON(header)
	if err != nil || !bytes.Equal(canonical, sr.Header) {
		return Record{}, fmt.Errorf("%w: header of %s is not canonical", ErrCorrupt, sr.RecordID)
	}
	if header.Seq != sr.Seq {
		return Record{}, fmt.Errorf("%w: header seq of %s disagrees with store", ErrCorrupt, sr.RecordID)
	}
	if err := checkCapsuleCommitsHeader(sr.RecordID, sr.Capsule, sr.Header); err != nil {
		return Record{}, err
	}
	return Record{RecordID: sr.RecordID, Seq: sr.Seq, Header: header}, nil
}

type capsuleBinding struct {
	CapsuleID        string `json:"capsule_id"`
	ModelAttestation struct {
		ComputeAttestation struct {
			AgentInputDigest string `json:"agent_input_digest"`
		} `json:"compute_attestation"`
	} `json:"model_attestation"`
}

// RecordHeaderMember is the top-level Capsule member through which a capsule
// sealed by the book's caller (AppendCapsule) carries its own record header:
// the header's JSON, exactly as the book canonicalized it. capsule_id covers
// it like every member, so the capsule commits its header without a separate
// digest, and a reader of the capsule reads the header in it. A record the
// book seals itself (Append) commits its header as the capsule's
// agent_input_digest instead, and carries no such member.
const RecordHeaderMember = "evidence_record_header"

// inlineHeader returns the header a caller-sealed capsule carries in
// RecordHeaderMember, in its canonical form, and whether it carries one.
func inlineHeader(capsule []byte) ([]byte, bool, error) {
	decoded, err := decodeJSON(capsule)
	if err != nil {
		return nil, false, err
	}
	fields, ok := decoded.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("capsule is not a JSON object")
	}
	member, ok := fields[RecordHeaderMember]
	if !ok {
		return nil, false, nil
	}
	header, err := canonical.JCS(member)
	return header, true, err
}

// checkCapsuleCommitsHeader requires the capsule to verify as recordID and to
// commit header: as its agent_input_digest (a record the book sealed), or by
// carrying it in RecordHeaderMember (a record its caller sealed). A capsule
// that does both, or carries a header other than this one, is refused.
func checkCapsuleCommitsHeader(recordID string, capsule, header []byte) error {
	result, err := emit.VerifyCapsule(capsule)
	if err != nil || !result.OK || result.CapsuleID == nil || *result.CapsuleID != recordID {
		return fmt.Errorf("%w: capsule for %s does not verify as that id", ErrCorrupt, recordID)
	}
	var binding capsuleBinding
	if err := json.Unmarshal(capsule, &binding); err != nil {
		return fmt.Errorf("%w: capsule for %s: %v", ErrCorrupt, recordID, err)
	}
	carried, inline, err := inlineHeader(capsule)
	if err != nil {
		return fmt.Errorf("%w: capsule for %s: %v", ErrCorrupt, recordID, err)
	}
	committed := binding.ModelAttestation.ComputeAttestation.AgentInputDigest == digestBytes(header)
	switch {
	case inline && committed:
		return fmt.Errorf("%w: capsule %s commits its header twice", ErrCorrupt, recordID)
	case inline && !bytes.Equal(carried, header):
		return fmt.Errorf("%w: capsule %s carries a header other than its record's", ErrCorrupt, recordID)
	case !inline && !committed:
		return fmt.Errorf("%w: capsule %s does not commit its header", ErrCorrupt, recordID)
	}
	marker, err := ReadTimeMarker(capsule)
	if err != nil {
		return fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, recordID, err)
	}
	if marker.Known {
		h, err := strictHeader(header)
		if err != nil {
			return fmt.Errorf("%w: capsule %s: header: %v", ErrCorrupt, recordID, err)
		}
		if err := checkTimeMarkerHeader(marker, h); err != nil {
			return fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, recordID, err)
		}
	}
	return nil
}

func (b *Book) source() RecordSource {
	return func(ctx context.Context, yield func(Record) error) error {
		for _, record := range b.log {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := yield(record); err != nil {
				return err
			}
		}
		return nil
	}
}

func (b *Book) rebuildIndexes(ctx context.Context) error {
	if err := b.operational.Rebuild(ctx, b.source()); err != nil {
		return err
	}
	if err := b.discovery.Rebuild(ctx, b.source()); err != nil {
		return err
	}
	for _, index := range b.index {
		index.Reset()
	}
	return b.source()(ctx, b.addAuthenticated)
}

func (b *Book) addAuthenticated(record Record) error {
	if record.Header.RecordType == RecordTypeIndexRoot {
		// A root record is proven by the substrate, not by the index it
		// commits; indexing it would make every root commit the next one stale.
		return nil
	}
	if isWindowRecord(record.Header.RecordType) || record.Header.RecordType == RecordTypeBookClose {
		// A window's open and close, and a book's close into a windowed
		// store, are found by position (first and last leaf), and the final
		// checkpoint right after a close must commit no new index root
		// (evidencebook#689 §2, #808).
		return nil
	}
	for _, index := range b.index {
		if key, ok := index.KeyOf(record); ok {
			if err := index.Add(key, record.RecordID); err != nil {
				return err
			}
		}
	}
	return nil
}

// Append validates entry, seals its header into a record capsule, stores the
// capsule and its payload bytes in the artifact store (one Put), stores the
// record, appends its identity to the substrate, and updates every index --
// in that order. When the record is committed but a later step (indexing, an
// automatic checkpoint) fails, the committed record is returned together with
// the error: do not retry it.
func (b *Book) Append(ctx context.Context, entry Entry) (Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.appendLocked(ctx, entry)
}

// AppendAt appends entry only as the book's record seq, the next one: a
// profile whose record names its own place (seq, the record before it)
// builds it from the tail it read and appends it here, so a write that
// landed in between refuses it with ErrBusy instead of sealing a record whose
// place is wrong. The caller reads the tail again and retries.
func (b *Book) AppendAt(ctx context.Context, seq uint64, entry Entry) (Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A stored record awaiting its substrate append takes its place first,
	// so seq is checked against the tail it makes.
	if err := b.flushPendingLocked(ctx); err != nil {
		return Record{}, err
	}
	if next := uint64(len(b.log)) + 1; seq != next {
		return Record{}, fmt.Errorf("%w: record %d is not the book's next, %d", ErrBusy, seq, next)
	}
	return b.appendLocked(ctx, entry)
}

func (b *Book) appendLocked(ctx context.Context, entry Entry) (Record, error) {
	return b.commitEntryLocked(ctx, entry, payloadOriginals(entry.Payloads), nil, nil)
}

// CapsuleSealer seals a caller's own capsule as a record, under the book's
// writer lock (AppendCapsule). header is the record's header with its
// position and commit time assigned, and headerJSON its canonical bytes;
// the capsule must carry headerJSON as its RecordHeaderMember member and be
// signed by the book's signer. It returns the sealed capsule and its
// Producer Envelope. The book's lock is held while it runs and is not
// reentrant: the sealer must not call back into the Book.
type CapsuleSealer func(header Header, headerJSON []byte) (emit.Result, error)

// AppendCapsule commits a capsule its caller seals itself as the record:
// the capsule is the record, its id the log entry, with no wrapper record
// around it. The book takes the next position under its writer lock, builds
// the header (payload_commitments are the SHA-256 of each present original,
// in order; one declared never retained is stored as declared and not
// committed), and calls seal with it there; the capsule must carry that header
// in RecordHeaderMember and be signed by the book's signer, or nothing is
// written. The capsule, its envelope and originals are then stored in the
// artifact store in one Put, the record in the store, and its id appended
// to the substrate, as Append does.
//
// entry.Payloads must be empty: a caller-sealed record's originals are
// named, and may be bound to the capsule's own digests (a payload bound to
// agent_input_digest, say), so they are passed as originals.
//
// Crash contract: the position exists only in memory until the record is
// stored. A crash before that leaves no record, and the next record takes
// the same position; the artifact store may then hold the abandoned
// capsule, which no log entry names. A crash after it is the pending-tail
// case of Append: the next Open commits the stored record at its position.
func (b *Book) AppendCapsule(ctx context.Context, entry Entry, originals []artifact.Artifact, seal CapsuleSealer) (Record, error) {
	if seal == nil {
		return Record{}, fmt.Errorf("%w: a sealer is required", ErrInvalid)
	}
	if len(entry.Payloads) > 0 {
		return Record{}, fmt.Errorf("%w: a caller-sealed record's payloads are passed as originals", ErrInvalid)
	}
	if len(entry.Members) > 0 {
		return Record{}, fmt.Errorf("%w: a caller-sealed record's Capsule members are the caller's to seal", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.commitEntryLocked(ctx, entry, originals, seal, nil)
}

// commitEntryLocked is Append and AppendCapsule: callerSeal nil seals the
// header as a record capsule of the book's own. statementAt, when set,
// builds the statement from the position and commit time the book assigns
// (Close's record_id and closed_at), replacing entry.Statement.
func (b *Book) commitEntryLocked(ctx context.Context, entry Entry, originals []artifact.Artifact, callerSeal CapsuleSealer, statementAt func(seq uint64, committedAt string) (json.RawMessage, error)) (Record, error) {
	if b.released {
		return Record{}, ErrReleased
	}
	if err := b.flushPendingLocked(ctx); err != nil {
		return Record{}, err
	}
	// A book closed into a windowed store takes nothing after its close:
	// the record is its last, which a chain checks (evidencebook#808).
	// Checked after the flush, so a close left pending counts.
	if n := len(b.log); n > 0 && b.log[n-1].Header.RecordType == RecordTypeBookClose {
		return Record{}, fmt.Errorf("%w: book %s is closed: its last record is its book_close, and it continues in a windowed store", ErrBookClosed, b.id)
	}
	if entry.RecordType == RecordTypeBookClose && !b.closing {
		return Record{}, fmt.Errorf("%w: a book_close record is written only by CloseForWindows", ErrInvalid)
	}
	fieldOpenings, fieldCommitments, err := fieldOriginals(entry.Fields)
	if err != nil {
		return Record{}, err
	}
	if _, inline := entry.Members[RecordHeaderMember]; inline {
		return Record{}, fmt.Errorf("%w: %s is the record header's member, not a Capsule member an entry adds", ErrInvalid, RecordHeaderMember)
	}
	if _, set := entry.Members[TimeMarkerMember]; set {
		return Record{}, fmt.Errorf("%w: %s is set by the sealer, not a Capsule member an entry adds", ErrInvalid, TimeMarkerMember)
	}
	for _, original := range originals {
		if isOpening(original) {
			return Record{}, fmt.Errorf("%w: original %q uses the name of a field opening", ErrInvalid, original.Name)
		}
	}
	originals = append(append([]artifact.Artifact{}, originals...), fieldOpenings...)
	if err := checkOriginals(originals); err != nil {
		return Record{}, err
	}
	if err := b.refuseOtherClockKind(); err != nil {
		return Record{}, err
	}
	if b.window != nil && len(b.log) > 0 {
		if err := b.recordKeyContinues(ctx, b.log[0]); err != nil {
			return Record{}, err
		}
	}
	seq := uint64(len(b.log)) + 1
	committedAt := b.now().UTC().Truncate(time.Microsecond)
	var placement *Placement
	if !entry.PlacedAt.IsZero() {
		placed, err := b.placeLocked(entry, committedAt, statementAt != nil)
		if err != nil {
			return Record{}, err
		}
		placement = &Placement{Clock: PlacementClockStated, TimeRung: PlacementRungSelfAttested, ActualCommitAt: committedAt.Format(time.RFC3339Nano)}
		committedAt = placed
	}
	header := Header{
		Version: HeaderVersion, BookID: b.id, Seq: seq,
		RecordType: entry.RecordType, EpistemicType: entry.EpistemicType,
		CommittedAt: committedAt.Format(time.RFC3339Nano),
		Links:       append([]Link{}, entry.Links...),
		SubjectRef:  entry.SubjectRef, PrincipalRef: entry.PrincipalRef, CounterpartyRef: entry.CounterpartyRef,
		Statement: entry.Statement,
	}
	if b.reproduction {
		header.Reproduction = &Reproduction{Clock: ReproductionClockCaller}
	}
	header.Placement, header.PlacedRecords = placement, entry.placedRecords
	if statementAt != nil {
		if header.Statement, err = statementAt(seq, header.CommittedAt); err != nil {
			return Record{}, err
		}
	}
	// The statement is held in its canonical form, which every check at
	// admission, the record returned here and a reopened book all read, so
	// no reader sees one statement before reopen and another after
	// (evidencebook#1072). A statement repeating a member name in an object,
	// or holding invalid UTF-8, is refused rather than silently reduced.
	if len(header.Statement) > 0 {
		if header.Statement, err = canonicalStatement(header.Statement); err != nil {
			return Record{}, fmt.Errorf("statement: %w", err)
		}
	}
	if err := b.window.admits(header, committedAt, b.checkpointing); err != nil {
		return Record{}, err
	}
	if !entry.EventTimeClaim.IsZero() {
		header.EventTimeClaim = entry.EventTimeClaim.UTC().Format(time.RFC3339Nano)
	}
	if !entry.Correlation.empty() {
		correlation := entry.Correlation
		header.Correlation = &correlation
	}
	for _, original := range originals {
		if original.State == artifact.Present && !isOpening(original) {
			header.PayloadCommitments = append(header.PayloadCommitments, digestBytes(original.Content))
		}
	}
	if len(fieldCommitments) > 0 {
		header.FieldCommitments, header.CommitAlg = fieldCommitments, CommitAlgNonce256
	}
	if len(header.PayloadCommitments) > 0 || len(header.FieldCommitments) > 0 {
		header.RetentionState = Available
	}
	if err := validateHeader(header); err != nil {
		return Record{}, err
	}
	if err := b.checkSubjectEntryLocked(header); err != nil {
		return Record{}, err
	}
	headerBytes, err := canonicalJSON(header)
	if err != nil {
		return Record{}, fmt.Errorf("%w: header: %v", ErrInvalid, err)
	}
	var sealed emit.Result
	if callerSeal == nil {
		sealed, err = b.seal(ctx, header, headerBytes, committedAt, entry.Members)
	} else {
		sealed, err = b.checkCallerSealed(callerSeal, header, headerBytes)
	}
	if err != nil {
		return Record{}, err
	}
	// An ML-DSA signature differs on every signing, so a retry after the
	// originals were written and the record was not would conflict with
	// them: it takes the envelope they already hold.
	if b.recordIdentity != nil && (len(originals) > 0 || callerSeal != nil) {
		held, err := b.originals.Get(ctx, sealed.CapsuleID)
		switch {
		case errors.Is(err, artifact.ErrNotFound):
		case err != nil:
			return Record{}, fmt.Errorf("read originals: %w", err)
		case b.signedByRecordKey(sealed.CapsuleID, held.ProducerEnvelope) == nil:
			sealed.Envelope = held.ProducerEnvelope
		}
	}
	// Originals are written after sealing, with the record they belong to,
	// in one Put: the artifact store never holds bytes no record commits.
	if len(originals) > 0 || callerSeal != nil {
		held := artifact.Record{CapsuleID: sealed.CapsuleID, Capsule: sealed.Payload, ProducerEnvelope: sealed.Envelope, Artifacts: originals}
		if err := b.originals.Put(ctx, held); err != nil {
			return Record{}, fmt.Errorf("store originals: %w", err)
		}
	}
	stored := StoredRecord{Seq: seq, RecordID: sealed.CapsuleID, Header: headerBytes, Capsule: sealed.Payload, Envelope: sealed.Envelope}
	if err := b.store.PutRecord(ctx, stored); err != nil {
		return Record{}, err
	}
	record := Record{RecordID: sealed.CapsuleID, Seq: seq, Header: header}
	if err := b.commitLocked(ctx, record); err != nil {
		b.pending = &record
		return Record{}, fmt.Errorf("record %s is stored but not yet committed; it keeps seq %d and is retried first: %w", record.RecordID, seq, err)
	}
	if err := b.admitLocked(ctx, record); err != nil {
		return record.detached(), err
	}
	if b.checkpointEvery > 0 && !b.checkpointing && seq%b.checkpointEvery == 0 {
		if _, err := b.checkpointLocked(ctx); err != nil {
			return record.detached(), fmt.Errorf("record committed; automatic checkpoint failed: %w", err)
		}
	}
	return record.detached(), nil
}

// placeLocked checks a placed entry against the book and returns its stated
// time at microsecond precision, as committed_at is kept. real is the book's
// clock now. A placed record is never later than the clock (the time is a past
// one), and never earlier than the book's last record, so the book's times
// keep moving forward: once a record is committed at the clock, no placed
// record follows it.
func (b *Book) placeLocked(entry Entry, real time.Time, closing bool) (time.Time, error) {
	if !b.allowPlacement {
		return time.Time{}, fmt.Errorf("%w: this book takes no placed records (PlacedAt needs Config.AllowPlacement)", ErrInvalid)
	}
	if closing || entry.RecordType == RecordTypeClose || entry.RecordType == RecordTypeBookClose {
		return time.Time{}, fmt.Errorf("%w: a %s is committed at the book's clock, never placed", ErrInvalid, entry.RecordType)
	}
	placed := entry.PlacedAt.UTC().Truncate(time.Microsecond)
	if placed.After(real) {
		return time.Time{}, fmt.Errorf("%w: placed time %s is after this book's clock %s: a placement is a past time", ErrInvalid, placed.Format(time.RFC3339Nano), real.Format(time.RFC3339Nano))
	}
	if n := len(b.log); n > 0 {
		last, err := time.Parse(time.RFC3339Nano, b.log[n-1].Header.CommittedAt)
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: committed_at of record %d: %v", ErrCorrupt, n, err)
		}
		if b.log[n-1].Header.Placement == nil {
			return time.Time{}, fmt.Errorf("%w: the book's last record is committed at the book's clock, so nothing is placed after it", ErrInvalid)
		}
		if placed.Before(last) {
			return time.Time{}, fmt.Errorf("%w: placed time %s is earlier than the book's last record (%s): a book's times only move forward, so nothing is placed behind a later record", ErrInvalid, placed.Format(time.RFC3339Nano), last.Format(time.RFC3339Nano))
		}
	}
	return placed, nil
}

// checkCallerSealed runs a caller's sealer and accepts its capsule only if
// it is a record of this book: it verifies, carries exactly this header, and
// its envelope is signed by the book's signer.
func (b *Book) checkCallerSealed(seal CapsuleSealer, header Header, headerBytes []byte) (emit.Result, error) {
	// The sealer gets its own copy of the header: one it keeps cannot change
	// the record the book admits.
	sealed, err := seal(Record{Header: header}.detached().Header, append([]byte{}, headerBytes...))
	if err != nil {
		return emit.Result{}, fmt.Errorf("seal record: %w", err)
	}
	if err := checkCapsuleCommitsHeader(sealed.CapsuleID, sealed.Payload, headerBytes); err != nil {
		return emit.Result{}, fmt.Errorf("%w: the sealed capsule is not this record: %v", ErrInvalid, err)
	}
	if _, inline, _ := inlineHeader(sealed.Payload); !inline {
		return emit.Result{}, fmt.Errorf("%w: the sealed capsule does not carry its record header in %s", ErrInvalid, RecordHeaderMember)
	}
	want, err := b.TimeMarkerFor(header)
	if err != nil {
		return emit.Result{}, err
	}
	if err := requireTimeMarker(sealed.Payload, want); err != nil {
		return emit.Result{}, err
	}
	if err := b.signedByRecordKey(sealed.CapsuleID, sealed.Envelope); err != nil {
		return emit.Result{}, fmt.Errorf("%w: the sealed capsule's envelope: %v", ErrInvalid, err)
	}
	return sealed, nil
}

func (b *Book) seal(ctx context.Context, header Header, headerBytes []byte, at time.Time, members map[string]json.RawMessage) (emit.Result, error) {
	identity, err := b.sealingIdentity(ctx)
	if err != nil {
		return emit.Result{}, err
	}
	// Each link is also a references[] entry, with no citation_purpose. A
	// link type is an Evidence Layer link type, not an AAC citation purpose,
	// and none maps onto one; the link type is carried, and committed, in the
	// header's links[] (the capsule's agent_input_digest covers it).
	var references []emit.Reference
	for _, link := range header.Links {
		references = append(references, emit.Reference{Type: "agent-action-capsule", DigestAlg: "SHA-256", Digest: link.Target})
	}
	// The sealer states the marker rule on every record it seals, marked or
	// not (evidencebook#1336); only a caller-sealed capsule keeps the book's
	// TimeMarkerFor rule.
	marker, err := timeMarkerFor(header, true)
	if err != nil {
		return emit.Result{}, err
	}
	members = maps.Clone(members)
	if members == nil {
		members = map[string]json.RawMessage{}
	}
	members[TimeMarkerMember] = marker
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: recordLocator(b.id, header.Seq), ActionType: emit.ActionTypeFYI,
			Operator: b.operator, Developer: b.developer, Timestamp: at, References: references,
			Extensions: capsuleMembers(members),
		},
		Payload:  json.RawMessage(headerBytes),
		Identity: identity,
	})
	if err != nil {
		return emit.Result{}, fmt.Errorf("seal record: %w", err)
	}
	if err := checkCapsuleCommitsHeader(sealed.CapsuleID, sealed.Payload, headerBytes); err != nil {
		return emit.Result{}, err
	}
	return sealed, nil
}

// requireTimeMarker refuses a caller-sealed capsule whose TimeMarkerMember is
// not exactly want (nil: no member): the sealer's value, never the caller's.
func requireTimeMarker(capsule, want []byte) error {
	decoded, err := decodeJSON(capsule)
	if err != nil {
		return fmt.Errorf("%w: the sealed capsule: %v", ErrInvalid, err)
	}
	fields, _ := decoded.(map[string]any)
	member, has := fields[TimeMarkerMember]
	switch {
	case !has && want == nil:
		return nil
	case !has:
		return fmt.Errorf("%w: the sealed capsule lacks %s %s: add Book.TimeMarkerFor(header) to it", ErrInvalid, TimeMarkerMember, want)
	case want == nil:
		return fmt.Errorf("%w: the sealed capsule carries %s, which this record's header does not call for", ErrInvalid, TimeMarkerMember)
	}
	got, err := canonical.JCS(member)
	if err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("%w: the sealed capsule's %s is not the sealer's value %s", ErrInvalid, TimeMarkerMember, want)
	}
	return nil
}

// capsuleMembers are an entry's Members as Capsule extensions, in name
// order, so the same entry seals the same Capsule.
func capsuleMembers(members map[string]json.RawMessage) []emit.Extension {
	var out []emit.Extension
	for _, name := range slices.Sorted(maps.Keys(members)) {
		out = append(out, emit.Extension{Name: name, Value: bytes.Clone(members[name])})
	}
	return out
}

// Get returns one record by id.
func (b *Book) Get(_ context.Context, recordID string) (Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	record, ok := b.records[recordID]
	if !ok {
		return Record{}, fmt.Errorf("%w: record %s", ErrNotFound, recordID)
	}
	return record.detached(), nil
}

// Sealed is the record as it was sealed: its canonical header, its Capsule
// (without signature) and its Producer Envelope, as the store keeps them.
// They are what another party verifies the record by on its own, as a
// profile sending the record to its counterparty carries them. The returned
// bytes are the caller's own copies; changing them changes nothing held.
func (b *Book) Sealed(ctx context.Context, recordID string) (StoredRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.records[recordID]; !ok {
		return StoredRecord{}, fmt.Errorf("%w: record %s", ErrNotFound, recordID)
	}
	sr, err := b.storedLocked(ctx, recordID)
	if err != nil {
		return StoredRecord{}, err
	}
	sr.Header, sr.Capsule, sr.Envelope = bytes.Clone(sr.Header), bytes.Clone(sr.Capsule), bytes.Clone(sr.Envelope)
	return sr, nil
}

// QueryCommitted answers as Query does, after committing the record a
// failed append left stored but not yet committed, if there is one, as the
// next append would first, both under one hold of the book's lock: no append
// can leave a record pending between the commit and the answer. A reader
// that refuses a book holding a record it cannot read queries with it. An
// error committing the pending record (an index failure after the commit
// included) is returned and nothing is answered. Like Query, it answers from
// the operational index, which may still lack a record whose indexing failed
// at an earlier commit until Rebuild. A released book refuses it with
// ErrReleased, as it refuses every write.
func (b *Book) QueryCommitted(ctx context.Context, filter Filter) ([]Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return nil, ErrReleased
	}
	if err := b.flushPendingLocked(ctx); err != nil {
		return nil, err
	}
	return b.queryLocked(ctx, filter)
}

// Query answers from the operational index. Its result is a local lookup,
// not a proof; use Bundle or Respond for anything a stranger must check.
func (b *Book) Query(ctx context.Context, filter Filter) ([]Record, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.queryLocked(ctx, filter)
}

func (b *Book) queryLocked(ctx context.Context, filter Filter) ([]Record, error) {
	ids, err := b.operational.Find(ctx, filter)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(ids))
	for _, id := range ids {
		out = append(out, b.records[id].detached())
	}
	return out, nil
}

// Discover returns approximate candidates. See Candidates for what that
// result may and may not be used for.
func (b *Book) Discover(ctx context.Context, query string, limit int) (Candidates, error) {
	return b.discovery.Search(ctx, query, limit)
}

// Rebuild re-derives the operational and discovery indexes from the committed
// history alone and returns the operational index's state digest.
func (b *Book) Rebuild(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.rebuildIndexes(ctx); err != nil {
		return "", err
	}
	return b.operational.StateDigest(ctx)
}

// IndexState is the operational index's current state digest.
func (b *Book) IndexState(ctx context.Context) (string, error) {
	return b.operational.StateDigest(ctx)
}

// Info names the book and the substrate it states it uses.
func (b *Book) Info() (string, SubstrateInfo) {
	return b.id, b.commitments.Info()
}

// Size is the number of committed records.
func (b *Book) Size() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return uint64(len(b.log))
}

// Checkpoint commits any changed authenticated-index roots as records, then
// checkpoints the commitment history underlying this book.
func (b *Book) Checkpoint(ctx context.Context) (Checkpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkpointLocked(ctx)
}

// CheckpointAt is Checkpoint with the checkpoint's time given: a cadence cuts
// every log at the tick's time, coarsened to the minute, so no checkpoint
// says when within the minute its log grew.
func (b *Book) CheckpointAt(ctx context.Context, at time.Time) (Checkpoint, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkpointAtLocked(ctx, &at)
}

func (b *Book) checkpointLocked(ctx context.Context) (Checkpoint, error) {
	return b.checkpointAtLocked(ctx, nil)
}

// checkpointAtLocked checkpoints at at, or, when at is nil, at the book's
// clock read after any index roots are committed (as it always was, so a
// book's checkpoint times are unchanged).
func (b *Book) checkpointAtLocked(ctx context.Context, at *time.Time) (Checkpoint, error) {
	if b.released {
		return Checkpoint{}, ErrReleased
	}
	if err := b.flushPendingLocked(ctx); err != nil {
		return Checkpoint{}, err
	}
	if err := b.refuseOtherClockKind(); err != nil {
		return Checkpoint{}, err
	}
	if b.window != nil && b.window.closed {
		// A closed window's tree is final: its final checkpoint is the one
		// it gives.
		return b.window.final, nil
	}
	b.checkpointing = true
	defer func() { b.checkpointing = false }()
	// A book closed into a windowed store commits no index root after its
	// close: its book_close stays its last record (evidencebook#808).
	closedBook := len(b.log) > 0 && b.log[len(b.log)-1].Header.RecordType == RecordTypeBookClose
	for _, index := range b.index {
		if closedBook {
			break
		}
		root := index.Root()
		if b.roots[root.Index] == root && root.Index != b.recommitRoot {
			continue
		}
		if lazy, ok := index.(lazyIndex); ok && !lazy.commitsWhenEmpty() && root.Size == 0 && root.Index != b.commitEmptyRoot {
			if _, committed := b.roots[root.Index]; !committed {
				continue
			}
		}
		statement, err := json.Marshal(struct {
			IndexRoot
			AsOfSeq uint64 `json:"as_of_seq"`
		}{root, uint64(len(b.log))})
		if err != nil {
			return Checkpoint{}, err
		}
		if _, err := b.appendLocked(ctx, Entry{RecordType: RecordTypeIndexRoot, EpistemicType: DerivedMetric, Statement: statement}); err != nil {
			return Checkpoint{}, err
		}
		b.roots[root.Index] = root
	}
	when := b.now()
	if at != nil {
		when = *at
	}
	cp, err := b.commitments.Checkpoint(ctx, when)
	if err != nil {
		return Checkpoint{}, err
	}
	if err := b.store.PutCheckpoint(ctx, cp); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

// Checkpoints returns every checkpoint this book has issued, oldest first.
func (b *Book) Checkpoints(ctx context.Context) ([]Checkpoint, error) {
	return b.store.Checkpoints(ctx)
}

// Release closes the store, substrate and operational index. It is
// idempotent, and afterwards every write (Append, AppendCapsule, Checkpoint,
// SetRetention) refuses with ErrReleased.
func (b *Book) Release() error {
	b.answering.Lock()
	defer b.answering.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.released {
		return nil
	}
	b.released = true
	return errors.Join(b.store.Release(), b.commitments.Release(), b.operational.Release())
}

func (b *Book) latestLocked(ctx context.Context) (Checkpoint, bool, error) {
	cp, err := b.commitments.Latest(ctx)
	if errors.Is(err, ErrNotFound) {
		return Checkpoint{}, false, nil
	}
	return cp, err == nil, err
}

func (b *Book) storedLocked(ctx context.Context, recordID string) (StoredRecord, error) {
	return b.store.GetRecord(ctx, recordID)
}

// refuseOtherClockKind refuses a write (a record or a checkpoint) into a book
// of the other clock kind than this Book was opened as.
func (b *Book) refuseOtherClockKind() error {
	if n := len(b.log); n > 0 && (b.log[n-1].Header.Reproduction != nil) != b.reproduction {
		return fmt.Errorf("%w: this book's records are %s, so it cannot be written as a %s book", ErrInvalid, markedWord(!b.reproduction), markedWord(b.reproduction))
	}
	return nil
}

func markedWord(reproduction bool) string {
	if reproduction {
		return "reproduction (caller-timed)"
	}
	return "live (wall-clock)"
}
