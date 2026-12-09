// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	emit "github.com/action-state-group/capsule-emit/go"
)

// WindowChainVersion is the v member of a window chain document: 2 when a
// window carries its boundary (a store with a grace, evidencebook#807), 1
// otherwise. A verifier takes both.
const WindowChainVersion = 2

// WindowChainVersionPredecessor is the v member of the chain of a store that
// continues a predecessor book (evidencebook#808): its since is the moment
// after the predecessor closed, its first window is partial, and a chain
// from that window carries the predecessor. A verifier that knows only 1 and
// 2 refuses it by its version.
const WindowChainVersionPredecessor = 3

// WindowChain is a run of consecutive closed windows of one windowed shelf,
// handed over with nothing else (evidencebook#689 §5; v 1, or 2 when a
// window carries its boundary, evidencebook#807): each window's open and
// close records with their inclusion proofs under its final checkpoint, that
// checkpoint, and for a window that had a grace its boundary checkpoint, a
// consistency proof to the final one and every record after the boundary.
// VerifyWindowChain checks it.
type WindowChain struct {
	V      int          `json:"v"`
	Base   string       `json:"base"`
	Period WindowPeriod `json:"period"`
	Since  string       `json:"since"`
	From   string       `json:"from"`
	To     string       `json:"to"`
	// Windows are the windows From through To, in order.
	Windows []ChainWindow `json:"windows"`
	// Predecessor is the JSONL book the store continues, carried by a v3
	// chain that starts at the store's first window (evidencebook#808).
	Predecessor *ChainPredecessor `json:"predecessor,omitempty"`
}

// ChainPredecessor is the book a converted store continues, in a chain: its
// book_close record with its inclusion proof under the book's final
// checkpoint, that checkpoint, and its witness receipts.
type ChainPredecessor struct {
	LogID           string            `json:"log_id"`
	Close           StoredRecord      `json:"close"`
	CloseProof      []byte            `json:"close_proof"`
	FinalCheckpoint []byte            `json:"final_checkpoint"`
	Receipts        []json.RawMessage `json:"receipts,omitempty"`
}

// ChainPredecessorFromBook builds the predecessor entry of a book closed
// into a windowed store (CloseForWindows). The shelf does not hold the
// book, so its host builds the entry and passes it in WindowChainOptions.
// receipts, when set, returns the witness receipts the host holds for the
// book's final checkpoint.
func ChainPredecessorFromBook(ctx context.Context, book *Book, receipts func(context.Context, Checkpoint) ([]json.RawMessage, error)) (*ChainPredecessor, error) {
	if !book.Closed() {
		return nil, fmt.Errorf("%w: book %s is not closed into a windowed store", ErrInvalid, book.id)
	}
	final, err := book.finalOfClosed(ctx)
	if err != nil {
		return nil, err
	}
	cllLog, ok := book.commitments.(*CLLSubstrate)
	if !ok {
		return nil, fmt.Errorf("%w: book %s is not on a CLL log", ErrUnsupported, book.id)
	}
	prover, err := cllLog.cllProver(ctx, final)
	if err != nil {
		return nil, err
	}
	book.mu.Lock()
	closeID := book.log[len(book.log)-1].RecordID
	book.mu.Unlock()
	out := &ChainPredecessor{LogID: final.LogID, FinalCheckpoint: bytes.Clone(final.Statement)}
	if out.Close, err = book.store.GetRecord(ctx, closeID); err != nil {
		return nil, err
	}
	if out.CloseProof, err = prover.inclusionProof(final.Entries); err != nil {
		return nil, err
	}
	if receipts != nil {
		if out.Receipts, err = receipts(ctx, final); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ChainWindow is one window of a WindowChain.
type ChainWindow struct {
	Label string `json:"label"`
	LogID string `json:"log_id"`
	// Open and Close are the window's first and last records as sealed:
	// canonical header, Capsule and Producer Envelope.
	Open  StoredRecord `json:"open"`
	Close StoredRecord `json:"close"`
	// OpenProof and CloseProof are cll-inclusion-proof octets under
	// FinalCheckpoint.
	OpenProof  []byte `json:"open_proof"`
	CloseProof []byte `json:"close_proof"`
	// FinalCheckpoint is the signed statement of a checkpoint of the
	// window's final tree.
	FinalCheckpoint []byte `json:"final_checkpoint"`
	// Receipts are witness receipts of FinalCheckpoint in the bundle form
	// (checkpoint.witnesses), when the holder has them.
	Receipts []json.RawMessage `json:"receipts,omitempty"`
	// Boundary is the tree the window held when it ended, for a window with
	// a grace: the next window's open record names it, and the final tree
	// must extend it with only late Closes and index roots.
	Boundary *ChainBoundary `json:"boundary,omitempty"`
	// Deals are, for a journal window (window_close/v2), its placed deal
	// books in its close's order, each proved to extend its tree at the
	// close (evidencebook#797 §4).
	Deals []ChainDeal `json:"deals,omitempty"`
}

// ChainDeal is one placed deal book of a journal window in a chain: the
// signed checkpoint of its tree at the window's close (the tree the close
// lists), its latest signed checkpoint when the chain was cut, and a CLL
// consistency proof from the first to the second (empty when they are one
// tree). A deal's answer in a report over windows is at Latest's tree, so a
// fork of the book cannot answer for it.
type ChainDeal struct {
	LogID       string `json:"log_id"`
	Closed      []byte `json:"closed"`
	Latest      []byte `json:"latest"`
	Consistency []byte `json:"consistency,omitempty"`
}

// ChainBoundary is a window's boundary in a chain (evidencebook#807): the
// boundary checkpoint, a CLL consistency proof from it to the final
// checkpoint, and every record after it up to the close record.
type ChainBoundary struct {
	Checkpoint  []byte            `json:"checkpoint"`
	Receipts    []json.RawMessage `json:"receipts,omitempty"`
	Consistency []byte            `json:"consistency"`
	// Tail is every record after the boundary's last leaf up to the one
	// before the close record, in position order, each with its inclusion
	// proof under the final checkpoint.
	Tail []ChainTail `json:"tail"`
}

// ChainTail is one record of a boundary's tail.
type ChainTail struct {
	Record StoredRecord `json:"record"`
	Proof  []byte       `json:"proof"`
}

// WindowChainOptions selects what Shelf.WindowChain carries.
type WindowChainOptions struct {
	// Receipts returns the witness receipts the host holds for a window's
	// final or boundary checkpoint, in the bundle form; nil carries none. It runs under the
	// shelf's lock and must not call back into the Shelf.
	Receipts func(ctx context.Context, final Checkpoint) ([]json.RawMessage, error)
	// Predecessor is the predecessor book's entry (ChainPredecessorFromBook)
	// for a store that continues one: a chain from the store's first window
	// needs it.
	Predecessor *ChainPredecessor
}

// WindowChain rolls the shelf and returns the chain of windows from through
// to (labels, inclusive). Every window in the range must be closed: an open
// window has no final tree yet.
func (s *Shelf) WindowChain(ctx context.Context, from, to string, opts WindowChainOptions) (WindowChain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released {
		return WindowChain{}, ErrReleased
	}
	if err := s.windowed(); err != nil {
		return WindowChain{}, err
	}
	policy := s.cfg.Window
	first, err := policy.window(from)
	if err != nil {
		return WindowChain{}, err
	}
	last, err := policy.window(to)
	if err != nil {
		return WindowChain{}, err
	}
	if last.Start.Before(first.Start) {
		return WindowChain{}, fmt.Errorf("%w: window %s is before %s", ErrInvalid, to, from)
	}
	if _, err := s.rollLocked(ctx); err != nil {
		return WindowChain{}, err
	}
	rows, err := s.windowRowsLocked(ctx)
	if err != nil {
		return WindowChain{}, err
	}
	byLabel := make(map[string]windowRow, len(rows))
	for _, row := range rows {
		byLabel[row.Label] = row
	}
	chain := WindowChain{V: WindowChainVersion, Base: policy.Base, Period: policy.Period, Since: windowTime(policy.Since), From: from, To: to}
	for w := first; !w.Start.After(last.Start); w = policy.Period.Next(w) {
		row, ok := byLabel[w.Label]
		if !ok {
			return WindowChain{}, fmt.Errorf("%w: window %s has no book on this shelf", ErrNotFound, w.Label)
		}
		if row.inGrace() {
			return WindowChain{}, fmt.Errorf("%w: window %s is in grace until %s; no final checkpoint yet", ErrInGrace, w.Label, windowTime(w.End.Add(policy.Grace)))
		}
		if row.state != windowClosed {
			return WindowChain{}, fmt.Errorf("%w: window %s is still open: it has no final tree yet", ErrInvalid, w.Label)
		}
		entry, err := s.chainWindowLocked(ctx, row, opts)
		if err != nil {
			return WindowChain{}, err
		}
		chain.Windows = append(chain.Windows, entry)
	}
	chain.V = 1
	for _, w := range chain.Windows {
		if w.Boundary != nil {
			chain.V = WindowChainVersion
		}
	}
	if policy.Predecessor != nil {
		chain.V = WindowChainVersionPredecessor
		if first.Label == policy.first().Label {
			if opts.Predecessor == nil {
				return WindowChain{}, fmt.Errorf("%w: a chain from window %s, the store's first, carries the predecessor book it continues; pass it in WindowChainOptions", ErrInvalid, first.Label)
			}
			chain.Predecessor = opts.Predecessor
		}
	}
	return chain, nil
}

func (s *Shelf) chainWindowLocked(ctx context.Context, row windowRow, opts WindowChainOptions) (ChainWindow, error) {
	book, err := s.openLocked(ctx, row.logID)
	if err != nil {
		return ChainWindow{}, err
	}
	book.mu.Lock()
	log, final := book.logLocked(), book.window.final
	book.mu.Unlock()
	if len(log) < 2 || uint64(len(log)) != final.Entries {
		return ChainWindow{}, fmt.Errorf("%w: closed window %s holds %d records, its final tree %d", ErrCorrupt, row.Label, len(log), final.Entries)
	}
	cllLog, ok := book.commitments.(*CLLSubstrate)
	if !ok {
		return ChainWindow{}, fmt.Errorf("%w: window %s is not on a CLL log", ErrUnsupported, row.Label)
	}
	prover, err := cllLog.cllProver(ctx, final)
	if err != nil {
		return ChainWindow{}, err
	}
	out := ChainWindow{Label: row.Label, LogID: row.logID, FinalCheckpoint: bytes.Clone(final.Statement)}
	for _, end := range []struct {
		record *StoredRecord
		proof  *[]byte
		seq    uint64
	}{{&out.Open, &out.OpenProof, 1}, {&out.Close, &out.CloseProof, final.Entries}} {
		if *end.record, err = book.store.GetRecord(ctx, log[end.seq-1].RecordID); err != nil {
			return ChainWindow{}, err
		}
		if *end.proof, err = prover.inclusionProof(end.seq); err != nil {
			return ChainWindow{}, err
		}
	}
	if opts.Receipts != nil {
		if out.Receipts, err = opts.Receipts(ctx, final); err != nil {
			return ChainWindow{}, err
		}
	}
	if row.boundaryEntries > 0 {
		if out.Boundary, err = chainBoundary(ctx, book, prover, row, log, final, opts); err != nil {
			return ChainWindow{}, err
		}
	}
	if s.cfg.Window.Journal {
		if out.Deals, err = s.chainDealsLocked(ctx, log[final.Entries-1]); err != nil {
			return ChainWindow{}, err
		}
	}
	return out, nil
}

// chainDealsLocked proves each deal a journal window's close lists: its
// checkpoint at the close, its newest stored checkpoint, and the
// consistency proof between them.
func (s *Shelf) chainDealsLocked(ctx context.Context, closing Record) ([]ChainDeal, error) {
	var cs WindowCloseStatement
	if err := decodeStrict(closing.Header.Statement, &cs); err != nil {
		return nil, fmt.Errorf("%w: window close record %s: %v", ErrCorrupt, closing.RecordID, err)
	}
	var out []ChainDeal
	for _, tree := range cs.Placed {
		book, err := s.openLocked(ctx, tree.LogID)
		if err != nil {
			return nil, err
		}
		closed, err := finalCheckpoint(ctx, book, tree.Entries, tree.Root)
		if err != nil {
			return nil, err
		}
		stored, err := book.store.Checkpoints(ctx)
		if err != nil {
			return nil, err
		}
		latest := closed
		for _, cp := range stored {
			if cp.Kind == SubstrateKindCLL && cp.TreeSize > latest.TreeSize {
				latest = cp
			}
		}
		deal := ChainDeal{LogID: tree.LogID, Closed: bytes.Clone(closed.Statement), Latest: bytes.Clone(latest.Statement)}
		if latest.TreeSize != closed.TreeSize {
			cllLog, ok := book.commitments.(*CLLSubstrate)
			if !ok {
				return nil, fmt.Errorf("%w: deal book %s is not on a CLL log", ErrUnsupported, tree.LogID)
			}
			prover, err := cllLog.cllProver(ctx, latest)
			if err != nil {
				return nil, err
			}
			if deal.Consistency, err = prover.consistencyProof(closed.TreeSize, latest.TreeSize); err != nil {
				return nil, err
			}
		}
		out = append(out, deal)
	}
	return out, nil
}

// chainBoundary builds a window's boundary entry: its checkpoint, the
// consistency proof to the final checkpoint, and the tail's records with
// their proofs under it.
func chainBoundary(ctx context.Context, book *Book, prover *cllProver, row windowRow, log []Record, final Checkpoint, opts WindowChainOptions) (*ChainBoundary, error) {
	boundary, err := finalCheckpoint(ctx, book, row.boundaryEntries, row.boundaryRoot)
	if err != nil {
		return nil, err
	}
	consistency, err := prover.consistencyProof(boundary.TreeSize, final.TreeSize)
	if err != nil {
		return nil, err
	}
	out := &ChainBoundary{Checkpoint: bytes.Clone(boundary.Statement), Consistency: consistency, Tail: []ChainTail{}}
	if opts.Receipts != nil {
		if out.Receipts, err = opts.Receipts(ctx, boundary); err != nil {
			return nil, err
		}
	}
	for seq := boundary.Entries + 1; seq < final.Entries; seq++ {
		stored, err := book.store.GetRecord(ctx, log[seq-1].RecordID)
		if err != nil {
			return nil, err
		}
		proof, err := prover.inclusionProof(seq)
		if err != nil {
			return nil, err
		}
		out.Tail = append(out.Tail, ChainTail{Record: stored, Proof: proof})
	}
	return out, nil
}

// VerifyChainOptions are what a verifier of a window chain brings: the
// holder's checkpoint key, and, where the agreement names witnesses, their
// directory, under which every window's final checkpoint must carry a
// verifying receipt.
type VerifyChainOptions struct {
	// CheckpointKey is the key id every final checkpoint must be signed by.
	CheckpointKey string
	// Witnesses, when non-empty, makes every window need at least one
	// receipt, and every receipt carried must verify under it.
	Witnesses []WitnessRow
	// ProducerKeys resolve records an ML-DSA key signed (raw ML-DSA public
	// keys); an Ed25519 record carries its key.
	ProducerKeys [][]byte
}

// VerifiedWindow is one window a chain proved: its bounds and final tree.
type VerifiedWindow struct {
	Window
	Final WindowTree `json:"final"`
	// Boundary is the tree the window held when it ended and entered its
	// grace, the one the next window's open record names; nil with no grace.
	Boundary *WindowTree `json:"boundary,omitempty"`
	// RecordKey is the hex public key that signed the window's records.
	RecordKey string `json:"record_key"`
	// Partial is set on the first window of a store that continues a
	// predecessor book: it starts at the conversion, after its period's
	// start (evidencebook#808).
	Partial bool `json:"partial,omitempty"`
	// Predecessor is, on the store's first window, the predecessor book's
	// final tree the chain carried and proved (evidencebook#808).
	Predecessor *WindowTree `json:"predecessor,omitempty"`
	// Note is set on a chain's first window when it starts after the first
	// window of a store that continues a predecessor book, which the chain
	// then does not include.
	Note string `json:"note,omitempty"`
	// Placed is, for a journal window (window_close/v2), the books its close
	// lists as placed in it, each with its tree at the close
	// (evidencebook#797 §3); nil for version 1.
	Placed []WindowTree `json:"placed,omitempty"`
	// Proved is, for each deal in Placed, the latest tree the chain proved
	// extends its tree at the close, by log id; a deal whose proof failed
	// (a finding names it) has none.
	Proved map[string]WindowTree `json:"proved,omitempty"`
}

// ChainFinding is one failure of a window chain or a report's coverage,
// named so a reader sees which window failed and how.
type ChainFinding struct {
	Window string `json:"window,omitempty"`
	Text   string `json:"text"`
}

func (f ChainFinding) String() string { return f.Text }

// VerifyWindowChain checks a window chain with nothing but itself and the
// options: each final checkpoint's signature, key and log; the open record
// at the first leaf and the close record at the last; the labels consecutive
// from the policy's first window; each open record's bounds its label's; each
// previous the prior window's boundary tree when it had one, else its final
// tree; and for a window with a boundary, the one its close record names,
// that the final tree extends it, and that every record after it is a
// close/v1 for a period inside the window or an index root. It returns the windows proved
// and a finding for each failure; a chain with any finding proves nothing
// about its range. What a chain never shows: that an answer holds every row
// of its window, or, without witnesses, that a window was not re-cut and the
// later ones re-signed by the holder's one key, or that a holder did not
// delay a window's boundary past its end to place ordinary records before it.
func VerifyWindowChain(chain WindowChain, opts VerifyChainOptions) ([]VerifiedWindow, []ChainFinding) {
	var findings []ChainFinding
	fail := func(window, format string, args ...any) {
		findings = append(findings, ChainFinding{Window: window, Text: fmt.Sprintf(format, args...)})
	}
	if chain.V != 1 && chain.V != WindowChainVersion && chain.V != WindowChainVersionPredecessor {
		fail("", "window chain version %d is not 1, %d or %d", chain.V, WindowChainVersion, WindowChainVersionPredecessor)
		return nil, findings
	}
	if !chain.Period.valid() {
		fail("", "window period %q is not one of day, week, month, quarter, year", chain.Period)
		return nil, findings
	}
	since, err := time.Parse(time.RFC3339, chain.Since)
	continues := chain.V == WindowChainVersionPredecessor
	if err != nil || (!continues && !since.Equal(chain.Period.start(since))) {
		fail("", "since %q is not the start of a %s", chain.Since, chain.Period)
		return nil, findings
	}
	// A store that continues a predecessor starts at its since: its first
	// window is partial (evidencebook#808).
	policy := WindowPolicy{Period: chain.Period, Base: chain.Base, Since: since}
	first, err := policy.window(chain.From)
	if err != nil {
		fail("", "from: %v", err)
		return nil, findings
	}
	last, err := policy.window(chain.To)
	if err != nil {
		fail("", "to: %v", err)
		return nil, findings
	}
	if chain.Predecessor != nil && (!continues || !first.Start.Equal(since)) {
		fail("", "the chain carries a predecessor book but is not a version %d chain from the store's first window", WindowChainVersionPredecessor)
		return nil, findings
	}
	if first.Start.Before(since) {
		fail(chain.From, "window %s is before the chain began (%s)", chain.From, chain.Since)
	}
	if last.Start.Before(first.Start) {
		fail("", "the chain's range %s..%s is empty", chain.From, chain.To)
		return nil, findings
	}
	var verified []VerifiedWindow
	var prior *VerifiedWindow
	expected := first
	for i, cw := range chain.Windows {
		if expected.Start.After(last.Start) {
			fail(cw.Label, "window %s is past the chain's end %s", cw.Label, chain.To)
			break
		}
		if cw.Label != expected.Label {
			fail(expected.Label, "chain breaks at %s: the next window carried is %s", expected.Label, cw.Label)
			return verified, findings
		}
		v, ok := verifyChainWindow(chain, cw, expected, since, prior, opts, fail)
		if !ok {
			return verified, findings
		}
		if i == 0 && continues && !expected.Start.Equal(since) {
			v.Note = "continues from a predecessor book, not included (as the chain's version and since state)"
		}
		if i > 0 && v.RecordKey != verified[0].RecordKey {
			fail(cw.Label, "window %s's records are signed by another key than the chain's", cw.Label)
		}
		verified = append(verified, v)
		prior = &verified[len(verified)-1]
		expected = chain.Period.Next(expected)
	}
	if !expected.Start.After(last.Start) {
		fail(expected.Label, "chain breaks at %s: the chain ends before %s", expected.Label, chain.To)
	}
	return verified, findings
}

// verifyChainWindow checks one window against what precedes it, reporting
// through fail; ok is false when the window is not proved.
func verifyChainWindow(chain WindowChain, cw ChainWindow, w Window, since time.Time, prior *VerifiedWindow, opts VerifyChainOptions, fail func(string, string, ...any)) (VerifiedWindow, bool) {
	label := w.Label
	if want := w.LogID(chain.Base); cw.LogID != want {
		fail(label, "window %s's log is %q, not %q", label, cw.LogID, want)
		return VerifiedWindow{}, false
	}
	cp, err := readSignedCheckpoint(cw.FinalCheckpoint, opts.CheckpointKey)
	if err != nil {
		fail(label, "window %s's final checkpoint: %v", label, err)
		return VerifiedWindow{}, false
	}
	if cp.LogID != cw.LogID {
		fail(label, "window %s's final checkpoint is of log %q", label, cp.LogID)
		return VerifiedWindow{}, false
	}
	if cp.Entries < 2 {
		fail(label, "window %s's final tree holds %d records, fewer than its open and close", label, cp.Entries)
		return VerifiedWindow{}, false
	}
	if len(opts.Witnesses) > 0 {
		if len(cw.Receipts) == 0 {
			fail(label, "window %s not witnessed: its final checkpoint carries no receipt", label)
			return VerifiedWindow{}, false
		}
		if err := verifyCarriedReceipts(cw.FinalCheckpoint, cw.Receipts, opts.Witnesses); err != nil {
			fail(label, "window %s not witnessed: %v", label, err)
			return VerifiedWindow{}, false
		}
	}
	open, openKey, err := windowChainRecord(cw.Open, cp, 1, cw.OpenProof, opts.ProducerKeys)
	if err != nil {
		fail(label, "window %s's open record: %v", label, err)
		return VerifiedWindow{}, false
	}
	closing, closeKey, err := windowChainRecord(cw.Close, cp, cp.Entries, cw.CloseProof, opts.ProducerKeys)
	if err != nil {
		fail(label, "window %s's close record: %v", label, err)
		return VerifiedWindow{}, false
	}
	if openKey != closeKey {
		fail(label, "window %s's open and close records are signed by two keys", label)
		return VerifiedWindow{}, false
	}
	if open.RecordType != RecordTypeWindowOpen || closing.RecordType != RecordTypeWindowClose || open.BookID != cw.LogID || closing.BookID != cw.LogID {
		fail(label, "window %s's first and last records are not its open and close", label)
		return VerifiedWindow{}, false
	}
	var os WindowOpenStatement
	var cs WindowCloseStatement
	decoded := decodeStrict(open.Statement, &os) == nil && decodeStrict(closing.Statement, &cs) == nil
	// Version 1 carries no placed list; version 2 is a journal window's.
	closeVersionOK := cs.RecordVersion == WindowCloseVersion && cs.Placed == nil || cs.RecordVersion == WindowCloseVersionV2
	if !decoded || os.RecordVersion != WindowOpenVersion || !closeVersionOK {
		fail(label, "window %s's open or close record does not carry its body", label)
		return VerifiedWindow{}, false
	}
	start, end := windowTime(w.Start), windowTime(w.End)
	if os.Period != chain.Period || os.Label != label || os.Start != start || os.End != end ||
		cs.Period != chain.Period || cs.Label != label || cs.Start != start || cs.End != end {
		fail(label, "window %s bounds differ from its label's [%s, %s)", label, start, end)
		return VerifiedWindow{}, false
	}
	var predecessor *WindowTree
	switch {
	case w.Start.Equal(since) && chain.V == WindowChainVersionPredecessor:
		if os.Previous == nil {
			fail(label, "chain breaks at %s: the store continues a predecessor book, and its first window names none", label)
			return VerifiedWindow{}, false
		}
		tree, ok := verifyPredecessor(chain, *os.Previous, label, openKey, since, opts, fail)
		if !ok {
			return VerifiedWindow{}, false
		}
		predecessor = tree
	case w.Start.Equal(since) && os.Previous != nil:
		fail(label, "chain breaks at %s: the chain's first window names a previous one", label)
		return VerifiedWindow{}, false
	case !w.Start.Equal(since) && os.Previous == nil:
		fail(label, "chain breaks at %s: a new chain began", label)
		return VerifiedWindow{}, false
	case prior != nil && *os.Previous != prior.next():
		fail(label, "chain breaks at %s: its open record names a previous tree other than window %s's final tree", label, prior.Label)
		return VerifiedWindow{}, false
	}
	if cs.RecordVersion == WindowCloseVersionV2 {
		// A journal window's placed list (evidencebook#797 §3): only on a
		// chain of journal windows, each book once, in log id order, none
		// of them a window book.
		ok := chain.Base == JournalLogID
		for i, tree := range cs.Placed {
			if tree.LogID == "" || tree.LogID == JournalLogID || strings.HasPrefix(tree.LogID, JournalLogID+"/") || tree.Entries == 0 || !hex64.MatchString(tree.Root) || i > 0 && cs.Placed[i-1].LogID >= tree.LogID {
				ok = false
			}
		}
		if !ok {
			fail(label, "window %s's close lists its placed books out of order, twice, or on a chain that is not a journal's", label)
			return VerifiedWindow{}, false
		}
	}
	verified := VerifiedWindow{Window: w, Final: WindowTree{LogID: cw.LogID, Entries: cp.Entries, Root: cp.Root}, RecordKey: openKey, Predecessor: predecessor, Partial: chain.Period.Partial(w)}
	if cs.RecordVersion == WindowCloseVersionV2 {
		verified.Placed = append([]WindowTree{}, cs.Placed...)
		verified.Proved = verifyChainDeals(cw, cs.Placed, label, opts, fail)
	} else if len(cw.Deals) > 0 {
		fail(label, "window %s carries deals, but its close lists none", label)
		return VerifiedWindow{}, false
	}
	// The close record, in the final tree, names the boundary the window
	// took: a chain carries exactly that one, so it can neither swap nor
	// drop it (evidencebook#807).
	switch {
	case cs.Boundary == nil && cw.Boundary != nil:
		fail(label, "window %s carries a boundary its close record does not name", label)
		return VerifiedWindow{}, false
	case cs.Boundary != nil && cw.Boundary == nil:
		fail(label, "window %s's close record names a boundary the chain does not carry", label)
		return VerifiedWindow{}, false
	case cs.Boundary != nil && chain.V < WindowChainVersion:
		fail(label, "window %s has a boundary, which a version 1 chain cannot carry", label)
		return VerifiedWindow{}, false
	}
	if cw.Boundary != nil {
		boundary, ok := verifyBoundary(cw, cp, w, openKey, opts, fail)
		if !ok {
			return VerifiedWindow{}, false
		}
		if *boundary != *cs.Boundary {
			fail(label, "window %s carries a boundary other than the one its close record names", label)
			return VerifiedWindow{}, false
		}
		verified.Boundary = boundary
	}
	return verified, true
}

// verifyPredecessor checks the predecessor book a v3 chain carries against
// the tree its first window names (evidencebook#808): its final checkpoint
// under the holder's key, of its log; its receipts under witnesses; its
// book_close record at the last leaf, signed by the windows' key, naming
// this store as its successor and closed just before its since; and that
// tree. A record after the close cannot pass: the close is proved the last
// leaf of the tree the first window names.
func verifyPredecessor(chain WindowChain, named WindowTree, label, recordKey string, since time.Time, opts VerifyChainOptions, fail func(string, string, ...any)) (*WindowTree, bool) {
	p := chain.Predecessor
	if p == nil {
		fail(label, "chain breaks at %s: its open record names a predecessor book the chain does not carry", label)
		return nil, false
	}
	cp, err := readSignedCheckpoint(p.FinalCheckpoint, opts.CheckpointKey)
	if err != nil {
		fail(label, "the predecessor book's final checkpoint: %v", err)
		return nil, false
	}
	if cp.LogID != p.LogID {
		fail(label, "the predecessor book's final checkpoint is of log %q, not %q", cp.LogID, p.LogID)
		return nil, false
	}
	if len(opts.Witnesses) > 0 {
		if len(p.Receipts) == 0 {
			fail(label, "predecessor not witnessed: its final checkpoint carries no receipt")
			return nil, false
		}
		if err := verifyCarriedReceipts(p.FinalCheckpoint, p.Receipts, opts.Witnesses); err != nil {
			fail(label, "predecessor not witnessed: %v", err)
			return nil, false
		}
	}
	closing, key, err := windowChainRecord(p.Close, cp, cp.Entries, p.CloseProof, opts.ProducerKeys)
	if err != nil {
		fail(label, "the predecessor book's close record: %v", err)
		return nil, false
	}
	var stated BookCloseStatement
	if closing.RecordType != RecordTypeBookClose || decodeStrict(closing.Statement, &stated) != nil || stated.RecordVersion != BookCloseVersion {
		fail(label, "the predecessor book's last record is not its book_close")
		return nil, false
	}
	if key != recordKey {
		fail(label, "the predecessor book's close is signed by another key than the windows'")
		return nil, false
	}
	closedAt, err := time.Parse(time.RFC3339Nano, closing.CommittedAt)
	if err != nil || stated.Successor.Base != chain.Base || stated.Successor.Period != chain.Period || !SuccessorSince(closedAt).Equal(since) {
		fail(label, "the predecessor book's close names another successor than this store (%s windows under %q from %s)", chain.Period, chain.Base, chain.Since)
		return nil, false
	}
	tree := WindowTree{LogID: p.LogID, Entries: cp.Entries, Root: cp.Root}
	if tree != named {
		fail(label, "chain breaks at %s: its open record names a predecessor tree other than the predecessor book's final tree", label)
		return nil, false
	}
	return &tree, true
}

// next is the tree the next window's open record must name.
func (v VerifiedWindow) next() WindowTree {
	if v.Boundary != nil {
		return *v.Boundary
	}
	return v.Final
}

// verifyBoundary checks a window's boundary (evidencebook#807): its
// checkpoint, that the final tree extends it, and that every record after
// it up to the close record is in the tail, contiguous, and a close/v1 for
// a period inside the window, a held_bundle such a Close cites, or an index
// root. The tail is positional, so a
// record whose commit time was set back cannot be left out of it.
func verifyBoundary(cw ChainWindow, final signedCheckpoint, w Window, recordKey string, opts VerifyChainOptions, fail func(string, string, ...any)) (*WindowTree, bool) {
	label, b := w.Label, cw.Boundary
	bcp, err := readSignedCheckpoint(b.Checkpoint, opts.CheckpointKey)
	if err != nil {
		fail(label, "window %s's boundary checkpoint: %v", label, err)
		return nil, false
	}
	if bcp.LogID != cw.LogID || bcp.Entries == 0 || bcp.Entries >= final.Entries {
		fail(label, "window %s's boundary checkpoint is not of its log before its final tree", label)
		return nil, false
	}
	if len(opts.Witnesses) > 0 {
		if len(b.Receipts) == 0 {
			fail(label, "window %s not witnessed: its boundary checkpoint carries no receipt", label)
			return nil, false
		}
		if err := verifyCarriedReceipts(b.Checkpoint, b.Receipts, opts.Witnesses); err != nil {
			fail(label, "window %s not witnessed: %v", label, err)
			return nil, false
		}
	}
	if !consistencySizes(b.Consistency, bcp.TreeSize, final.TreeSize) || checkCLLConsistency(bcp.commitment, final.commitment, b.Consistency) != nil {
		fail(label, "window %s's final tree does not extend its boundary", label)
		return nil, false
	}
	if want := final.Entries - 1 - bcp.Entries; uint64(len(b.Tail)) != want {
		fail(label, "window %s's tail carries %d of the %d records after its boundary", label, len(b.Tail), want)
		return nil, false
	}
	// held is each late held_bundle no late Close has cited yet, by record
	// id: a Close citing a peer Close holds that bundle just before itself.
	held := map[string]uint64{}
	for i, t := range b.Tail {
		seq := bcp.Entries + 1 + uint64(i)
		h, key, err := windowChainRecord(t.Record, final, seq, t.Proof, opts.ProducerKeys)
		if err != nil {
			fail(label, "window %s's late record at %d: %v", label, seq, err)
			return nil, false
		}
		if key != recordKey || h.BookID != cw.LogID {
			fail(label, "window %s's late record at %d is not its own", label, seq)
			return nil, false
		}
		switch h.RecordType {
		case RecordTypeIndexRoot:
			var root struct {
				IndexRoot
				AsOfSeq uint64 `json:"as_of_seq"`
			}
			if decodeStrict(h.Statement, &root) != nil || root.AsOfSeq != seq-1 {
				fail(label, "window %s holds a malformed index_root record at %d", label, seq)
				return nil, false
			}
		case RecordTypeClose:
			if err := (&bookWindow{Window: w}).closeInside(h); err != nil {
				fail(label, "window %s holds a late Close at %d that is not a close/v1 for a period inside it", label, seq)
				return nil, false
			}
			for _, target := range h.LinksTo(Cites) {
				delete(held, target)
			}
		case RecordTypeHeldBundle:
			if heldForClose(h) != nil {
				fail(label, "window %s holds a late held_bundle record at %d that no Close relies on", label, seq)
				return nil, false
			}
			held[t.Record.RecordID] = seq
		default:
			fail(label, "window %s holds a late %s record at %d", label, h.RecordType, seq)
			return nil, false
		}
	}
	for _, seq := range held {
		fail(label, "window %s holds a late held_bundle record at %d that no late Close cites", label, seq)
		return nil, false
	}
	return &WindowTree{LogID: cw.LogID, Entries: bcp.Entries, Root: bcp.Root}, true
}

// consistencySizes reports whether cll-consistency-proof octets are from
// MMR size from to size to.
func consistencySizes(proof []byte, from, to uint64) bool {
	decoded, err := evidencerequest.DecodeCBOR(proof)
	parts, ok := decoded.([]any)
	if err != nil || !ok || len(parts) != 4 {
		return false
	}
	a, okA := evidencerequest.UintValue(parts[0])
	b, okB := evidencerequest.UintValue(parts[1])
	return okA && okB && a == from && b == to
}

// windowChainRecord checks a sealed record of a chain: its capsule commits its
// header and verifies as its id, its envelope is signed, its header names
// its position, and its id is the leaf at that position under cp.
func windowChainRecord(sr StoredRecord, cp signedCheckpoint, seq uint64, proof []byte, keys [][]byte) (Header, string, error) {
	if err := checkCapsuleCommitsHeader(sr.RecordID, sr.Capsule, sr.Header); err != nil {
		return Header{}, "", err
	}
	envelope, err := emit.VerifyEnvelopeWithKeys(sr.RecordID, sr.Envelope, keys...)
	if err != nil {
		return Header{}, "", fmt.Errorf("%w: envelope: %v", ErrInvalid, err)
	}
	record, err := decodeStored(StoredRecord{Seq: seq, RecordID: sr.RecordID, Header: sr.Header, Capsule: sr.Capsule})
	if err != nil {
		return Header{}, "", err
	}
	entry, err := decodeRecordID(sr.RecordID)
	if err != nil {
		return Header{}, "", err
	}
	if err := checkProofLeaf(proof, seq-1); err != nil {
		return Header{}, "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := checkCLLInclusion(cp, entry, proof, nil); err != nil {
		return Header{}, "", fmt.Errorf("%w: not the leaf at %d under the final checkpoint: %v", ErrInvalid, seq, err)
	}
	return record.Header, hex.EncodeToString(envelope.PublicKey), nil
}

// verifyChainDeals checks a journal window's deals against the trees its
// close lists: one entry per placed book in that order, its closed
// checkpoint signed by the holder and of that tree, its latest checkpoint
// signed and of the same log, and the latest tree extending the closed one.
// It returns the proved latest trees; each failure is a named finding.
func verifyChainDeals(cw ChainWindow, placed []WindowTree, label string, opts VerifyChainOptions, fail func(string, string, ...any)) map[string]WindowTree {
	proved := map[string]WindowTree{}
	if len(cw.Deals) != len(placed) {
		fail(label, "window %s carries %d deals, and its close lists %d", label, len(cw.Deals), len(placed))
		return proved
	}
	for i, tree := range placed {
		d := cw.Deals[i]
		if d.LogID != tree.LogID {
			fail(label, "window %s's deals are not the ones its close lists", label)
			return proved
		}
		closed, err := readSignedCheckpoint(d.Closed, opts.CheckpointKey)
		if err != nil || closed.LogID != tree.LogID || closed.Entries != tree.Entries || closed.Root != tree.Root {
			fail(label, "%s of window %s: its checkpoint at the close is not the tree the close lists", tree.LogID, label)
			continue
		}
		latest, err := readSignedCheckpoint(d.Latest, opts.CheckpointKey)
		if err != nil || latest.LogID != tree.LogID {
			fail(label, "%s of window %s: its latest checkpoint is not of its log under the holder's key", tree.LogID, label)
			continue
		}
		extends := latest.TreeSize == closed.TreeSize && latest.Root == closed.Root && len(d.Consistency) == 0
		if latest.TreeSize > closed.TreeSize {
			extends = consistencySizes(d.Consistency, closed.TreeSize, latest.TreeSize) && checkCLLConsistency(closed.commitment, latest.commitment, d.Consistency) == nil
		}
		if !extends {
			fail(label, "%s of window %s: its latest tree does not extend its tree at the close", tree.LogID, label)
			continue
		}
		proved[tree.LogID] = WindowTree{LogID: tree.LogID, Entries: latest.Entries, Root: latest.Root}
	}
	return proved
}
