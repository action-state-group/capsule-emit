// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// flakySubstrate fails the next N appends, then behaves.
type flakySubstrate struct {
	Substrate
	failures int
}

func (f *flakySubstrate) Append(ctx context.Context, recordID string, at time.Time) (uint64, error) {
	if f.failures > 0 {
		f.failures--
		return 0, errors.New("substrate unavailable")
	}
	return f.Substrate.Append(ctx, recordID, at)
}

// A transient substrate failure must not let a second record claim the same
// position, and the book must reopen afterwards.
func TestTransientSubstrateFailureKeepsPositionsDense(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	book, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, book, observation("s", "one"))
	flaky.failures = 1
	if _, err := book.Append(ctx, observation("s", "two")); err == nil {
		t.Fatal("the failing append reported success")
	}
	third := mustAppend(t, book, observation("s", "three"))
	if third.Seq != 3 || book.Size() != 3 {
		t.Fatalf("the stored-but-uncommitted record must keep seq 2: third at %d, size %d", third.Seq, book.Size())
	}
	if err := book.Release(); err != nil {
		t.Fatal(err)
	}
	reopened := f.open(t)
	if reopened.Size() != 3 {
		t.Fatalf("reopen after a transient failure: size %d", reopened.Size())
	}
}

func TestCheckpointEveryOneTerminatesWithoutDuplicateRoots(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	cfg := f.config(t)
	cfg.CheckpointEvery = 1
	book, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		mustAppend(t, book, observation("s", "one"))
		mustAppend(t, book, observation("s", "two"))
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Append with CheckpointEvery=1 did not return")
	}
	roots, err := book.Query(ctx, Filter{RecordType: RecordTypeIndexRoot})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[IndexRoot]bool)
	for _, r := range roots {
		var root IndexRoot
		if err := json.Unmarshal(r.Header.Statement, &root); err != nil {
			t.Fatal(err)
		}
		if seen[root] {
			t.Fatalf("index root %+v committed twice", root)
		}
		seen[root] = true
	}
	if err := book.Release(); err != nil {
		t.Fatal(err)
	}
	reopened := f.open(t)
	before := reopened.Size()
	if _, err := reopened.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if reopened.Size() != before {
		t.Fatal("reopening re-committed unchanged index roots")
	}
}

// A peer that withholds headers has not given a complete account, so none of
// our halves can be proved absent on its side.
func TestReconcileWithheldPeerHeadersNeverProveAbsence(t *testing.T) {
	ctx := context.Background()
	a, b := twoBooks(t)
	if _, err := a.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	anchor, err := b.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exchanges, err := b.Query(ctx, Filter{RecordType: "exchange"})
	if err != nil {
		t.Fatal(err)
	}
	// Disclose one exchange header; the other two ride along header-less.
	bundle, err := b.Bundle(ctx, BundleRequest{Root: exchanges[0].RecordID, ClosureDepth: 1, At: &anchor})
	if err != nil {
		t.Fatal(err)
	}
	peer, err := VerifyBundle(bundle.JSON)
	if err != nil {
		t.Fatal(err)
	}
	recon, err := a.Reconcile(ctx, ReconcileInput{Peer: peer, RecordType: "exchange", Compare: SamePayloadCommitments})
	if err != nil {
		t.Fatal(err)
	}
	if recon.PeerComplete || recon.Tallies.AOnly != 0 || recon.Tallies.Matched != 1 {
		t.Fatalf("withheld peer headers must leave our unpaired halves INSUFFICIENT: %+v", recon.Tallies)
	}
}

func TestPairingDoesNotDependOnOrder(t *testing.T) {
	ex := func(id, e, r string) Half {
		return Half{RecordID: id, Correlation: Correlation{ExchangeID: e, RequestDigest: r}, Covered: true, Trusted: true}
	}
	agree := func(Half, Half) bool { return true }
	// A1 would take B1 by request digest before A2 could join it on exchange_id.
	a := HalfSet{Complete: true, Halves: []Half{ex("A1", "", "D"), ex("A2", "E", "D")}}
	b := HalfSet{Complete: true, Halves: []Half{ex("B1", "E", "D")}}
	results, _ := ReconcileHalves(a, b, agree)
	if !slices.Contains(results, PairResult{State: Matched, JoinKey: JoinExchangeID, A: "A2", B: "B1"}) {
		t.Fatalf("exchange_id must pair globally before the request_digest fallback: %+v", results)
	}
	// An exact exchange_id + request_digest match beats a conflicting one.
	a = HalfSet{Complete: true, Halves: []Half{ex("A", "E", "D1")}}
	b = HalfSet{Complete: true, Halves: []Half{ex("Bx", "E", "D2"), ex("By", "E", "D1")}}
	_, tallies := ReconcileHalves(a, b, agree)
	if tallies.Conflicting != 0 || tallies.Matched != 1 {
		t.Fatalf("an exact counterpart exists, yet: %+v", tallies)
	}
}

func TestRespondNeverDisclosesPayloadBytes(t *testing.T) {
	book := newFixture(t, "book-a", 1).open(t)
	secret := mustAppend(t, book, observation("private", "SECRET-PAYLOAD"))
	asked := mustAppend(t, book, Entry{RecordType: "claim", EpistemicType: ProducerClaim, SubjectRef: "asked", CounterpartyRef: "peer-1", Links: []Link{{Type: Cites, Target: secret.RecordID}}, Payloads: [][]byte{[]byte("OWN-PAYLOAD")}})
	opts := RespondOptions{AuthenticatedRequester: "peer-1", Policy: DefaultSharePolicy()}
	// The record peer-1 is party to, and the exchange of the record it
	// cites: both answer with peer-1's own record alone.
	for _, subject := range []Subject{{Kind: SubjectRecord, Digest: asked.RecordID}, {Kind: SubjectExchange, Digest: secret.RecordID}} {
		reply, _ := respondWith(t, book, jsonRequest(t, EvidenceRequest{Subject: subject, Coverage: fresh()}), opts)
		e := mustEnvelope(t, reply)
		for _, leak := range []string{"SECRET", "OWN-PAYLOAD", "peer-1"} {
			if bytes.Contains(reply.Octets, []byte(leak)) || bytes.Contains(e.Artifact, []byte(leak)) || strings.Contains(hex.EncodeToString(e.Artifact), hex.EncodeToString([]byte(leak))) {
				t.Fatalf("a %s answer carried %q", subject.Kind, leak)
			}
		}
	}
	// The cited record itself, and every subject that would reach it, is
	// not peer-1's.
	for _, subject := range []Subject{{Kind: SubjectRecord, Digest: secret.RecordID}, {Kind: SubjectFullHistory}, {Kind: SubjectCorrelation, Correlation: "private"}} {
		reply, _ := respondWith(t, book, jsonRequest(t, EvidenceRequest{Subject: subject, Coverage: fresh()}), opts)
		mustRefusal(t, reply, ReasonNotAuthorized)
	}
}

func TestPayloadsAllDisclosesOnlyTheSelectedSet(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "book-a", 1).open(t)
	root := mustAppend(t, book, observation("a", "ROOT"))
	unrelated := mustAppend(t, book, observation("b", "UNRELATED"))
	bundle, err := book.Bundle(ctx, BundleRequest{Root: root.RecordID, Payloads: PayloadsAll})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyBundle(bundle.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := verified.Payloads[unrelated.Header.PayloadCommitments[0]]; leaked {
		t.Fatal("payloads=all disclosed a record outside the selected set")
	}
	if _, carried := verified.Payloads[root.Header.PayloadCommitments[0]]; !carried {
		t.Fatal("payloads=all did not carry the root's payload")
	}
	var statement DisclosureStatement
	if err := json.Unmarshal(bundle.Disclosure.Header.Statement, &statement); err != nil {
		t.Fatal(err)
	}
	stored, err := book.storedLocked(ctx, unrelated.RecordID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(statement.Withheld, WithheldItem{RecordID: unrelated.RecordID, Member: HeaderMember, Digest: digestBytes(stored.Header)}) {
		t.Fatal("a carried but undisclosed header is missing from the disclosure record")
	}
}

func TestRetentionBelongsToTheRecordNotTheBytes(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "book-a", 1).open(t)
	first := mustAppend(t, book, observation("a", "SAME"))
	second := mustAppend(t, book, observation("b", "SAME"))
	digest := first.Header.PayloadCommitments[0]
	if _, err := book.SetRetention(ctx, second.RecordID, Deleted, "expiry"); err != nil {
		t.Fatal(err)
	}
	if state, err := book.Retention(ctx, first.RecordID); err != nil || state != Available {
		t.Fatalf("deleting one record's originals changed another's: %s %v", state, err)
	}
	// Each record keeps its own copy: no reference count decides whether the
	// bytes may go, because the other record's copy is not these bytes.
	if data, err := book.ResolvePayload(ctx, first.RecordID, digest); err != nil || string(data) != "SAME" {
		t.Fatalf("the live record's own copy was destroyed: %v", err)
	}
	if _, err := book.ResolvePayload(ctx, second.RecordID, digest); !errors.Is(err, ErrUnavailable) {
		t.Fatal("the deleted record's payload still resolves")
	}
}

func TestVerifyBundleRefusesAmbiguousHeaders(t *testing.T) {
	book, records := linkedBook(t)
	stored, err := book.storedLocked(context.Background(), records[0].RecordID)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"case-folded duplicate": strings.Replace(string(stored.Header), `"seq":1`, `"seq":1,"SEQ":7`, 1),
		"unknown field":         strings.Replace(string(stored.Header), `"seq":1`, `"seq":1,"extra":true`, 1),
	} {
		if _, err := strictHeader(json.RawMessage(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: accepted %s", name, raw)
		}
	}
	if _, err := strictHeader(stored.Header); err != nil {
		t.Fatalf("the canonical header was refused: %v", err)
	}
}

func TestExistingSubjectBeyondTheAnchorIsCoverageNotAbsence(t *testing.T) {
	book := newFixture(t, "book-a", 1).open(t)
	mustAppend(t, book, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "peer-1"})
	pin := anchorPin(t, book)
	later := mustAppend(t, book, named("peer-1", observation("late", "x")))
	mustAppend(t, book, named("peer-1", Entry{RecordType: "exchange", EpistemicType: ObservedEvent, Links: []Link{{Type: Cites, Target: later.RecordID}}}))
	for name, subject := range map[string]Subject{
		"record":   {Kind: SubjectRecord, Digest: later.RecordID},
		"exchange": {Kind: SubjectExchange, Digest: later.RecordID},
	} {
		reply := respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: subject, Coverage: Coverage{ExpectedPin: pin}}), "peer-1")
		if reply.Refusal == nil || reply.Refusal.Reason != ReasonCoverageUnsatisfiable {
			t.Fatalf("%s held beyond the pin must be coverage_unsatisfiable, got %+v", name, reply.Refusal)
		}
	}
}

func TestFutureFreshnessRefusesWithoutWork(t *testing.T) {
	book, _ := linkedBook(t)
	for _, requester := range []string{"", "peer-1"} {
		before, checkpoints := book.Size(), len(mustCheckpoints(t, book))
		future := "2099-01-01T00:00:00Z"
		reply := respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Coverage: Coverage{MinFreshness: &Freshness{Time: future}}}), requester)
		mustRefusal(t, reply, ReasonCoverageUnsatisfiable)
		grew := book.Size() - before
		if requester == "" && grew != 0 || requester != "" && grew != 1 || len(mustCheckpoints(t, book)) != checkpoints {
			t.Fatalf("a future freshness floor made the book do work for %q: %d records, a checkpoint issued=%v", requester, grew, len(mustCheckpoints(t, book)) != checkpoints)
		}
	}
	reply := respondAs(t, book, Message{Octets: []byte(`{"subject":{"checkpoints":null},"coverage":{"min_freshness":"yesterday"}}`), MediaType: MediaTypeJSON}, "")
	mustRefusal(t, reply, ReasonRequestMalformed)
}

func mustCheckpoints(t *testing.T, book *Book) []Checkpoint {
	t.Helper()
	history, err := book.Checkpoints(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return history
}

func TestRequesterRecordingRefusesUnknownRequests(t *testing.T) {
	ctx := context.Background()
	book, records := linkedBook(t)
	if _, err := book.RecordAbsence(ctx, records[0].RecordID, time.Time{}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an absence was recorded for a record that is not a request: %v", err)
	}
	if _, err := book.RecordAbsence(ctx, digestBytes([]byte("made up")), time.Time{}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an absence was recorded for a request that was never made: %v", err)
	}
}

func TestRecordResponseEnforcesThePinnedResponderKey(t *testing.T) {
	ctx := context.Background()
	responder, records := linkedBookOf(t, "requester")
	mustAppend(t, responder, Entry{RecordType: "exchange", EpistemicType: ObservedEvent, CounterpartyRef: "requester"})
	requester := newFixture(t, "requester", 30).open(t)
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: records[0].RecordID}, Coverage: fresh()}, "book-a")
	if err != nil {
		t.Fatal(err)
	}
	reply := respondAs(t, responder, sent.Message(), "requester")
	if _, err := requester.RecordResponse(ctx, sent.RecordID, reply.Message, ResponderKeys{Signer: KeyID(requester.signer), Checkpoint: checkpointKeyID(1)}); !errors.Is(err, ErrInvalid) {
		t.Fatal("a reply under a key other than the pinned one was recorded")
	}
	recorded, err := requester.RecordResponse(ctx, sent.RecordID, reply.Message, responderKeys(responder, 1))
	if err != nil {
		t.Fatal(err)
	}
	var statement ResponseStatement
	if err := json.Unmarshal(recorded.Header.Statement, &statement); err != nil || statement.KeyID != KeyID(responder.signer) || statement.Outcome != OutcomeArtifact {
		t.Fatalf("pinned reply: %+v %v", statement, err)
	}
}

// A history card's checkpoints and consistency proofs are verified: an
// honest card passes, and swapping two entries' proofs fails.
func TestHistoryCardProofsAreVerified(t *testing.T) {
	ctx := context.Background()
	book, _ := linkedBook(t)
	for i := range 3 {
		mustAppend(t, book, observation("s", fmt.Sprint(i)))
		if _, err := book.Checkpoint(ctx); err != nil {
			t.Fatal(err)
		}
	}
	e := mustEnvelope(t, respondAs(t, book, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectCheckpoints}, Derivation: DerivationHistoryCard, Coverage: fresh()}), ""))
	if _, err := verifyCheckpointChain(e, checkpointKeyID(1)); err != nil {
		t.Fatalf("an honest history card does not verify: %v", err)
	}
	var card map[string]any
	if err := json.Unmarshal(e.Artifact, &card); err != nil {
		t.Fatal(err)
	}
	history := card["history"].([]any)
	if len(history) < 3 || history[0].(map[string]any)["consistency_from_previous"] != nil {
		t.Fatalf("the card starts at the first checkpoint with no proof before it: %d entries", len(history))
	}
	first, second := history[1].(map[string]any), history[2].(map[string]any)
	first["consistency_from_previous"], second["consistency_from_previous"] = second["consistency_from_previous"], first["consistency_from_previous"]
	swapped, err := evidencerequest.EncodeJCS(card)
	if err != nil {
		t.Fatal(err)
	}
	e.Artifact = swapped
	if _, err := verifyCheckpointChain(e, checkpointKeyID(1)); !errors.Is(err, ErrInvalid) {
		t.Fatal("swapped consistency proofs verified")
	}
	if _, err := verifyCheckpointChain(e, checkpointKeyID(77)); !errors.Is(err, ErrInvalid) {
		t.Fatal("a card under another checkpoint key verified")
	}
}

func TestVerifyKeyRangeRejectsInvertedBounds(t *testing.T) {
	index := NewSubjectIndex()
	proof, err := index.ProveRange("a", "a")
	if err != nil {
		t.Fatal(err)
	}
	proof.Lo, proof.Hi = "z", "a"
	if _, err := VerifyKeyRange(index.Root(), "z", "a", proof); !errors.Is(err, ErrInvalid) {
		t.Fatal("an inverted range verified")
	}
}

func TestProveKeyRangeIsBoundToACommittedRoot(t *testing.T) {
	ctx := context.Background()
	book := populated(t, newFixture(t, "book-a", 1))
	answer, err := book.ProveKeyRange(ctx, "subject_ref", "subject-1", "subject-1")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := VerifyKeyRange(answer.Root, "subject-1", "subject-1", answer.Proof)
	if err != nil || len(ids) != 3 {
		t.Fatalf("proved %d records (%v)", len(ids), err)
	}
	rootRecord, err := book.Get(ctx, answer.RootRecordID)
	if err != nil {
		t.Fatal(err)
	}
	var committed IndexRoot
	if err := json.Unmarshal(rootRecord.Header.Statement, &committed); err != nil || committed != answer.Root || !answer.Anchor.Covers(rootRecord.Seq) {
		t.Fatalf("proof root is not the committed, checkpoint-covered root: %+v", committed)
	}
	// Records appended later are proved against a fresh committed root.
	mustAppend(t, book, observation("subject-1", "late"))
	later, err := book.ProveKeyRange(ctx, "subject_ref", "subject-1", "subject-1")
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := VerifyKeyRange(later.Root, "subject-1", "subject-1", later.Proof); err != nil || len(ids) != 4 {
		t.Fatalf("after a new record: %d (%v)", len(ids), err)
	}
	absent, err := book.ProveKeyRange(ctx, "subject_ref", "nobody", "nobody")
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := VerifyKeyRange(absent.Root, "nobody", "nobody", absent.Proof); err != nil || len(ids) != 0 {
		t.Fatalf("non-membership: %v %v", ids, err)
	}
}

// AppendAt places a stored record awaiting its substrate append before it
// checks seq (Codex, #528 round 2): the tail a caller read already counts
// that record, so seq 3 is next, and seq 2 is taken.
func TestAppendAtCountsAPendingRecord(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	book, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, book, observation("s", "one"))
	flaky.failures = 1
	if _, err := book.Append(ctx, observation("s", "two")); err == nil {
		t.Fatal("the failing append reported success")
	}
	if _, err := book.AppendAt(ctx, 2, observation("s", "late")); !errors.Is(err, ErrBusy) {
		t.Fatalf("seq 2 is the pending record's: got %v", err)
	}
	r, err := book.AppendAt(ctx, 3, observation("s", "three"))
	if err != nil || r.Seq != 3 || book.Size() != 3 {
		t.Fatalf("seq 3 follows the pending record: %v, seq %d, size %d", err, r.Seq, book.Size())
	}
}
