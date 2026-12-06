// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealResultSealsOnceAndCovers(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "results", 7).open(t)
	statement := json.RawMessage(`{"result":"v0"}`)
	var first Record
	reuse := func() (Record, bool, error) { return first, first.RecordID != "", nil }
	add := func(e Entry) (Record, error) { return book.Append(ctx, e) }

	cited := mustAppend(t, book, observation("contract-1", "daily report"))
	links := []Link{{Type: Cites, Target: cited.RecordID}}
	sealed, already, cut, err := book.SealResult(ctx, statement, "contract-1", links, reuse, add)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed.Header.Links) != 1 || sealed.Header.Links[0] != links[0] {
		t.Fatalf("sealed links %+v; want %+v", sealed.Header.Links, links)
	}
	if got, err := book.Get(ctx, sealed.RecordID); err != nil || string(got.Header.Statement) != string(statement) {
		t.Fatalf("sealed statement %s, %v; want %s", got.Header.Statement, err, statement)
	}
	if already || cut == 0 {
		t.Fatalf("first seal: already %v, checkpoint %d; want a new record and a checkpoint", already, cut)
	}
	if sealed.Header.RecordType != RecordTypeEvidenceResult || sealed.Header.EpistemicType != DerivedMetric || sealed.Header.SubjectRef != "contract-1" {
		t.Fatalf("sealed header %+v", sealed.Header)
	}
	if covered, err := book.CheckpointCovers(ctx, sealed.Seq); err != nil || !covered {
		t.Fatalf("covered %v, %v; want the record covered", covered, err)
	}

	first = sealed
	again, already, cut, err := book.SealResult(ctx, statement, "contract-1", nil, reuse, func(Entry) (Record, error) {
		t.Fatal("a repeat appends nothing")
		return Record{}, nil
	})
	if err != nil || !already || cut != 0 || again.RecordID != sealed.RecordID {
		t.Fatalf("repeat: %v already %v checkpoint %d id %s", err, already, cut, again.RecordID)
	}
}

// A repeat whose earlier run sealed the record but stopped before its
// checkpoint cuts one now.
func TestSealResultCoversAnEarlierUncoveredRecord(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "results", 8).open(t)
	earlier := mustAppend(t, book, Entry{RecordType: RecordTypeEvidenceResult, EpistemicType: DerivedMetric, SubjectRef: "c", Statement: json.RawMessage(`{}`)})
	if covered, _ := book.CheckpointCovers(ctx, earlier.Seq); covered {
		t.Fatal("no checkpoint was cut yet")
	}
	_, already, cut, err := book.SealResult(ctx, json.RawMessage(`{}`), "c", nil,
		func() (Record, bool, error) { return earlier, true, nil },
		func(Entry) (Record, error) { t.Fatal("nothing to append"); return Record{}, nil })
	if err != nil || !already || cut == 0 {
		t.Fatalf("%v already %v checkpoint %d; want the earlier record covered now", err, already, cut)
	}
}

// A record add committed before failing is returned with the error; with
// nothing committed, nothing is reported. reuse's error stops it first.
func TestSealResultErrors(t *testing.T) {
	ctx := context.Background()
	var book *Book // never reached: every path below returns before it
	none := func() (Record, bool, error) { return Record{}, false, nil }
	boom := errors.New("boom")

	committed := Record{RecordID: strings.Repeat("a", 64), Seq: 3}
	sealed, already, _, err := book.SealResult(ctx, json.RawMessage(`{}`), "x", nil, none, func(Entry) (Record, error) { return committed, boom })
	if !errors.Is(err, boom) || already || sealed.RecordID != committed.RecordID {
		t.Fatalf("committed: %v already %v id %q", err, already, sealed.RecordID)
	}
	sealed, _, _, err = book.SealResult(ctx, json.RawMessage(`{}`), "x", nil, none, func(Entry) (Record, error) { return Record{}, boom })
	if !errors.Is(err, boom) || sealed.RecordID != "" {
		t.Fatalf("not committed: %v id %q", err, sealed.RecordID)
	}
	_, _, _, err = book.SealResult(ctx, json.RawMessage(`{}`), "x", nil, func() (Record, bool, error) { return Record{}, false, boom }, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("reuse error: %v", err)
	}
}

// checkpointsFail is a store whose checkpoint history cannot be read.
type checkpointsFail struct{ Store }

func (checkpointsFail) Checkpoints(context.Context) ([]Checkpoint, error) {
	return nil, errors.New("checkpoint history unreadable")
}

// A checkpoint that cannot be read (here) or cut (below) returns the sealed
// record and already as they were, with no checkpoint and the error.
func TestSealResultKeepsTheRecordWhenTheCheckpointLookupFails(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "results", 10)
	config := f.config(t)
	config.Store = checkpointsFail{config.Store}
	book, err := Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = book.Release() })
	for _, reused := range []bool{false, true} {
		var committed Record
		add := func(e Entry) (Record, error) {
			committed, err = book.Append(ctx, e)
			return committed, err
		}
		reuse := func() (Record, bool, error) { return committed, reused && committed.RecordID != "", nil }
		if reused {
			committed = mustAppend(t, book, Entry{RecordType: RecordTypeEvidenceResult, EpistemicType: DerivedMetric, SubjectRef: "c", Statement: json.RawMessage(`{}`)})
		}
		sealed, already, cut, err := book.SealResult(ctx, json.RawMessage(`{}`), "c", nil, reuse, add)
		if err == nil || !strings.Contains(err.Error(), "unreadable") {
			t.Fatalf("reused %v: %v; want the lookup's error", reused, err)
		}
		if sealed.RecordID == "" || sealed.RecordID != committed.RecordID || already != reused || cut != 0 {
			t.Fatalf("reused %v: id %q already %v checkpoint %d", reused, sealed.RecordID, already, cut)
		}
	}
}

func TestSealResultKeepsTheRecordWhenTheCheckpointCutFails(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "results", 9).open(t)
	committed := mustAppend(t, book, Entry{RecordType: RecordTypeEvidenceResult, EpistemicType: DerivedMetric, SubjectRef: "c", Statement: json.RawMessage(`{}`)})
	if err := book.Release(); err != nil {
		t.Fatal(err)
	}
	for _, reused := range []bool{false, true} {
		reuse := func() (Record, bool, error) { return committed, reused, nil }
		add := func(Entry) (Record, error) { return committed, nil }
		sealed, already, cut, err := book.SealResult(ctx, json.RawMessage(`{}`), "c", nil, reuse, add)
		if err == nil {
			t.Fatalf("reused %v: a released book's checkpoint failed silently", reused)
		}
		if sealed.RecordID != committed.RecordID || already != reused || cut != 0 {
			t.Fatalf("reused %v: id %q already %v checkpoint %d", reused, sealed.RecordID, already, cut)
		}
	}
}

// SealResultOnce seals one Result once however many callers race to seal
// it, and returns the same record to each.
func TestSealResultOnceSealsAResultOnceUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "seal-once", 9).open(t)
	act := mustAppend(t, book, observation("s", "act"))
	statement := sealedResultFor(t, act.RecordID)
	links := []Link{{Type: Cites, Target: act.RecordID}}

	const callers = 8
	ids := make([]string, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sealed, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
			assert.NoError(t, err)
			ids[i] = sealed.RecordID
		}()
	}
	wg.Wait()
	results, err := book.Query(ctx, Filter{RecordType: RecordTypeEvidenceResult})
	require.NoError(t, err)
	require.Len(t, results, 1)
	for _, id := range ids {
		assert.Equal(t, results[0].RecordID, id)
	}
	// A Result about another subject, or citing a record the earlier one
	// does not, is sealed anew, even when it reads alike.
	other, err := book.SealResultOnce(ctx, statement, "ec:t@2", links)
	require.NoError(t, err)
	assert.NotEqual(t, results[0].RecordID, other.RecordID)
	more := append(slices.Clone(links), Link{Type: Cites, Target: other.RecordID})
	third, err := book.SealResultOnce(ctx, statement, "ec:t@1", more)
	require.NoError(t, err)
	assert.NotEqual(t, results[0].RecordID, third.RecordID)
	assert.NotEqual(t, other.RecordID, third.RecordID)
}

// The record SealResultOnce returns for a Result it found is the caller's
// own: changing it changes nothing the book holds.
func TestSealResultOnceReturnsACopy(t *testing.T) {
	ctx := context.Background()
	// A reproduction book, so the header's Reproduction marker is held too.
	cfg := newFixture(t, "seal-copy", 11).config(t)
	at := time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC)
	cfg.Now, cfg.Reproduction = func() time.Time { return at }, true
	book, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	act := mustAppend(t, book, observation("s", "act"))
	statement := sealedResultFor(t, act.RecordID)
	links := []Link{{Type: Cites, Target: act.RecordID}}
	first, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.NoError(t, err)
	found, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.NoError(t, err)
	require.Equal(t, first.RecordID, found.RecordID)
	found.Header.Statement[0] = 'X'
	found.Header.Links[0].Target = "changed"
	require.NotNil(t, found.Header.Reproduction)
	found.Header.Reproduction.Clock = "changed"
	held, err := book.Get(ctx, first.RecordID)
	require.NoError(t, err)
	assert.JSONEq(t, string(first.Header.Statement), string(held.Header.Statement))
	assert.Equal(t, act.RecordID, held.Header.Links[0].Target)
	assert.Equal(t, ReproductionClockCaller, held.Header.Reproduction.Clock)
}

// failingIndex fails its next failures Adds, after recording them, as an
// index that lost its connection would.
type failingIndex struct {
	OperationalIndex
	failures int
}

func (f *failingIndex) Add(ctx context.Context, record Record) error {
	if f.failures > 0 {
		f.failures--
		return errors.New("index unavailable")
	}
	return f.OperationalIndex.Add(ctx, record)
}

// A Result left pending by a substrate failure, whose commit on the retry
// then fails to index it, is still the Result the retry returns, with the
// index error: the book committed it, so the caller keeps its id.
func TestSealResultOnceKeepsAPendingResultItCouldNotIndex(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "seal-index", 12)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	operational, err := OpenSQLiteIndex("")
	require.NoError(t, err)
	index := &failingIndex{OperationalIndex: operational}
	cfg.Operational = index
	book, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	act := mustAppend(t, book, observation("s", "act"))
	statement := sealedResultFor(t, act.RecordID)
	links := []Link{{Type: Cites, Target: act.RecordID}}

	flaky.failures = 1
	_, err = book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.Error(t, err, "the first seal fails at the substrate")
	index.failures = 1
	kept, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.ErrorContains(t, err, "index unavailable")
	require.NotEmpty(t, kept.RecordID, "the committed Result comes back with the error")
	again, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.NoError(t, err)
	assert.Equal(t, kept.RecordID, again.RecordID, "and is found again, not sealed twice")
	results := 0
	for _, record := range book.logLocked() {
		if record.Header.RecordType == RecordTypeEvidenceResult {
			results++
		}
	}
	assert.Equal(t, 1, results, "one Result in the committed log")
}

// A Result whose first seal was stored but left pending by a substrate
// failure is committed before the look-up, so the retry returns it rather
// than sealing a second one.
func TestSealResultOnceFindsAResultLeftPending(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "seal-pending", 10)
	cfg := f.config(t)
	flaky := &flakySubstrate{Substrate: cfg.Substrate}
	cfg.Substrate = flaky
	book, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	act := mustAppend(t, book, observation("s", "act"))
	statement := sealedResultFor(t, act.RecordID)
	links := []Link{{Type: Cites, Target: act.RecordID}}

	flaky.failures = 1
	_, err = book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.Error(t, err, "the first seal fails at the substrate")
	again, err := book.SealResultOnce(ctx, statement, "ec:t@1", links)
	require.NoError(t, err)
	results, err := book.Query(ctx, Filter{RecordType: RecordTypeEvidenceResult})
	require.NoError(t, err)
	require.Len(t, results, 1, "one Result, the pending one")
	assert.Equal(t, results[0].RecordID, again.RecordID)
}

// sealedResultFor is a statement SealResultOnce takes as a Result about the
// record id cites; it is not checked as one.
func sealedResultFor(t *testing.T, id string) json.RawMessage {
	t.Helper()
	return json.RawMessage(fmt.Sprintf(`{"result":"v0","cites":%q}`, id))
}

// countingSubstrate counts appends and fails while failing is set.
type countingSubstrate struct {
	Substrate
	failing bool
	appends int
}

func (c *countingSubstrate) Append(ctx context.Context, recordID string, at time.Time) (uint64, error) {
	c.appends++
	if c.failing {
		return 0, errors.New("substrate unavailable")
	}
	return c.Substrate.Append(ctx, recordID, at)
}

// QueryCommitted commits a pending record before it answers, and a
// released book refuses it with ErrReleased without asking its substrate
// again, as every write does.
func TestQueryCommitted(t *testing.T) {
	ctx := context.Background()
	open := func(t *testing.T, seed byte) (*Book, *countingSubstrate) {
		f := newFixture(t, "query-committed", seed)
		cfg := f.config(t)
		counting := &countingSubstrate{Substrate: cfg.Substrate}
		cfg.Substrate = counting
		book, err := Open(ctx, cfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = book.Release() })
		return book, counting
	}
	t.Run("commits", func(t *testing.T) {
		book, counting := open(t, 13)
		records, err := book.QueryCommitted(ctx, Filter{})
		require.NoError(t, err)
		assert.Empty(t, records, "nothing pending, nothing held")
		counting.failing = true
		_, err = book.Append(ctx, observation("s", "one"))
		require.Error(t, err)
		records, err = book.Query(ctx, Filter{})
		require.NoError(t, err)
		assert.Empty(t, records, "Query does not see a pending record")
		counting.failing = false
		records, err = book.QueryCommitted(ctx, Filter{})
		require.NoError(t, err)
		assert.Len(t, records, 1, "QueryCommitted commits it and answers with it")
	})
	t.Run("still failing", func(t *testing.T) {
		book, counting := open(t, 15)
		counting.failing = true
		_, err := book.Append(ctx, observation("s", "one"))
		require.Error(t, err)
		_, err = book.QueryCommitted(ctx, Filter{})
		assert.ErrorContains(t, err, "substrate unavailable")
	})
	t.Run("released", func(t *testing.T) {
		book, counting := open(t, 14)
		counting.failing = true
		_, err := book.Append(ctx, observation("s", "one"))
		require.Error(t, err)
		calls := counting.appends
		require.NoError(t, book.Release())
		_, err = book.QueryCommitted(ctx, Filter{})
		assert.ErrorIs(t, err, ErrReleased)
		_, err = book.SealResultOnce(ctx, sealedResultFor(t, "x"), "ec:t@1", nil)
		assert.ErrorIs(t, err, ErrReleased)
		assert.Equal(t, calls, counting.appends, "the substrate is not asked again")
	})
}
