// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// placedBook opens a book that takes placed records; the fixture's clock
// reads 2026-09-26T12:00:0N Z.
func placedBook(t *testing.T, f *bookFixture) *Book {
	t.Helper()
	cfg := f.config(t)
	cfg.AllowPlacement = true
	book, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	return book
}

func placedEntry(payload string, at time.Time) Entry {
	e := observation("s", payload)
	e.PlacedAt = at
	return e
}

var placedDay = time.Date(2026, 9, 20, 9, 30, 0, 0, time.UTC)

func TestAPlacedRecordIsCommittedAtTheStatedTimeAndSaysSo(t *testing.T) {
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	record := mustAppend(t, book, placedEntry("one", placedDay))
	assert.Equal(t, placedDay.Format(time.RFC3339Nano), record.Header.CommittedAt)
	require.NotNil(t, record.Header.Placement)
	assert.Equal(t, PlacementClockStated, record.Header.Placement.Clock)
	assert.Equal(t, PlacementRungSelfAttested, record.Header.Placement.TimeRung)
	// The commit time is the book's clock, a later time than the stated one.
	actual, err := time.Parse(time.RFC3339Nano, record.Header.Placement.ActualCommitAt)
	require.NoError(t, err)
	assert.True(t, actual.After(placedDay))
	assert.Equal(t, time.Date(2026, 9, 26, 12, 0, 1, 0, time.UTC), actual)

	// The marker is in the digested header: the same entry at the same
	// stated time, committed live, is another record.
	g := newFixture(t, "placed", 7)
	cfg := g.config(t)
	cfg.Now = func() time.Time { return placedDay }
	live, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = live.Release() })
	other := mustAppend(t, live, observation("s", "one"))
	assert.Equal(t, record.Header.CommittedAt, other.Header.CommittedAt)
	assert.Nil(t, other.Header.Placement)
	assert.NotEqual(t, record.RecordID, other.RecordID)
}

func TestAPlacedRecordSurvivesReopen(t *testing.T) {
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	first := mustAppend(t, book, placedEntry("one", placedDay))
	require.NoError(t, book.Release())

	cfg := f.config(t)
	reopened, err := Open(context.Background(), cfg)
	require.NoError(t, err, "opening to read needs no permission")
	t.Cleanup(func() { _ = reopened.Release() })
	got, err := reopened.Query(context.Background(), Filter{FromSeq: 1, ToSeq: 1})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, first.RecordID, got[0].RecordID)
	assert.Equal(t, first.Header.Placement, got[0].Header.Placement)
}

func TestOnlyABookWithPermissionTakesAPlacedRecord(t *testing.T) {
	f := newFixture(t, "plain", 8)
	cfg := f.config(t)
	book, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	_, err = book.Append(context.Background(), placedEntry("one", placedDay))
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, book.Size())

	cfg = newFixture(t, "repro", 9).config(t)
	cfg.AllowPlacement, cfg.Reproduction = true, true
	cfg.Now = func() time.Time { return placedDay }
	_, err = Open(context.Background(), cfg)
	assert.ErrorIs(t, err, ErrInvalid, "a reproduction book takes no placed records")
}

func TestAPlacementIsAPastTimeInTheBooksOrder(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)

	mustAppend(t, book, placedEntry("one", placedDay))
	// The same stated time again is allowed: one case's records share it.
	mustAppend(t, book, placedEntry("two", placedDay))
	// A later one, too.
	later := placedDay.Add(time.Hour)
	mustAppend(t, book, placedEntry("three", later))

	_, err := book.Append(ctx, placedEntry("back", placedDay))
	assert.ErrorIs(t, err, ErrInvalid, "earlier than the book's last record: never a backwards append")
	assert.Contains(t, err.Error(), "only move forward")

	_, err = book.Append(ctx, placedEntry("future", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)))
	assert.ErrorIs(t, err, ErrInvalid, "a placement is a past time")
	assert.EqualValues(t, 3, book.Size(), "a refused placement writes nothing")

	// Once a record is committed at the book's clock, no placed record follows.
	live := mustAppend(t, book, observation("s", "live"))
	assert.Nil(t, live.Header.Placement)
	assert.Equal(t, time.Date(2026, 9, 26, 12, 0, 6, 0, time.UTC).Format(time.RFC3339Nano), live.Header.CommittedAt, "a live record keeps the clock, unmarked")
	_, err = book.Append(ctx, placedEntry("after-live", later.Add(time.Minute)))
	assert.ErrorIs(t, err, ErrInvalid, "no placed record follows a live one")
	// Not even at the live record's own time, and not after a reopen.
	liveAt, perr := time.Parse(time.RFC3339Nano, live.Header.CommittedAt)
	require.NoError(t, perr)
	_, err = book.Append(ctx, placedEntry("at-live", liveAt))
	assert.ErrorIs(t, err, ErrInvalid, "no placed record at a live record's own time")
	require.NoError(t, book.Release())
	reopened := placedBook(t, f)
	_, err = reopened.Append(ctx, placedEntry("after-reopen", later.Add(time.Minute)))
	assert.ErrorIs(t, err, ErrInvalid, "the order holds after a reopen")
}

func TestAPlacedRecordCannotStartAfterALiveBook(t *testing.T) {
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	mustAppend(t, book, observation("s", "live first"))
	_, err := book.Append(context.Background(), placedEntry("one", placedDay))
	assert.ErrorIs(t, err, ErrInvalid, "a book that began live takes no placed record")
}

func TestACloseSaysHowManyPlacedRecordsItsWindowHolds(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	mustAppend(t, book, placedEntry("one", placedDay))
	mustAppend(t, book, placedEntry("two", placedDay))
	period := ClosePeriod{Start: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)}

	closed, err := book.Close(ctx, CloseInput{Reconcile: ReconcileInput{Compare: SamePayloadCommitments}, Counterparty: "party-b", Period: period})
	require.NoError(t, err)
	assert.Nil(t, closed.Header.Placement, "a Close is committed at the book's clock, never placed")
	assert.Equal(t, 2, closed.Header.PlacedRecords)
	statement, _, err := ReadClose(closed.Header)
	require.NoError(t, err)
	assert.Equal(t, map[string]int{"observation": 2}, statement.CountsByKind)
	inflated := closed.Header
	inflated.PlacedRecords = 3
	_, _, err = ReadClose(inflated)
	assert.ErrorIs(t, err, ErrInvalid, "a Close cannot hold more placed records than its window counts")
	overCounted := closed.Header
	overCounted.Statement = json.RawMessage(strings.Replace(string(closed.Header.Statement), `"observation":2`, `"observation":1000`, 1))
	require.NotEqual(t, string(closed.Header.Statement), string(overCounted.Statement))
	_, _, err = ReadClose(overCounted)
	assert.ErrorIs(t, err, ErrInvalid, "counts that sum past the records before the Close hold no placed record")
	commit, err := time.Parse(time.RFC3339Nano, closed.Header.CommittedAt)
	require.NoError(t, err)
	assert.True(t, commit.After(period.End), "the Close of a past day is sealed after it, at the real time")

	// A window with no placed record carries no count.
	g := newFixture(t, "live", 3)
	cfg := g.config(t)
	liveBook, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = liveBook.Release() })
	mustAppend(t, liveBook, observation("s", "one"))
	liveClose, err := liveBook.Close(ctx, CloseInput{Reconcile: ReconcileInput{Compare: SamePayloadCommitments}, Counterparty: "party-b", Period: testPeriod})
	require.NoError(t, err)
	assert.Zero(t, liveClose.Header.PlacedRecords)

	// A Close is never placed.
	entry := Entry{RecordType: RecordTypeClose, EpistemicType: ProducerClaim, PlacedAt: placedDay}
	_, err = book.Append(ctx, entry)
	assert.ErrorIs(t, err, ErrInvalid)
}

func TestPlacementHeaderIsValidated(t *testing.T) {
	good := func() Header {
		return Header{Version: HeaderVersion, BookID: "b", Seq: 1, RecordType: "r", EpistemicType: ObservedEvent,
			CommittedAt: "2026-09-20T09:30:00Z", Links: []Link{},
			Placement: &Placement{Clock: PlacementClockStated, TimeRung: PlacementRungSelfAttested, ActualCommitAt: "2026-09-26T12:00:01Z"}}
	}
	assert.NoError(t, validateHeader(good()))
	for name, mutate := range map[string]func(*Header){
		"another clock":          func(h *Header) { h.Placement.Clock = "wall" },
		"a witnessed time":       func(h *Header) { h.Placement.TimeRung = "witnessed" },
		"an unreadable commit":   func(h *Header) { h.Placement.ActualCommitAt = "yesterday" },
		"a commit before stated": func(h *Header) { h.Placement.ActualCommitAt = "2026-09-19T00:00:00Z" },
		"with reproduction":      func(h *Header) { h.Reproduction = &Reproduction{Clock: ReproductionClockCaller} },
		"placed_records on a non-Close": func(h *Header) {
			h.Placement, h.PlacedRecords = nil, 1
		},
		"a negative placed_records": func(h *Header) {
			h.Placement, h.RecordType, h.PlacedRecords = nil, RecordTypeClose, -1
		},
	} {
		h := good()
		mutate(&h)
		assert.ErrorIs(t, validateHeader(h), ErrInvalid, name)
	}
}

// TestPlacementHeaderVectors reads testdata/placement/headers.json, which the
// Rust and Python ports read as well: strictHeader takes the valid headers as
// given and refuses the others.
func TestPlacementHeaderVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/placement/headers.json")
	require.NoError(t, err)
	var vectors struct {
		Cases []struct {
			Name   string          `json:"name"`
			Valid  bool            `json:"valid"`
			Header json.RawMessage `json:"header"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Cases)
	for _, c := range vectors.Cases {
		_, err := strictHeader(c.Header)
		if c.Valid {
			assert.NoError(t, err, c.Name)
		} else {
			assert.Error(t, err, c.Name)
		}
	}
}
