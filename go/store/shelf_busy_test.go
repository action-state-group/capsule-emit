// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shelfBusyWait is the busy timeout of the shelf's handle and of its books'
// CLL handles.
const shelfBusyWait = 5 * time.Second

// pastBusyWait runs op again while it fails after waiting out the whole busy
// timeout: on a loaded host one commit can take longer than that. A BUSY
// returned sooner is not contention the timeout covers, and is returned. A
// repeated append may add a second record, so it is only for tests that do
// not count them.
func pastBusyWait(op func() error) error {
	for attempt := 0; ; attempt++ {
		start := time.Now()
		err := op()
		if err == nil || attempt == 5 || time.Since(start) < shelfBusyWait || !strings.Contains(err.Error(), "(5) (SQLITE_BUSY)") {
			return err
		}
	}
}

// lockShelfFile takes the shelf file's write lock on a connection of its own,
// as another process would, and returns the release. The release may be
// called again, and runs at cleanup if the test has not.
func lockShelfFile(t *testing.T, path string) func() {
	t.Helper()
	ctx := context.Background()
	conn, err := rawShelfDB(t, path).Conn(ctx)
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	release := sync.OnceFunc(func() {
		_, err := conn.ExecContext(ctx, "ROLLBACK")
		assert.NoError(t, err)
		assert.NoError(t, conn.Close())
	})
	t.Cleanup(release)
	return release
}

// lockingSubstrate takes the write lock just before the book's log append,
// after the record's row is stored, and times that append.
type lockingSubstrate struct {
	Substrate
	lock   func()
	waited time.Duration
}

func (l *lockingSubstrate) Append(ctx context.Context, recordID string, at time.Time) (uint64, error) {
	if l.lock != nil {
		l.lock()
		l.lock = nil
		start := time.Now()
		defer func() { l.waited = time.Since(start) }()
	}
	return l.Substrate.Append(ctx, recordID, at)
}

// A writer waits for the write lock up to the busy timeout, then fails with
// SQLITE_BUSY and leaves the book able to continue.
func TestAnAppendWaitsForTheWriteLockUpToTheBusyTimeout(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	book := mustOpenBook(t, f.open(t), "deal/a")

	releaseEarly := lockShelfFile(t, f.path)
	released := make(chan time.Time, 1)
	time.AfterFunc(500*time.Millisecond, func() {
		at := time.Now()
		releaseEarly()
		released <- at
	})
	start := time.Now()
	first, err := book.Append(ctx, observation("a", "released in time"))
	done := time.Now()
	releasedAt := <-released
	require.NoError(t, err)
	assert.True(t, start.Before(releasedAt) && done.After(releasedAt), "the append waited for the release")

	release := lockShelfFile(t, f.path)
	start = time.Now()
	_, err = book.Append(ctx, observation("a", "never stored"))
	require.ErrorContains(t, err, "SQLITE_BUSY")
	assert.GreaterOrEqual(t, time.Since(start), shelfBusyWait)
	release()

	// The lock is taken between the record's row and its log leaf.
	locking := &lockingSubstrate{Substrate: book.commitments, lock: func() { release = lockShelfFile(t, f.path) }}
	book.commitments = locking
	_, err = book.Append(ctx, observation("a", "stored, not committed"))
	require.ErrorContains(t, err, "stored but not yet committed")
	require.ErrorContains(t, err, "SQLITE_BUSY")
	assert.GreaterOrEqual(t, locking.waited, shelfBusyWait, "the log's handle waited")
	require.NotNil(t, book.pending)
	pending := book.pending.RecordID
	release()

	last, err := book.Append(ctx, observation("a", "after"))
	require.NoError(t, err)
	assert.Equal(t, uint64(3), last.Seq)
	entries, err := book.commitments.Entries(ctx, 0, 10)
	require.NoError(t, err)
	stored, err := book.store.Records(ctx)
	require.NoError(t, err)
	require.Len(t, stored, 3)
	require.Len(t, entries, 3)
	// The append that failed on the shelf's handle left nothing behind, and
	// the pending record is there once.
	for i, want := range []string{first.RecordID, pending, last.RecordID} {
		assert.Equal(t, uint64(i+1), stored[i].Seq)
		assert.Equal(t, want, stored[i].RecordID)
		assert.Equal(t, want, entries[i].RecordID)
	}
}
