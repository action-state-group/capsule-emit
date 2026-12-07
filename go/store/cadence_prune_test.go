// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leafCopies is the ticks (by number) whose leaf for logID still holds the
// statement copy.
func leafCopies(t *testing.T, c *Cadence, logID string) []uint64 {
	t.Helper()
	last, ok, err := c.Last(context.Background())
	require.NoError(t, err)
	require.True(t, ok)
	var out []uint64
	for n := uint64(1); n <= last.N; n++ {
		tick, err := c.Get(context.Background(), n)
		require.NoError(t, err)
		if tick.Leaves.Stamp == nil && tick.Leaves.Deals[logID].Statement != "" {
			out = append(out, n)
		}
	}
	return out
}

// restoreUnpruned makes the file what a build before #1356 wrote: every tree
// tick carries the statement copy of every leaf, and there is no marker. The
// copy is the same bytes in every tick that carries a checkpoint, so it is
// taken from the one tick that still holds it.
func restoreUnpruned(t *testing.T, shelf *Shelf) {
	t.Helper()
	rows, err := shelf.db.Query(`SELECT tick, leaves FROM cadence_ticks ORDER BY tick`)
	require.NoError(t, err)
	type row struct {
		n      uint64
		leaves TickLeaves
	}
	var all []row
	held := map[string]string{} // log id + checkpoint sha -> statement
	for rows.Next() {
		var r row
		var text string
		require.NoError(t, rows.Scan(&r.n, &text))
		require.NoError(t, json.Unmarshal([]byte(text), &r.leaves))
		for id, leaf := range r.leaves.Deals {
			if leaf.Statement != "" {
				held[id+"/"+leaf.CheckpointSHA256] = leaf.Statement
			}
		}
		all = append(all, r)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, r := range all {
		if r.leaves.Stamp != nil {
			continue
		}
		for id, leaf := range r.leaves.Deals {
			leaf.Statement = held[id+"/"+leaf.CheckpointSHA256]
			r.leaves.Deals[id] = leaf
		}
		encoded, err := json.Marshal(r.leaves)
		require.NoError(t, err)
		_, err = shelf.db.Exec(`UPDATE cadence_ticks SET leaves = ? WHERE tick = ?`, string(encoded), r.n)
		require.NoError(t, err)
	}
	_, err = shelf.db.Exec(`DELETE FROM shelf_prune`)
	require.NoError(t, err)
}

func inEffect(t *testing.T, s *Shelf) bool {
	t.Helper()
	ok, err := s.PruningInEffect(context.Background())
	require.NoError(t, err)
	return ok
}

// A deal whose log does not grow carries the same checkpoint in every tick:
// once a newer tick's receipt names it, the older ticks' copies go, the named
// one stays, and the chain proof of the checkpoint is unchanged.
func TestAWitnessedTickPrunesTheCopiesItSupersedes(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	require.True(t, inEffect(t, shelf), "a new shelf has nothing to drain")
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var ticks []CadenceTick
	for i := 0; i < 4; i++ {
		tick := mustTick(t, c, now)
		ticks = append(ticks, tick)
		now = tick.DueNext
		want := 2 // the previous tick holds the name; this tick keeps its own copy until a receipt names it
		if i == 0 {
			want = 1
		}
		assert.Equal(t, want, len(leafCopies(t, c, "deal/a")), "an unwitnessed tick keeps its copy")
		mustWitness(t, c, tick.N)
		assert.Equal(t, []uint64{tick.N}, leafCopies(t, c, "deal/a"), "the newest witnessed tick holds the one copy")
	}
	statement := ticks[3].Leaves.Deals["deal/a"].Statement
	require.NotEmpty(t, statement)
	got, err := c.Chain(ctx, mustDecode(t, statement))
	require.NoError(t, err)
	assert.Equal(t, "all", got["extent"])
	// The tree root of every pruned tick is unchanged: its leaf commits to the digest.
	for _, tick := range ticks {
		again, err := c.Get(ctx, tick.N)
		require.NoError(t, err)
		root, _, err := again.Leaves.Tree(again.Leaves.FillerIndex)
		require.NoError(t, err)
		want, _, err := tick.Leaves.Tree(tick.Leaves.FillerIndex)
		require.NoError(t, err)
		assert.Equal(t, want, root)
	}
}

// A receipt that arrives late for an older tick, after a newer tick holds the
// name, prunes that older tick's own copy and leaves the named one.
func TestALateReceiptPrunesItsOwnCopy(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var ticks []CadenceTick
	for i := 0; i < 3; i++ {
		tick := mustTick(t, c, now)
		ticks = append(ticks, tick)
		now = tick.DueNext
	}
	// The first receipt names tick 3; the older ticks 1 and 2 carry the same
	// checkpoint and the name never moves backward, so their copies go.
	mustWitness(t, c, ticks[2].N)
	assert.Equal(t, []uint64{3}, leafCopies(t, c, "deal/a"))
	mustWitness(t, c, ticks[0].N)
	mustWitness(t, c, ticks[1].N)
	assert.Equal(t, []uint64{3}, leafCopies(t, c, "deal/a"), "the late receipts name nothing")
}

// A tick whose checkpoint no receipt has verified keeps its copy: the receipt
// that arrives later names that tick and needs it.
func TestAnUnwitnessedCheckpointKeepsItsCopy(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	for i := 0; i < 3; i++ {
		tick := mustTick(t, c, now)
		now = tick.DueNext
	}
	assert.Equal(t, []uint64{1, 2, 3}, leafCopies(t, c, "deal/a"))
	assert.True(t, inEffect(t, shelf), "no backlog: ticks written by this build are pruned as receipts arrive")
}

// A file written before the rule is drained through the write path, a batch
// per write, and proofs and witness times read the same before and after.
func TestAnExistingShelfIsPrunedThroughItsWritePath(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	first := mustAppend(t, a, observation("s", "1"))
	now := tickTime
	const ticks = pruneBatch*2 + 10
	var last CadenceTick
	registered := time.Date(2026, 10, 19, 13, 0, 0, 0, time.UTC)
	for i := 0; i < ticks; i++ {
		last = mustTick(t, c, now)
		now = last.DueNext
		witnessAt(t, c, last, testWitnessURL, registered.Add(time.Duration(i)*time.Minute))
	}
	mustAppend(t, a, observation("s", "2"))
	later, err := a.Checkpoint(ctx)
	require.NoError(t, err)
	grown := mustTick(t, c, now)
	now = grown.DueNext
	witnessAt(t, c, grown, testWitnessURL, registered.Add(time.Hour))
	early := mustDecode(t, last.Leaves.Deals["deal/a"].Statement)
	// A checkpoint no tick carries yet: its chain is a "part" proof from the
	// earlier witnessed one, which reads that tick's statement copy.
	mustAppend(t, a, observation("s", "3"))
	newer, err := a.Checkpoint(ctx)
	require.NoError(t, err)

	restoreUnpruned(t, shelf)
	_, err = shelf.db.Exec(`DROP TABLE shelf_prune`) // a file from before the table existed
	require.NoError(t, err)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, _ = newCadence(t, shelf)
	require.Equal(t, ticks+1, len(leafCopies(t, c, "deal/a")), "the file holds every copy as an older build wrote it")
	assert.False(t, inEffect(t, shelf), "a file with a backlog is not pruned yet")

	proofs := func() string {
		out := map[string]any{}
		for name, statement := range map[string][]byte{"early": early, "later": later.Statement, "newer": newer.Statement} {
			chain, err := c.Chain(ctx, statement)
			require.NoError(t, err)
			out[name] = chain
		}
		stamp, ok, err := shelf.StampTime(ctx, 1, []string{testWitnessURL})
		require.NoError(t, err)
		out["stamp1"] = []any{stamp, ok}
		for _, p := range []uint64{1, 2} {
			at, ok, err := shelf.RecordTime(ctx, "deal/a", p, []string{testWitnessURL})
			require.NoError(t, err)
			out[fmt.Sprint("time", p)] = []any{at, ok}
		}
		encoded, err := json.Marshal(out)
		require.NoError(t, err)
		return string(encoded)
	}
	before := proofs()
	_ = first

	// Each write drains one batch: the first writes leave the file unpruned,
	// the one after the last batch makes it pruned.
	steps := 0
	for !inEffect(t, shelf) {
		// Unwitnessed, so the tick that names each checkpoint stays the one the
		// proofs were taken at.
		tick := mustTick(t, c, now)
		now = tick.DueNext
		steps++
		require.Less(t, steps, 10, "the backlog drains in a bounded number of writes")
	}
	assert.Equal(t, (ticks+1+pruneBatch-1)/pruneBatch, steps, "%d backlog ticks drain %d per write", ticks+1, pruneBatch)
	// Every superseded copy is gone; the copy of each checkpoint a receipt names stays.
	copies := leafCopies(t, c, "deal/a")
	assert.LessOrEqual(t, len(copies), 2+steps, "the two named copies and the %d unwitnessed ticks; left: %v", steps, copies)
	assert.Equal(t, before, proofs())
}

// A pass that fails leaves the cursor, so the marker says not pruned; the
// write that triggered it is not undone.
func TestAFailedPassIsRetriedAndNeverFailsTheWrite(t *testing.T) {
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var tick CadenceTick
	for i := 0; i < 3; i++ {
		tick = mustTick(t, c, now)
		now = tick.DueNext
		mustWitness(t, c, tick.N)
	}
	restoreUnpruned(t, shelf)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, _ = newCadence(t, shelf)
	_, err := shelf.db.Exec(`UPDATE cadence_ticks SET leaves = 'not json' WHERE tick = 1`)
	require.NoError(t, err)
	next := mustTick(t, c, now)
	assert.Equal(t, tick.N+1, next.N, "the tick is written although the pass failed")
	assert.False(t, inEffect(t, shelf))
	_, err = shelf.db.Exec(`UPDATE cadence_ticks SET leaves = (SELECT leaves FROM cadence_ticks WHERE tick = 2) WHERE tick = 1`)
	require.NoError(t, err)
	mustTick(t, c, next.DueNext)
	assert.True(t, inEffect(t, shelf))
}

// After the format switch the pass still drains the tree ticks, and the
// handover, which reads the stamps' statements and the migration tie, is the
// same before and after.
func TestAMigratedShelfIsPrunedAndItsHandoverIsUnchanged(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, values := newStampCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("a", "1"))
	now := tickTime
	var tick CadenceTick
	for i := 0; i < 4; i++ {
		tick = mustTick(t, c, now)
		now = tick.DueNext
		mustWitness(t, c, tick.N)
	}
	require.NoError(t, c.Migrate(ctx, now.Add(time.Minute)))
	now = now.Add(7 * time.Minute)
	values.set("deal/a", `{"s":1}`)
	registered := time.Date(2026, 10, 19, 13, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		res, err := c.Tick(ctx, now)
		require.NoError(t, err)
		require.True(t, res.Ticked)
		now = res.DueNext
		witnessAt(t, c, res.Tick, testWitnessURL, registered.Add(time.Duration(i)*time.Minute))
	}
	last, _, err := c.Last(ctx)
	require.NoError(t, err)
	handover := func() string {
		h, err := c.Handover(ctx, last.N)
		require.NoError(t, err)
		encoded, err := json.Marshal(h)
		require.NoError(t, err)
		return string(encoded)
	}
	// Each card carries a fresh nonce, so a card is compared by its request
	// without the nonce and by the standard history anchor it is built on.
	card := func() string {
		s, err := c.HistoryCard(ctx, last.N)
		require.NoError(t, err)
		var request map[string]any
		require.NoError(t, json.Unmarshal(s.Request.Octets, &request))
		delete(request, "nonce")
		anchor, err := c.StandardHistoryAnchor(ctx, last.N)
		require.NoError(t, err)
		encoded, err := json.Marshal([]any{request, anchor})
		require.NoError(t, err)
		return string(encoded)
	}
	times := func() []any {
		var out []any
		for n := uint64(1); n <= last.N; n++ {
			at, ok, err := shelf.StampTime(ctx, n, []string{testWitnessURL})
			require.NoError(t, err)
			out = append(out, []any{n, at, ok})
		}
		return out
	}
	wantTimes := times()
	require.True(t, wantTimes[len(wantTimes)-1].([]any)[2].(bool), "the last stamp has a witnessed time")
	restoreUnpruned(t, shelf)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, values = newStampCadence(t, shelf)
	_ = values
	require.False(t, inEffect(t, shelf))
	wantHandover, wantCard := handover(), card()
	res, err := c.Tick(ctx, now)
	require.NoError(t, err)
	require.True(t, res.Ticked)
	mustWitness(t, c, res.Tick.N)
	assert.True(t, inEffect(t, shelf))
	assert.Equal(t, wantHandover, handover())
	assert.Equal(t, wantCard, card())
	assert.Equal(t, wantTimes, times(), "the earliest witnessed time of every stamp")
}

func mustDecode(t *testing.T, statement string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(statement)
	require.NoError(t, err)
	return b
}

// "Pruning in effect" is read from the file's own marker: a marker of another
// rule version, or none, is not pruning, and a shelf opened once more keeps
// the marker it has.
func TestPruningInEffectReadsTheMarker(t *testing.T) {
	f := newShelfFixture(t)
	shelf := f.open(t)
	require.True(t, inEffect(t, shelf))
	_, err := shelf.db.Exec(`UPDATE shelf_prune SET version = ?`, pruneVersion+1)
	require.NoError(t, err)
	assert.False(t, inEffect(t, shelf), "a marker of another rule version")
	_, err = shelf.db.Exec(`UPDATE shelf_prune SET version = ?, backlog_through = 5`, pruneVersion)
	require.NoError(t, err)
	assert.False(t, inEffect(t, shelf), "the backlog is not drained")
	_, err = shelf.db.Exec(`DELETE FROM shelf_prune`)
	require.NoError(t, err)
	assert.False(t, inEffect(t, shelf), "no marker")
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	assert.True(t, inEffect(t, shelf), "a file with no ticks and no marker gets one when opened")
	require.NoError(t, shelf.Release())
	_, err = shelf.PruningInEffect(context.Background())
	require.ErrorIs(t, err, ErrReleased)
}

// Ticks written by a build that does not prune are found when the file is
// opened again: the marker says not pruned until the pass has drained them.
func TestTicksOfAnOlderWriterAreBacklogAfterReopen(t *testing.T) {
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var tick CadenceTick
	for i := 0; i < 3; i++ {
		tick = mustTick(t, c, now)
		now = tick.DueNext
		mustWitness(t, c, tick.N)
	}
	require.True(t, inEffect(t, shelf))
	// An older build writes a tick that carries the copy again.
	_, err := shelf.db.Exec(`INSERT INTO cadence_ticks (tick, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, witnessed, receipt)
		SELECT tick + 1, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, 0, NULL FROM cadence_ticks WHERE tick = ?`, tick.N)
	require.NoError(t, err)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, _ = newCadence(t, shelf)
	assert.False(t, inEffect(t, shelf))
	assert.Equal(t, []uint64{3, 4}, leafCopies(t, c, "deal/a"))
	next := mustTick(t, c, now)
	assert.Equal(t, uint64(5), next.N)
	assert.True(t, inEffect(t, shelf))
	assert.Equal(t, []uint64{3, 4, 5}, leafCopies(t, c, "deal/a"), "ticks newer than the named one keep their copies until a receipt names one")
	mustWitness(t, c, next.N)
	assert.Equal(t, []uint64{5}, leafCopies(t, c, "deal/a"), "the receipt names tick 5, and the older copies, the older writer's included, go")
}

// An older tick that carries the named checkpoint and has no receipt yet may
// still be the one a later receipt names: the backlog pass keeps its copy, so
// the chain proof from that checkpoint still reads a statement afterwards.
func TestABacklogTickNewerThanTheNameKeepsItsCopy(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var ticks []CadenceTick
	for i := 0; i < 3; i++ {
		tick := mustTick(t, c, now)
		ticks = append(ticks, tick)
		now = tick.DueNext
	}
	mustWitness(t, c, ticks[0].N) // tick 1 holds the name; 2 and 3 carry the checkpoint unwitnessed
	restoreUnpruned(t, shelf)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, _ = newCadence(t, shelf)
	for i := 0; i < 2; i++ { // two writes drain the backlog
		tick := mustTick(t, c, now)
		now = tick.DueNext
	}
	require.True(t, inEffect(t, shelf))
	assert.Contains(t, leafCopies(t, c, "deal/a"), uint64(1), "the named tick keeps its copy")
	assert.Contains(t, leafCopies(t, c, "deal/a"), uint64(2), "an unwitnessed tick newer than the name keeps its copy")
	// Tick 2's receipt arrives: it names tick 2, which still has its statement.
	mustWitness(t, c, ticks[1].N)
	statement := mustDecode(t, ticks[1].Leaves.Deals["deal/a"].Statement)
	got, err := c.Chain(ctx, statement)
	require.NoError(t, err)
	assert.Equal(t, "all", got["extent"])
}

// A strip that fails does not undo the receipt: the tick is witnessed, and the
// marker says the shelf is not pruned until the pass has been through the tick.
func TestAFailedStripKeepsTheReceiptAndTheMarkerHonest(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	first := mustTick(t, c, tickTime)
	mustWitness(t, c, first.N)
	second := mustTick(t, c, first.DueNext)
	_, err := shelf.db.Exec(`UPDATE cadence_ticks SET leaves = 'not json' WHERE tick = 1`)
	require.NoError(t, err)
	check, err := c.Witnessed(ctx, second.N, receiptFor(t, second.Checkpoint, testWitnessURL))
	require.NoError(t, err)
	assert.Equal(t, WitnessVerified, check.State)
	got, err := c.Get(ctx, second.N)
	require.NoError(t, err)
	assert.True(t, got.Witnessed)
	assert.False(t, inEffect(t, shelf), "the pass has to go back through tick 1")
}

// A finished tick another writer put in the file, an import included, is not
// pruned by this build: the marker says so at once, and the pass drains it.
func TestAForeignTickInTheFileIsNotPrunedYet(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	first := mustTick(t, c, tickTime)
	mustWitness(t, c, first.N)
	require.True(t, inEffect(t, shelf))
	_, err := shelf.db.Exec(`INSERT INTO cadence_ticks (tick, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, witnessed, receipt)
		SELECT 2, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, 0, NULL FROM cadence_ticks WHERE tick = 1`)
	require.NoError(t, err)
	assert.False(t, inEffect(t, shelf))
}

// Every receipt of a migrated shelf takes the stamp branch of Witnessed; the
// pass runs there too, so a shelf that is only receiving receipts drains.
func TestAStampReceiptDrainsTheBacklog(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	shelf := f.open(t)
	c, values := newStampCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("a", "1"))
	now := tickTime
	var tick CadenceTick
	for i := 0; i < 3; i++ {
		tick = mustTick(t, c, now)
		now = tick.DueNext
		mustWitness(t, c, tick.N)
	}
	require.NoError(t, c.Migrate(ctx, now.Add(time.Minute)))
	now = now.Add(7 * time.Minute)
	values.set("deal/a", `{"s":1}`)
	res, err := c.Tick(ctx, now)
	require.NoError(t, err)
	restoreUnpruned(t, shelf)
	require.NoError(t, shelf.Release())
	shelf = f.open(t)
	c, _ = newStampCadence(t, shelf)
	require.False(t, inEffect(t, shelf))
	mustWitness(t, c, res.Tick.N) // a stamp's receipt, no tick written
	assert.True(t, inEffect(t, shelf))
}

// A strip that fails part way leaves the rest to the pass: once the tick is
// readable again the pass goes through every tick of the run and the marker
// comes back.
func TestAFailedStripIsRetriedFromTheFloorOfItsRun(t *testing.T) {
	ctx := context.Background()
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var ticks []CadenceTick
	for i := 0; i < 4; i++ {
		tick := mustTick(t, c, now)
		ticks = append(ticks, tick)
		now = tick.DueNext
	}
	// A file whose backlog is drained up to tick 4: a retry from the failed
	// tick would skip tick 1.
	_, err := shelf.db.Exec(`UPDATE shelf_prune SET cursor = 4, backlog_through = 4`)
	require.NoError(t, err)
	var good string
	require.NoError(t, shelf.db.QueryRow(`SELECT leaves FROM cadence_ticks WHERE tick = 2`).Scan(&good))
	_, err = shelf.db.Exec(`UPDATE cadence_ticks SET leaves = 'not json' WHERE tick = 2`)
	require.NoError(t, err)
	// Tick 4's receipt strips tick 3, fails at tick 2 and leaves tick 1.
	check, err := c.Witnessed(ctx, ticks[3].N, receiptFor(t, ticks[3].Checkpoint, testWitnessURL))
	require.NoError(t, err)
	assert.Equal(t, WitnessVerified, check.State)
	assert.False(t, inEffect(t, shelf))
	_, err = shelf.db.Exec(`UPDATE cadence_ticks SET leaves = ? WHERE tick = 2`, good)
	require.NoError(t, err)
	next := mustTick(t, c, now)
	assert.True(t, inEffect(t, shelf))
	assert.Equal(t, []uint64{4, next.N}, leafCopies(t, c, "deal/a"), "tick 1, which a retry from the failed tick would have skipped, is clean too")
}

// A walk that reaches the cap leaves the rest of the run to the pass, which
// checks every tick against the name.
func TestAReceiptAfterALongRunLeavesTheRestToThePass(t *testing.T) {
	defer func(old int) { pruneWalk = old }(pruneWalk)
	pruneWalk = 2
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var tick CadenceTick
	for i := 0; i < 6; i++ {
		tick = mustTick(t, c, now)
		now = tick.DueNext
	}
	mustWitness(t, c, tick.N)
	assert.True(t, inEffect(t, shelf), "the receipt's own pass went through the rewound ticks")
	assert.Equal(t, []uint64{6}, leafCopies(t, c, "deal/a"))
}

// A receipt is a write too: it adopts a tick another writer put in the file,
// and drains it, with no tick written.
func TestAReceiptDrainsAForeignTick(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	first := mustTick(t, c, tickTime)
	mustWitness(t, c, first.N)
	_, err := shelf.db.Exec(`INSERT INTO cadence_ticks (tick, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, witnessed, receipt)
		SELECT 2, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, 0, NULL FROM cadence_ticks WHERE tick = 1`)
	require.NoError(t, err)
	require.False(t, inEffect(t, shelf))
	mustWitness(t, c, first.N) // a receipt again: no tick is written
	assert.True(t, inEffect(t, shelf))
}

// A tick another writer adds can hold the receipt that names a checkpoint
// whose older copies the pass already went by while nothing named them: the
// pass starts over and strips them.
func TestAForeignWitnessedTickSendsThePassBackOverOlderCopies(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	var first CadenceTick
	for i := 0; i < 3; i++ {
		first = mustTick(t, c, now)
		now = first.DueNext
	}
	require.True(t, inEffect(t, shelf))
	require.Equal(t, []uint64{1, 2, 3}, leafCopies(t, c, "deal/a"))
	// A file whose backlog is drained up to tick 3, so the pass stands past
	// the copies; then another writer's tick 4 over the same checkpoint,
	// already witnessed and named.
	_, err := shelf.db.Exec(`UPDATE shelf_prune SET cursor = 3, backlog_through = 3`)
	require.NoError(t, err)
	_, err = shelf.db.Exec(`INSERT INTO cadence_ticks (tick, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, witnessed, receipt)
		SELECT 4, at, due_next, entry_seq, checkpoint_size, checkpoint, leaves, 0, NULL FROM cadence_ticks WHERE tick = 3`)
	require.NoError(t, err)
	leaf := first.Leaves.Deals["deal/a"]
	_, err = shelf.db.Exec(`INSERT INTO cadence_witnessed (log_id, checkpoint_sha256, mmr_size, tick) VALUES (?, ?, ?, 4)`,
		leaf.LogID, leaf.CheckpointSHA256, leaf.Size)
	require.NoError(t, err)
	require.False(t, inEffect(t, shelf))
	for i := 0; i < 3 && !inEffect(t, shelf); i++ {
		next := mustTick(t, c, now)
		now = next.DueNext
	}
	assert.True(t, inEffect(t, shelf))
	copies := leafCopies(t, c, "deal/a")
	assert.NotContains(t, copies, uint64(1))
	assert.NotContains(t, copies, uint64(2))
	assert.NotContains(t, copies, uint64(3))
}

// A log that left the live set and came back with the same checkpoint does
// not stop the walk of a receipt that moves an older name: the copies below
// the gap go too.
func TestAReceiptWalkCrossesAGapDownToTheOldName(t *testing.T) {
	shelf := newShelfFixture(t).open(t)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("s", "1"))
	now := tickTime
	first := mustTick(t, c, now)
	now = first.DueNext
	mustWitness(t, c, first.N) // names tick 1
	for i := 0; i < 3; i++ {
		tick := mustTick(t, c, now)
		now = tick.DueNext
	}
	// Tick 3 had no leaf for the log: it left the live set and came back.
	var text string
	require.NoError(t, shelf.db.QueryRow(`SELECT leaves FROM cadence_ticks WHERE tick = 3`).Scan(&text))
	leaf := first.Leaves.Deals["deal/a"]
	gone, ok := removeStatement(text, leaf.Statement)
	require.True(t, ok)
	_, err := shelf.db.Exec(`UPDATE cadence_ticks SET leaves = ? WHERE tick = 3`, strings.Replace(gone, leaf.LogID, "deal/other", 1))
	require.NoError(t, err)
	last := mustTick(t, c, now)
	mustWitness(t, c, last.N)
	assert.Equal(t, []uint64{last.N}, leafCopies(t, c, "deal/a"), "ticks 1 and 2, below the gap, are clean: the new name supersedes the old one")
}
