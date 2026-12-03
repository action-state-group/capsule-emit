// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostParty is one holder on a host: its shelf, its cadence and a book.
type hostParty struct {
	shelf *Shelf
	c     *Cadence
	book  *Book
	n     int
}

func newHostParty(t *testing.T, seed byte) *hostParty {
	t.Helper()
	f := newShelfFixture(t)
	f.cfg.CheckpointKey = seededKey(seed)
	shelf := f.open(t)
	c, _ := newStampCadence(t, shelf)
	book := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, book, observation("a", "0"))
	ctx := context.Background()
	mustTick(t, c, tickTime)
	require.NoError(t, c.Migrate(ctx, tickTime.Add(time.Minute)))
	return &hostParty{shelf: shelf, c: c, book: book}
}

// stamp writes one more fact and a stamp, so the shelf has a new checkpoint.
func (p *hostParty) stamp(t *testing.T, at time.Time) CadenceTick {
	t.Helper()
	p.n++
	mustAppend(t, p.book, observation("a", string(rune('a'+p.n))))
	res, err := p.c.Stamp(context.Background(), at)
	require.NoError(t, err)
	return res.Tick
}

func openTestHost(t *testing.T) *StampHost {
	t.Helper()
	key, _ := testWitness()
	_ = key
	h, err := OpenStampHost(context.Background(), StampHostConfig{
		Path: filepath.Join(t.TempDir(), "host.db"), LogID: "host-stamp/0123456789abcdef", Key: seededKey(200),
		Interval: 5 * time.Minute, Jitter: time.Minute, Witnesses: testWitnesses(t),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// witnessHostRequest is the counting witness: it receives one request and
// gives a genuine receipt over the host checkpoint it was sent.
func witnessHostRequest(t *testing.T, h *StampHost, req HostRequest, count *int, iat time.Time) {
	t.Helper()
	*count++
	check, err := h.RecordReceipt(context.Background(), req.Size, receiptAt(t, req.Statement, testWitnessURL, iat))
	require.NoError(t, err)
	require.Equal(t, WitnessVerified, check.State, check.Reason)
}

// join joins the party to the host and hands it the party's newest shelf
// checkpoint.
func (p *hostParty) join(t *testing.T, h *StampHost) {
	t.Helper()
	ctx := context.Background()
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	require.NoError(t, h.Join(ctx, keyID, logID))
	require.NoError(t, p.c.HandToHost(ctx, h))
}

// adopt takes the host's proofs for this party and witnesses its ticks.
func (p *hostParty) adopt(t *testing.T, h *StampHost) []uint64 {
	t.Helper()
	ctx := context.Background()
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	proofs, err := h.MemberProofs(ctx, keyID, logID, 0)
	require.NoError(t, err)
	done, err := p.c.AdoptHostProofs(ctx, proofs)
	require.NoError(t, err)
	return done
}

// N parties on one host make one witness request per host interval, and each
// party's stamp verifies alone, from its own receipt and chain.
func TestNPartiesOnOneHostMakeOneRequestPerInterval(t *testing.T) {
	for _, n := range []int{1, 12} {
		n := n
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ctx := context.Background()
			h := openTestHost(t)
			parties := make([]*hostParty, n)
			for i := range parties {
				parties[i] = newHostParty(t, byte(110+i))
				parties[i].join(t, h)
			}
			requests := 0
			now := tickTime.Add(10 * time.Minute)
			for interval := 0; interval < 4; interval++ {
				for i, p := range parties {
					p.stamp(t, now.Add(time.Duration(i)*time.Second))
					require.NoError(t, p.c.HandToHost(ctx, h))
				}
				// Every party's tick tries the host: only the first one makes anything.
				for range parties {
					_, err := h.Tick(ctx, now, false)
					require.NoError(t, err)
					if req, ok, err := h.Request(ctx, now, false); err != nil {
						t.Fatal(err)
					} else if ok {
						witnessHostRequest(t, h, req, &requests, now.Add(time.Second))
					}
				}
				now = now.Add(6 * time.Minute)
			}
			assert.Equal(t, 4, requests, "one request per interval, whatever the number of parties")
			// One more interval carries the newest checkpoints.
			for _, p := range parties {
				done := p.adopt(t, h)
				assert.NotEmpty(t, done)
			}
			// Each party verifies alone: its own receipts, no other party's records.
			for i, p := range parties {
				witnessed := 0
				_ = i
				rows, err := p.shelf.db.Query(`SELECT tick FROM cadence_ticks WHERE witnessed = 1`)
				require.NoError(t, err)
				for rows.Next() {
					var tick uint64
					require.NoError(t, rows.Scan(&tick))
					got, err := p.c.Get(ctx, tick)
					require.NoError(t, err)
					receipts, err := p.c.Receipts(ctx, got.Checkpoint)
					require.NoError(t, err)
					require.Len(t, receipts, 1)
					require.NotNil(t, receipts[0].HostChain)
					check, keyID, at, ok, err := VerifyWitnessReceiptTime(got.Checkpoint, receipts[0], testWitnesses(t))
					require.NoError(t, err)
					assert.Equal(t, WitnessVerified, check.State, check.Reason)
					assert.NotEmpty(t, keyID)
					assert.True(t, ok)
					assert.False(t, at.IsZero())
					witnessed++
				}
				require.NoError(t, rows.Close())
				assert.Positive(t, witnessed)
			}
		})
	}
}

// A chain is bound to the checkpoint it covers, the tick salt, the slot and the
// host checkpoint; changing any of them fails it.
func TestAHostChainThatIsChangedFails(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 120)
	other := newHostParty(t, 121)
	p.join(t, h)
	other.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	tick := p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	require.NoError(t, other.c.HandToHost(ctx, h))
	_, err := h.Tick(ctx, now, false)
	require.NoError(t, err)
	req, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	n := 0
	witnessHostRequest(t, h, req, &n, now)
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	proofs, err := h.MemberProofs(ctx, keyID, logID, 0)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
	good := proofs[0].Receipt
	good.HostChain = &proofs[0].Chain
	check, _, err := VerifyWitnessReceipt(tick.Checkpoint, good, testWitnesses(t))
	require.NoError(t, err)
	require.Equal(t, WitnessVerified, check.State, check.Reason)

	mutate := map[string]func(c *HostChain){
		"kind":      func(c *HostChain) { c.Kind = "parent-log-witness/v1" },
		"size":      func(c *HostChain) { c.Size++ },
		"salt":      func(c *HostChain) { c.Salt += "x" },
		"index":     func(c *HostChain) { c.Index++ },
		"path":      func(c *HostChain) { c.Path = c.Path[:31] },
		"path hash": func(c *HostChain) { c.Path[0] = hex.EncodeToString(make([]byte, 32)) },
		"tick salt": func(c *HostChain) { c.TickSalt = hex.EncodeToString(make([]byte, 32)) },
		"entry":     func(c *HostChain) { c.Parent.EntryIndex++ },
		"log id":    func(c *HostChain) { c.Parent.LogID = "host-stamp/other" },
	}
	for name, f := range mutate {
		chain := proofs[0].Chain
		chain.Path = append([]string(nil), chain.Path...)
		f(&chain)
		r := proofs[0].Receipt
		r.HostChain = &chain
		check, _, err := VerifyWitnessReceipt(tick.Checkpoint, r, testWitnesses(t))
		require.NoError(t, err, name)
		assert.Equal(t, WitnessInvalid, check.State, name)
	}
	// The chain is for this checkpoint, not another party's.
	otherTick, _, err := other.c.Last(ctx)
	require.NoError(t, err)
	check, _, err = VerifyWitnessReceipt(otherTick.Checkpoint, good, testWitnesses(t))
	require.NoError(t, err)
	assert.Equal(t, WitnessInvalid, check.State)
	// A receipt over another host checkpoint does not verify.
	r := good
	r.Receipt = receiptFor(t, tick.Checkpoint, testWitnessURL).Receipt
	check, _, err = VerifyWitnessReceipt(tick.Checkpoint, r, testWitnesses(t))
	require.NoError(t, err)
	assert.NotEqual(t, WitnessVerified, check.State)
	_ = base64.RawURLEncoding
}

// A party that stamps twice before the host ticks hands in only its newest
// checkpoint; the copy at the first one still has its own chain, through the
// head and a consistency proof.
func TestACheckpointBeforeTheHeadHasItsOwnChain(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 130)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	first := p.stamp(t, now)
	second := p.stamp(t, now.Add(time.Second))
	require.NoError(t, p.c.HandToHost(ctx, h))
	_, err := h.Tick(ctx, now, false)
	require.NoError(t, err)
	req, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	n := 0
	witnessHostRequest(t, h, req, &n, now)
	done := p.adopt(t, h)
	assert.Contains(t, done, first.N)
	assert.Contains(t, done, second.N)
	for _, tick := range []CadenceTick{first, second} {
		receipts, err := p.c.Receipts(ctx, tick.Checkpoint)
		require.NoError(t, err)
		require.Len(t, receipts, 1)
		check, _, err := VerifyWitnessReceipt(tick.Checkpoint, receipts[0], testWitnesses(t))
		require.NoError(t, err)
		assert.Equal(t, WitnessVerified, check.State, check.Reason)
		assert.Equal(t, tick.N == first.N, receipts[0].HostChain.Head != nil, "only the earlier checkpoint goes through the head")
		assert.True(t, check.ViaHost, "a host-stamped checkpoint is never reported as a direct stamp")
		assert.Equal(t, tick.N == first.N, check.PrefixOnly, "through a head the time bounds the log prefix only")
	}
}

// The host takes a head only from a member, signed by its key, extending the
// last one it took.
func TestTheHostRefusesAHeadThatDoesNotContinue(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 131)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	held, ok, err := h.LastHead(ctx, keyID, logID)
	require.NoError(t, err)
	require.True(t, ok)

	// The same head again is a no-op; a later head without its proof is refused.
	require.NoError(t, h.Hand(ctx, held, nil))
	later := p.stamp(t, now.Add(time.Second))
	assert.ErrorIs(t, h.Hand(ctx, later.Checkpoint, nil), ErrInvalid)
	// An earlier head is refused.
	first, err := p.c.Get(ctx, 1)
	require.NoError(t, err)
	assert.ErrorIs(t, h.Hand(ctx, first.Checkpoint, nil), ErrInvalid)

	// A fork: another log of the same id and key, whose proof from the head the
	// host holds does not verify.
	fork := newHostParty(t, 131)
	fork.stamp(t, now)
	fork.stamp(t, now.Add(time.Second))
	forkTick, _, err := fork.c.Last(ctx)
	require.NoError(t, err)
	older, err := checkpointFromStatement(held)
	require.NoError(t, err)
	newer, err := checkpointFromStatement(forkTick.Checkpoint)
	require.NoError(t, err)
	proof, err := fork.c.log.ProveConsistency(ctx, older, newer)
	require.NoError(t, err)
	assert.ErrorIs(t, h.Hand(ctx, forkTick.Checkpoint, &proof), ErrInvalid)

	// Not a member: another key.
	stranger := newHostParty(t, 132)
	strangerTick, _, err := stranger.c.Last(ctx)
	require.NoError(t, err)
	assert.ErrorIs(t, h.Hand(ctx, strangerTick.Checkpoint, nil), ErrInvalid)
}

// While the witness answers nothing, a host sends at most one request per
// interval, and always the same newest checkpoint; once it answers, the next
// interval sends one new checkpoint, never the backlog.
func TestAnUnansweredHostSendsOneRequestPerIntervalAndNoBacklog(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 133)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	var sent []HostRequest
	for i := 0; i < 5; i++ {
		p.stamp(t, now)
		require.NoError(t, p.c.HandToHost(ctx, h))
		for j := 0; j < 3; j++ {
			_, err := h.Tick(ctx, now, false)
			require.NoError(t, err)
			if req, ok, err := h.Request(ctx, now, false); err != nil {
				t.Fatal(err)
			} else if ok {
				sent = append(sent, req)
			}
		}
		now = now.Add(6 * time.Minute)
	}
	require.Len(t, sent, 5, "one request per interval while nothing is answered")
	for _, r := range sent {
		assert.Equal(t, sent[0].Size, r.Size, "the one checkpoint is sent again, not later ones")
	}
	n := 0
	witnessHostRequest(t, h, sent[0], &n, now)
	p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	_, err := h.Tick(ctx, now, false)
	require.NoError(t, err)
	req, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Greater(t, req.Size, sent[0].Size, "once answered, one new checkpoint over every entry since")
	_, ok, err = h.Request(ctx, now, false)
	require.NoError(t, err)
	assert.False(t, ok, "no second request in the interval")
	// An on-demand request is outside the schedule, and with the checkpoint
	// still unanswered it is that same one.
	again, ok, err := h.Request(ctx, now, true)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, req.Size, again.Size)
}

// A tick stored but not appended (a crash) is finished, not made twice.
func TestAHostTickStoredBeforeACrashIsFinished(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 134)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	res, err := h.Tick(ctx, now, false)
	require.NoError(t, err)
	require.True(t, res.Ticked)
	// Undo the append's record: the row says it was not appended.
	_, err = h.db.Exec(`UPDATE host_ticks SET entry_seq = 0`)
	require.NoError(t, err)
	_, err = h.Tick(ctx, now, false)
	require.NoError(t, err)
	var seq uint64
	require.NoError(t, h.db.QueryRow(`SELECT entry_seq FROM host_ticks WHERE tick = 1`).Scan(&seq))
	assert.Equal(t, uint64(1), seq)
	size, err := h.log.Size(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), size, "the entry is in the log once")
	var ticks int
	require.NoError(t, h.db.QueryRow(`SELECT COUNT(*) FROM host_ticks`).Scan(&ticks))
	assert.Equal(t, 1, ticks, "the tick's next deadline was stored with it, so no second tick is cut at once")
}

// The tree: every leaf's path folds to the root, and the root and paths hide
// how many leaves there are.
func TestAHostTreeFoldsEveryPathToItsRoot(t *testing.T) {
	seed := make([]byte, 32)
	leaves := map[uint64][]byte{}
	for _, slot := range []uint64{0, 1, 5, 1 << 20, 1<<32 - 1, 77777} {
		leaves[slot] = cadenceFillerLeaf([]byte{byte(slot)})
	}
	tree := newHostTree(seed, leaves)
	root := tree.root()
	for slot, leaf := range leaves {
		assert.Equal(t, root, cadenceFold(leaf, slot, tree.path(slot)))
	}
	single := newHostTree(seed, map[uint64][]byte{5: leaves[5]})
	assert.Len(t, single.path(5), HostDepth)
	assert.NotEqual(t, root, single.root())
	// Two seeds give two roots for the same leaves.
	assert.NotEqual(t, root, newHostTree(bytes.Repeat([]byte{1}, 32), leaves).root())
}

// readyHost is a host with one joined party that has a tick cut, and the clock.
func readyHost(t *testing.T, seed byte) (*StampHost, *hostParty, time.Time) {
	t.Helper()
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, seed)
	p.join(t, h)
	now := tickTime.Add(10 * time.Minute)
	p.stamp(t, now)
	require.NoError(t, p.c.HandToHost(ctx, h))
	_, err := h.Tick(ctx, now, false)
	require.NoError(t, err)
	return h, p, now
}

// A crash after a host checkpoint is cut and before it is recorded does not
// strand it: the next claim sends that checkpoint, which the next one names as
// its predecessor.
func TestACheckpointCutBeforeACrashIsSentBeforeAnotherIsCut(t *testing.T) {
	ctx := context.Background()
	h, p, now := readyHost(t, 140)
	first, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	_, err = h.db.Exec(`DELETE FROM host_checkpoints`)
	require.NoError(t, err)
	// More happens after the lost record.
	later := now.Add(6 * time.Minute)
	p.stamp(t, later)
	require.NoError(t, p.c.HandToHost(ctx, h))
	_, err = h.Tick(ctx, later, false)
	require.NoError(t, err)
	again, ok, err := h.Request(ctx, later, false)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, first.Size, again.Size, "the checkpoint that was cut is sent first")
}

// Requests claimed at once from one host are one.
func TestConcurrentClaimsOnOneHostAreOneRequest(t *testing.T) {
	ctx := context.Background()
	h, _, now := readyHost(t, 141)
	var wg sync.WaitGroup
	var granted atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok, err := h.Request(ctx, now, false); err != nil {
				t.Error(err)
			} else if ok {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), granted.Load())
}

// An unanswered request is tried again with the host's next tick, not before:
// one request per host interval.
func TestARetryWaitsForTheHostsNextTick(t *testing.T) {
	ctx := context.Background()
	h, _, now := readyHost(t, 142)
	_, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	due, err := h.state(ctx, "next_tick")
	require.NoError(t, err)
	require.True(t, due.After(now))
	_, ok, err = h.Request(ctx, due.Add(-time.Second), false)
	require.NoError(t, err)
	assert.False(t, ok, "no retry before the next tick is due")
	_, ok, err = h.Request(ctx, due, false)
	require.NoError(t, err)
	assert.True(t, ok)
}

// An on-demand claim with a checkpoint outstanding sends that one (the
// witness holds every later one until it has a receipt); once it is answered
// the next on-demand claim carries the new tick.
func TestAnOnDemandStampReachesTheNewTickAfterTheOutstandingOne(t *testing.T) {
	ctx := context.Background()
	h, p, now := readyHost(t, 143)
	outstanding, ok, err := h.Request(ctx, now, false)
	require.NoError(t, err)
	require.True(t, ok)
	p.stamp(t, now.Add(time.Minute))
	require.NoError(t, p.c.HandToHost(ctx, h))
	res, err := h.Tick(ctx, now.Add(time.Minute), true)
	require.NoError(t, err)
	require.True(t, res.Ticked)
	same, ok, err := h.Request(ctx, now.Add(time.Minute), true)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, outstanding.Size, same.Size)
	n := 0
	witnessHostRequest(t, h, same, &n, now)
	next, ok, err := h.Request(ctx, now.Add(time.Minute), true)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Greater(t, next.Size, outstanding.Size)
	cp, err := checkpointFromStatement(next.Statement)
	require.NoError(t, err)
	var seq uint64
	require.NoError(t, h.db.QueryRow(`SELECT entry_seq FROM host_ticks WHERE tick = ?`, res.Tick).Scan(&seq))
	assert.True(t, cp.Covers(seq), "the on-demand tick is under the checkpoint sent")
}

// A store belongs to one host.
func TestAHostStoreRefusesAnotherLogIDOrKey(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "host.db")
	cfg := StampHostConfig{Path: path, LogID: "host-stamp/aaaaaaaaaaaaaaaa", Key: seededKey(150), Witnesses: testWitnesses(t)}
	h, err := OpenStampHost(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, h.Close())
	other := cfg
	other.LogID = "host-stamp/bbbbbbbbbbbbbbbb"
	_, err = OpenStampHost(ctx, other)
	assert.ErrorIs(t, err, ErrInvalid)
	other = cfg
	other.Key = seededKey(151)
	_, err = OpenStampHost(ctx, other)
	assert.ErrorIs(t, err, ErrInvalid)
	h, err = OpenStampHost(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, h.Close())
}

// Joining twice is a no-op even at capacity; a new member is refused there.
func TestJoinIsIdempotentAtCapacity(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	require.NoError(t, h.Join(ctx, "key-0", "deal-cadence/0"))
	tx, err := h.db.Begin()
	require.NoError(t, err)
	for i := 1; i < HostMaxMembers; i++ {
		_, err := tx.Exec(`INSERT INTO host_members (key_id, log_id) VALUES (?, ?)`, "key-0", fmt.Sprintf("deal-cadence/%d", i))
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())
	assert.NoError(t, h.Join(ctx, "key-0", "deal-cadence/0"), "an existing member joins again")
	assert.ErrorIs(t, h.Join(ctx, "key-0", "deal-cadence/new"), ErrInvalid, "a new one is refused at capacity")
}

// A host chain is read strictly: a member left out, null, or added is refused.
func TestAHostChainIsReadStrictly(t *testing.T) {
	ctx := context.Background()
	h, p, _ := readyHost(t, 144)
	req, ok, err := h.Request(ctx, tickTime.Add(10*time.Minute), false)
	require.NoError(t, err)
	require.True(t, ok)
	n := 0
	witnessHostRequest(t, h, req, &n, tickTime)
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	proofs, err := h.MemberProofs(ctx, keyID, logID, 0)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
	raw, err := json.Marshal(proofs[0].Chain)
	require.NoError(t, err)
	var back HostChain
	require.NoError(t, json.Unmarshal(raw, &back))
	assert.Equal(t, proofs[0].Chain, back)

	var asMap map[string]any
	require.NoError(t, json.Unmarshal(raw, &asMap))
	mutate := map[string]func(m map[string]any){
		"no kind":              func(m map[string]any) { delete(m, "kind") },
		"no index":             func(m map[string]any) { delete(m, "index") },
		"null salt":            func(m map[string]any) { m["salt"] = nil },
		"unknown member":       func(m map[string]any) { m["extra"] = 1 },
		"no entry index":       func(m map[string]any) { delete(m["parent"].(map[string]any), "entry_index") },
		"no parent":            func(m map[string]any) { delete(m, "parent") },
		"unknown parent field": func(m map[string]any) { m["parent"].(map[string]any)["extra"] = 1 },
		"null head":            func(m map[string]any) { m["head"] = nil },
		"wrong case":           func(m map[string]any) { m["Kind"] = m["kind"]; delete(m, "kind") },
		"wrong case nested": func(m map[string]any) {
			p := m["parent"].(map[string]any)
			p["Log_ID"] = p["log_id"]
			delete(p, "log_id")
		},
		"head without proof": func(m map[string]any) { m["head"] = map[string]any{"checkpoint": map[string]any{"cose": "x"}} },
	}
	for name, f := range mutate {
		var m map[string]any
		require.NoError(t, json.Unmarshal(raw, &m))
		f(m)
		bad, err := json.Marshal(m)
		require.NoError(t, err)
		var c HostChain
		assert.ErrorIs(t, json.Unmarshal(bad, &c), ErrInvalid, name)
	}
}

// A malformed key is refused before the store is written, and a valid one then
// opens the same path.
func TestAMalformedHostKeyLeavesTheStoreUsable(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "host.db")
	cfg := StampHostConfig{Path: path, LogID: "host-stamp/cccccccccccccccc", Witnesses: testWitnesses(t)}
	for _, key := range [][]byte{nil, make([]byte, 16), make([]byte, 32)} {
		cfg.Key = key
		_, err := OpenStampHost(ctx, cfg)
		assert.Error(t, err)
	}
	cfg.Key = seededKey(152)
	h, err := OpenStampHost(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, h.Close())
}

// A slot collision redraws the tick salt, so no member is left out: the salt
// source is injected, its first draw collides two members, its second does not.
func TestASlotCollisionRedrawsTheTickSalt(t *testing.T) {
	ctx := context.Background()
	first, second := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	// Two member ids that share a slot under the first salt (a birthday search
	// over 2^32 slots: a few tens of thousands of ids).
	const keyID = "key-collide"
	seen := map[uint64]string{}
	var a, b string
	for i := 0; ; i++ {
		id := fmt.Sprintf("deal-cadence/%d", i)
		slot := hostSlot(first, keyID, id)
		if other, ok := seen[slot]; ok {
			a, b = other, id
			break
		}
		seen[slot] = id
	}
	require.NotEqual(t, hostSlot(second, keyID, a), hostSlot(second, keyID, b), "the second salt separates them")

	h, err := OpenStampHost(ctx, StampHostConfig{
		Path: filepath.Join(t.TempDir(), "host.db"), LogID: "host-stamp/0123456789abcdef", Key: seededKey(160),
		Witnesses: testWitnesses(t), Random: io.MultiReader(bytes.NewReader(append(append([]byte(nil), first...), second...)), rand.Reader),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	for _, id := range []string{a, b} {
		require.NoError(t, h.Join(ctx, keyID, id))
		_, err := h.db.Exec(`INSERT INTO host_heads (key_id, log_id, size, statement) VALUES (?, ?, 1, x'00')`, keyID, id)
		require.NoError(t, err)
	}
	res, err := h.Tick(ctx, tickTime, true)
	require.NoError(t, err)
	require.True(t, res.Ticked)
	var salt, leaves string
	require.NoError(t, h.db.QueryRow(`SELECT tick_salt, leaves FROM host_ticks WHERE tick = ?`, res.Tick).Scan(&salt, &leaves))
	assert.Equal(t, hex.EncodeToString(second), salt, "the colliding salt was drawn again")
	var rows []hostLeafRow
	require.NoError(t, json.Unmarshal([]byte(leaves), &rows))
	require.Len(t, rows, 2, "no member is left out")
	assert.NotEqual(t, rows[0].Slot, rows[1].Slot)
}

// A member asks the host only for ticks after the one cut before the host took
// a head that covers its oldest unwitnessed checkpoint, and the cursor does not
// depend on any clock.
func TestAMemberAsksOnlyForTicksAfterItsOldestUnwitnessedCheckpoint(t *testing.T) {
	ctx := context.Background()
	h := openTestHost(t)
	p := newHostParty(t, 145)
	p.join(t, h)
	keyID, logID, err := p.c.HostIdentity(ctx)
	require.NoError(t, err)
	now := tickTime.Add(10 * time.Minute)
	n := 0
	for i := 0; i < 3; i++ {
		p.stamp(t, now)
		require.NoError(t, p.c.HandToHost(ctx, h))
		_, err := h.Tick(ctx, now, true)
		require.NoError(t, err)
		req, ok, err := h.Request(ctx, now, true)
		require.NoError(t, err)
		require.True(t, ok)
		witnessHostRequest(t, h, req, &n, now)
		p.adopt(t, h)
		now = now.Add(6 * time.Minute)
	}
	_, ok, err := p.c.OldestUnwitnessed(ctx)
	require.NoError(t, err)
	assert.False(t, ok, "every stamp was adopted")
	// A new stamp, handed over before the host ticks, with the clock stepped
	// back: the host has 3 ticks, and the head is taken after all of them.
	p.stamp(t, tickTime)
	size, ok, err := p.c.OldestUnwitnessed(ctx)
	require.NoError(t, err)
	require.True(t, ok)
	_, ok, err = h.TickBeforeHead(ctx, keyID, logID, size)
	require.NoError(t, err)
	assert.False(t, ok, "no head that covers it is held yet")
	require.NoError(t, p.c.HandToHost(ctx, h))
	after, ok, err := h.TickBeforeHead(ctx, keyID, logID, size)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(3), after, "the ticks already cut are not asked for, whatever the clock says")
	_, err = h.Tick(ctx, tickTime, true)
	require.NoError(t, err)
	proofs, err := h.MemberProofs(ctx, keyID, logID, after)
	require.NoError(t, err)
	assert.Empty(t, proofs, "the new tick is not witnessed yet")
}
