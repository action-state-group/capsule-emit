// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// StampHost is a host that runs the shelves of many holders and has one
// checkpoint of its own witnessed per interval, instead of one per holder
// (evidencebook#1085; agent-action-capsule's spec/host-log-witness-v0.md,
// cited as HLW). Its store is one SQLite file with the host log in it. Every
// process that opens it holds the file's writer lock until Close, so the
// processes of the holders it runs take turns, and a request to the witness
// is made by whichever holds the lock when one is due (Request).
type StampHost struct {
	// mu serializes the methods: the file lock keeps other processes out, and
	// every method reads then writes.
	mu     sync.Mutex
	cfg    StampHostConfig
	db     *sql.DB
	unlock func() error
	log    *CLLSubstrate
	random randomSource
}

// StampHostConfig opens a host.
type StampHostConfig struct {
	// Path is the host's SQLite file; its lock is Path + ".lock".
	Path string
	// LogID is the host log's id.
	LogID string
	// Key signs the host log's checkpoints. It binds nothing a holder relies
	// on (HLW §7).
	Key ed25519.PrivateKey
	// Interval is at least 1m; Jitter is under half of it. Zero values take
	// the cadence's defaults (5m, 1m), unless NoJitter says the jitter is zero.
	Interval, Jitter time.Duration
	NoJitter         bool
	// Witnesses is the witness directory the host checks receipts under.
	Witnesses aacwitness.Directory
	// Random is the host's random source; nil is the system's.
	Random io.Reader
}

const stampHostSchema = `
CREATE TABLE IF NOT EXISTS host_members (key_id TEXT NOT NULL, log_id TEXT NOT NULL, PRIMARY KEY (key_id, log_id));
CREATE TABLE IF NOT EXISTS host_heads (key_id TEXT NOT NULL, log_id TEXT NOT NULL, size INTEGER NOT NULL, statement BLOB NOT NULL, PRIMARY KEY (key_id, log_id));
CREATE TABLE IF NOT EXISTS host_ticks (
	tick INTEGER PRIMARY KEY, at TEXT NOT NULL, tick_salt TEXT NOT NULL, seed TEXT NOT NULL,
	entry_value TEXT NOT NULL, entry_seq INTEGER NOT NULL, leaves TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_checkpoints (size INTEGER PRIMARY KEY, statement BLOB NOT NULL, receipt TEXT);
CREATE TABLE IF NOT EXISTS host_state (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
-- Each head taken, with the newest tick cut when it was: the tick that covers
-- it is a later one, so a member asks for proofs after that number (a
-- sequence, never a clock).
CREATE TABLE IF NOT EXISTS host_hands (key_id TEXT NOT NULL, log_id TEXT NOT NULL, size INTEGER NOT NULL, after_tick INTEGER NOT NULL, PRIMARY KEY (key_id, log_id, size));
`

// OpenStampHost opens (creating when absent) the host store and takes its
// writer lock, waiting for another holder until ctx is done.
func OpenStampHost(ctx context.Context, cfg StampHostConfig) (*StampHost, error) {
	if cfg.Path == "" || cfg.LogID == "" || len(cfg.Key) == 0 {
		return nil, fmt.Errorf("%w: a host needs its path, log id and checkpoint key", ErrInvalid)
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: the host's checkpoint key is not an Ed25519 private key", ErrInvalid)
	}
	if err := cll.ValidateIdentifier(cfg.LogID); err != nil {
		return nil, fmt.Errorf("%w: host log id: %v", ErrInvalid, err)
	}
	cc := CadenceConfig{LogID: cfg.LogID, Interval: cfg.Interval, Jitter: cfg.Jitter, NoJitter: cfg.NoJitter, Ended: func(context.Context, string) (bool, error) { return false, nil }}
	if err := cc.defaults(); err != nil {
		return nil, err
	}
	cfg.Interval, cfg.Jitter = cc.Interval, cc.Jitter
	unlock, err := lockWriter(ctx, cfg.Path+".lock")
	if err != nil {
		return nil, err
	}
	absolute, err := filepath.Abs(cfg.Path)
	if err != nil {
		return nil, errors.Join(err, unlock())
	}
	query := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: absolute, RawQuery: query.Encode()}).String())
	if err != nil {
		return nil, errors.Join(err, unlock())
	}
	if _, err := db.ExecContext(ctx, stampHostSchema); err != nil {
		return nil, errors.Join(err, db.Close(), unlock())
	}
	// The store belongs to one host: another log id or key is a mistaken
	// configuration, which would mix two hosts' ticks and requests.
	pub := hex.EncodeToString(cfg.Key.Public().(ed25519.PublicKey))
	for k, v := range map[string]string{"log_id": cfg.LogID, "key": pub} {
		var held string
		switch err := db.QueryRowContext(ctx, `SELECT v FROM host_meta WHERE k = ?`, k).Scan(&held); {
		case errors.Is(err, sql.ErrNoRows):
			if _, err := db.ExecContext(ctx, `INSERT INTO host_meta (k, v) VALUES (?, ?)`, k, v); err != nil {
				return nil, errors.Join(err, db.Close(), unlock())
			}
		case err != nil:
			return nil, errors.Join(err, db.Close(), unlock())
		case held != v:
			return nil, errors.Join(fmt.Errorf("%w: this store is another host's (its %s is %s)", ErrInvalid, k, held), db.Close(), unlock())
		}
	}
	log, err := openCLLSQLiteOn(db, absolute, cfg.LogID, cfg.Key, nil)
	if err != nil {
		return nil, errors.Join(err, db.Close(), unlock())
	}
	return &StampHost{cfg: cfg, db: db, unlock: unlock, log: log, random: newRandomSource(cfg.Random)}, nil
}

// Close releases the store and its lock.
func (h *StampHost) Close() error {
	return errors.Join(h.log.Release(), h.db.Close(), h.unlock())
}

func (h *StampHost) state(ctx context.Context, k string) (time.Time, error) {
	var v string
	err := h.db.QueryRowContext(ctx, `SELECT v FROM host_state WHERE k = ?`, k).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, v)
}

func (h *StampHost) setState(ctx context.Context, k string, t time.Time) error {
	_, err := h.db.ExecContext(ctx, `INSERT INTO host_state (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, t.UTC().Format(time.RFC3339))
	return err
}

// Join pins a holder as a member by its checkpoint key id and shelf log id:
// the host takes only checkpoints of that log signed by that key (HLW §2.2).
// Joining twice is a no-op.
func (h *StampHost) Join(ctx context.Context, keyID, logID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if keyID == "" {
		return fmt.Errorf("%w: a member needs its checkpoint key id", ErrInvalid)
	}
	if err := cll.ValidateIdentifier(logID); err != nil {
		return fmt.Errorf("%w: member log id: %v", ErrInvalid, err)
	}
	var already int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_members WHERE key_id = ? AND log_id = ?`, keyID, logID).Scan(&already); err != nil || already > 0 {
		return err
	}
	var n int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_members`).Scan(&n); err != nil {
		return err
	}
	if n >= HostMaxMembers {
		return fmt.Errorf("%w: a host takes at most %d members", ErrInvalid, HostMaxMembers)
	}
	_, err := h.db.ExecContext(ctx, `INSERT OR IGNORE INTO host_members (key_id, log_id) VALUES (?, ?)`, keyID, logID)
	return err
}

// LastHead is the newest shelf checkpoint the host took for a member.
func (h *StampHost) LastHead(ctx context.Context, keyID, logID string) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastHead(ctx, keyID, logID)
}

func (h *StampHost) lastHead(ctx context.Context, keyID, logID string) ([]byte, bool, error) {
	var statement []byte
	err := h.db.QueryRowContext(ctx, `SELECT statement FROM host_heads WHERE key_id = ? AND log_id = ?`, keyID, logID).Scan(&statement)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return statement, err == nil, err
}

// Hand gives the host a member's new head: a shelf checkpoint signed by the
// key the member joined with, naming its log, that extends the last one the
// host took, shown by consistency (nil for the first). It is the host's own
// continuity check; no witness makes it for a member (HLW §2.2, §7).
func (h *StampHost) Hand(ctx context.Context, statement []byte, consistency *ConsistencyEvidence) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp, err := checkpointFromStatement(statement)
	if err != nil {
		return err
	}
	var member int
	if err := h.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM host_members WHERE key_id = ? AND log_id = ?`, cp.KeyID, cp.LogID).Scan(&member); err != nil {
		return err
	}
	if member == 0 {
		return fmt.Errorf("%w: %s under key %s has not joined this host", ErrInvalid, cp.LogID, cp.KeyID)
	}
	last, ok, err := h.lastHead(ctx, cp.KeyID, cp.LogID)
	if err != nil {
		return err
	}
	if ok {
		prev, err := checkpointFromStatement(last)
		if err != nil {
			return err
		}
		switch {
		case cp.TreeSize == prev.TreeSize && cp.Root == prev.Root:
			return nil
		case cp.TreeSize <= prev.TreeSize:
			return fmt.Errorf("%w: the head is not past the last one taken (size %d, held %d)", ErrInvalid, cp.TreeSize, prev.TreeSize)
		case consistency == nil:
			return fmt.Errorf("%w: a later head needs its consistency proof from the one taken", ErrInvalid)
		}
		if err := verifyCLLConsistency(prev, cp, *consistency); err != nil {
			return err
		}
	}
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_heads (key_id, log_id, size, statement) VALUES (?, ?, ?, ?)
ON CONFLICT (key_id, log_id) DO UPDATE SET size = excluded.size, statement = excluded.statement`, cp.KeyID, cp.LogID, cp.TreeSize, statement); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO host_hands (key_id, log_id, size, after_tick) VALUES (?, ?, ?, (SELECT COALESCE(MAX(tick), 0) FROM host_ticks))`, cp.KeyID, cp.LogID, cp.TreeSize); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// hostLeafRow is one member's leaf in a stored tick.
type hostLeafRow struct {
	KeyID     string `json:"key_id"`
	LogID     string `json:"log_id"`
	Slot      uint64 `json:"slot"`
	Salt      string `json:"salt"`
	Size      uint64 `json:"size"`
	Statement string `json:"statement"`
}

func (r hostLeafRow) leaf() ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(r.Statement)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return cadenceLeaf(r.LogID, r.Size, hex.EncodeToString(sum[:]), r.Salt)
}

// HostTickResult is what one Tick call did.
type HostTickResult struct {
	Ticked  bool
	Tick    uint64
	DueNext time.Time
}

// Tick appends a host tick when one is due, or at once with force (an
// on-demand stamp, HLW §2.3): it draws a tick salt, puts each member's head
// at its slot (the salt redrawn on a collision, so no member is left out),
// and appends the tick value to the host log. A tick with no member holding a
// head is not cut. A tick stored but not appended (a crash) is finished first.
func (h *StampHost) Tick(ctx context.Context, now time.Time, force bool) (HostTickResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.finishTick(ctx); err != nil {
		return HostTickResult{}, err
	}
	due, err := h.state(ctx, "next_tick")
	if err != nil {
		return HostTickResult{}, err
	}
	if !force && now.Before(due) {
		return HostTickResult{DueNext: due}, nil
	}
	rows, err := h.db.QueryContext(ctx, `SELECT key_id, log_id, size, statement FROM host_heads ORDER BY key_id, log_id`)
	if err != nil {
		return HostTickResult{}, err
	}
	var heads []hostLeafRow
	for rows.Next() {
		var r hostLeafRow
		var st []byte
		if err := rows.Scan(&r.KeyID, &r.LogID, &r.Size, &st); err != nil {
			return HostTickResult{}, errors.Join(err, rows.Close())
		}
		r.Statement = base64.RawURLEncoding.EncodeToString(st)
		heads = append(heads, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return HostTickResult{}, err
	}
	if len(heads) == 0 {
		return HostTickResult{DueNext: due}, nil
	}
	var tickSalt []byte
	for attempt := 0; ; attempt++ {
		if attempt == 64 {
			return HostTickResult{}, fmt.Errorf("%w: no tick salt places %d members without a collision", ErrInvalid, len(heads))
		}
		if tickSalt, err = h.random.bytes(32); err != nil {
			return HostTickResult{}, err
		}
		seen := make(map[uint64]bool, len(heads))
		clash := false
		for i := range heads {
			heads[i].Slot = hostSlot(tickSalt, heads[i].KeyID, heads[i].LogID)
			if seen[heads[i].Slot] {
				clash = true
			}
			seen[heads[i].Slot] = true
		}
		if !clash {
			break
		}
	}
	leaves := make(map[uint64][]byte, len(heads))
	for i := range heads {
		if heads[i].Salt, err = h.random.hex(32); err != nil {
			return HostTickResult{}, err
		}
		if leaves[heads[i].Slot], err = heads[i].leaf(); err != nil {
			return HostTickResult{}, err
		}
	}
	seed, err := h.random.bytes(32)
	if err != nil {
		return HostTickResult{}, err
	}
	value := hostTickValue(tickSalt, newHostTree(seed, leaves).root())
	encoded, err := json.Marshal(heads)
	if err != nil {
		return HostTickResult{}, err
	}
	var n uint64
	if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(tick), 0) FROM host_ticks`).Scan(&n); err != nil {
		return HostTickResult{}, err
	}
	n++
	next := now.UTC()
	spread, err := h.random.uniform(uint64(2*h.cfg.Jitter/time.Second) + 1)
	if err != nil {
		return HostTickResult{}, err
	}
	next = next.Add(h.cfg.Interval - h.cfg.Jitter + time.Duration(spread)*time.Second)
	// The tick and the time of the next one are stored together, before
	// anything is appended, so a crash resumes this tick and never makes
	// another at once.
	tx, err := h.db.BeginTx(ctx, nil)
	if err != nil {
		return HostTickResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_ticks (tick, at, tick_salt, seed, entry_value, entry_seq, leaves) VALUES (?, ?, ?, ?, ?, 0, ?)`,
		n, now.UTC().Format(time.RFC3339), hex.EncodeToString(tickSalt), hex.EncodeToString(seed), hex.EncodeToString(value), string(encoded)); err != nil {
		return HostTickResult{}, errors.Join(err, tx.Rollback())
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO host_state (k, v) VALUES ('next_tick', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`, next.Format(time.RFC3339)); err != nil {
		return HostTickResult{}, errors.Join(err, tx.Rollback())
	}
	if err := tx.Commit(); err != nil {
		return HostTickResult{}, err
	}
	if err := h.finishTick(ctx); err != nil {
		return HostTickResult{}, err
	}
	return HostTickResult{Ticked: true, Tick: n, DueNext: next}, nil
}

// finishTick appends a stored tick's entry to the host log when it is not
// there yet. The entry is found by its value after the previous tick's, never
// appended twice.
func (h *StampHost) finishTick(ctx context.Context) error {
	var n, seq uint64
	var at, value string
	err := h.db.QueryRowContext(ctx, `SELECT tick, at, entry_value, entry_seq FROM host_ticks ORDER BY tick DESC LIMIT 1`).Scan(&n, &at, &value, &seq)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && seq != 0) {
		return nil
	}
	if err != nil {
		return err
	}
	var prevSeq uint64
	if err := h.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(entry_seq), 0) FROM host_ticks WHERE tick < ?`, n).Scan(&prevSeq); err != nil {
		return err
	}
	held, err := h.log.Entries(ctx, prevSeq, 1)
	if err != nil {
		return err
	}
	if len(held) > 0 {
		if held[0].RecordID != value {
			return fmt.Errorf("%w: the host log holds another entry where tick %d belongs", ErrCorrupt, n)
		}
		seq = held[0].Seq
	} else {
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return err
		}
		if seq, err = h.log.Append(ctx, value, t); err != nil {
			return err
		}
	}
	_, err = h.db.ExecContext(ctx, `UPDATE host_ticks SET entry_seq = ? WHERE tick = ?`, seq, n)
	return err
}

// HostRequest is the one request to the witness a host may make now.
type HostRequest struct {
	// Statement is the host checkpoint to send and Size its MMR size.
	Statement []byte
	Size      uint64
}

// Request claims the host's request to the witness. At most one is claimed per
// interval (less the jitter): the claim, and the time of the next one, are
// stored before anything is sent, so a run that dies after sending does not
// let another send in the same interval, and a failed request waits for the
// next (HLW §2.3). With onDemand the claim ignores the schedule, as an
// on-demand stamp does. It is the newest host checkpoint when that one has no
// receipt yet (sent again, since the witness holds every later one until it
// has a receipt), else a new checkpoint over every entry since; ok is false
// when there is nothing to send or the claim is not yet due. No backlog is
// ever sent: one request carries the newest checkpoint.
func (h *StampHost) Request(ctx context.Context, now time.Time, onDemand bool) (req HostRequest, ok bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.recoverCheckpoint(ctx); err != nil {
		return HostRequest{}, false, err
	}
	next, err := h.state(ctx, "next_request")
	if err != nil {
		return HostRequest{}, false, err
	}
	if !onDemand && now.Before(next) {
		return HostRequest{}, false, nil
	}
	var size uint64
	var statement []byte
	var receipt sql.NullString
	err = h.db.QueryRowContext(ctx, `SELECT size, statement, receipt FROM host_checkpoints ORDER BY size DESC LIMIT 1`).Scan(&size, &statement, &receipt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return HostRequest{}, false, err
	}
	if errors.Is(err, sql.ErrNoRows) || receipt.Valid {
		entries, err := h.log.Size(ctx)
		if err != nil {
			return HostRequest{}, false, err
		}
		if entries == 0 || (size != 0 && mmrSize(entries) == size) {
			return HostRequest{}, false, nil
		}
		cp, err := h.log.CheckpointWhole(ctx, now.UTC())
		if err != nil {
			return HostRequest{}, false, err
		}
		size, statement = cp.TreeSize, cp.Statement
		if _, err := h.db.ExecContext(ctx, `INSERT OR IGNORE INTO host_checkpoints (size, statement) VALUES (?, ?)`, size, statement); err != nil {
			return HostRequest{}, false, err
		}
	}
	// The next claim is due when the next tick is, so a retry and a request
	// are one per host interval; with no tick scheduled, the least interval.
	later := now.UTC().Add(h.cfg.Interval - h.cfg.Jitter)
	if tick, err := h.state(ctx, "next_tick"); err != nil {
		return HostRequest{}, false, err
	} else if tick.After(later) {
		later = tick
	}
	if err := h.setState(ctx, "next_request", later); err != nil {
		return HostRequest{}, false, err
	}
	return HostRequest{Statement: statement, Size: size}, true, nil
}

// recoverCheckpoint records the log's newest checkpoint as a host checkpoint
// when a crash left it cut but not recorded: the next one names it as its
// predecessor, so it must be sent (again) before another is cut.
func (h *StampHost) recoverCheckpoint(ctx context.Context) error {
	latest, err := h.log.Latest(ctx)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = h.db.ExecContext(ctx, `INSERT OR IGNORE INTO host_checkpoints (size, statement) VALUES (?, ?)`, latest.TreeSize, latest.Statement)
	return err
}

// RecordReceipt keeps the witness's receipt over the host checkpoint of the
// given size when it verifies under the host's witness directory.
func (h *StampHost) RecordReceipt(ctx context.Context, size uint64, receipt WitnessReceipt) (WitnessCheck, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	receipt.HostChain = nil
	var statement []byte
	if err := h.db.QueryRowContext(ctx, `SELECT statement FROM host_checkpoints WHERE size = ?`, size).Scan(&statement); err != nil {
		return WitnessCheck{}, fmt.Errorf("%w: no host checkpoint of size %d", ErrNotFound, size)
	}
	check, err := checkWitnessReceipt(statement, receipt, h.cfg.Witnesses)
	if err != nil || check.State != WitnessVerified {
		return check, err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return check, err
	}
	_, err = h.db.ExecContext(ctx, `UPDATE host_checkpoints SET receipt = COALESCE(receipt, ?) WHERE size = ?`, string(encoded), size)
	return check, err
}

// HostMemberProof is what a witnessed host tick gives one member: the chain
// from its head at the tick to the host checkpoint, and the witness's receipt
// over that checkpoint. The holder links its own checkpoints to the head
// (Cadence.AdoptHostProofs).
type HostMemberProof struct {
	Tick uint64
	// Head is the member's shelf checkpoint at the tick (its statement).
	Head    []byte
	Chain   HostChain
	Receipt WitnessReceipt
}

// MemberProofs gives, for each tick after afterTick that holds a leaf of the
// member and is covered by a host checkpoint with a receipt, the member's
// proof. The host checkpoint is the oldest with a receipt that covers the
// tick's entry, which is the earliest time a witness gave.
func (h *StampHost) MemberProofs(ctx context.Context, keyID, logID string, afterTick uint64) ([]HostMemberProof, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cps, err := h.receiptedCheckpoints(ctx)
	if err != nil || len(cps) == 0 {
		return nil, err
	}
	rows, err := h.db.QueryContext(ctx, `SELECT tick, tick_salt, seed, entry_seq, leaves FROM host_ticks WHERE tick > ? AND entry_seq > 0 ORDER BY tick`, afterTick)
	if err != nil {
		return nil, err
	}
	type stored struct {
		tick, seq                uint64
		tickSalt, seed, leavesJS string
	}
	var ticks []stored
	for rows.Next() {
		var s stored
		if err := rows.Scan(&s.tick, &s.tickSalt, &s.seed, &s.seq, &s.leavesJS); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		ticks = append(ticks, s)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var out []HostMemberProof
	for _, s := range ticks {
		var cp *receiptedCheckpoint
		for i := range cps {
			if cps[i].cp.Covers(s.seq) {
				cp = &cps[i]
				break
			}
		}
		if cp == nil {
			continue
		}
		var leafRows []hostLeafRow
		if err := json.Unmarshal([]byte(s.leavesJS), &leafRows); err != nil {
			return nil, fmt.Errorf("%w: host tick %d leaves: %v", ErrCorrupt, s.tick, err)
		}
		var mine *hostLeafRow
		leaves := make(map[uint64][]byte, len(leafRows))
		for i := range leafRows {
			if leaves[leafRows[i].Slot], err = leafRows[i].leaf(); err != nil {
				return nil, err
			}
			if leafRows[i].KeyID == keyID && leafRows[i].LogID == logID {
				mine = &leafRows[i]
			}
		}
		if mine == nil {
			continue
		}
		seed, err := hex.DecodeString(s.seed)
		if err != nil {
			return nil, err
		}
		path := newHostTree(seed, leaves).path(mine.Slot)
		hexPath := make([]string, len(path))
		for i := range path {
			hexPath[i] = hex.EncodeToString(path[i])
		}
		inclusion, err := h.log.ProveInclusion(ctx, s.seq, cp.cp)
		if err != nil {
			return nil, err
		}
		head, err := base64.RawURLEncoding.DecodeString(mine.Statement)
		if err != nil {
			return nil, err
		}
		out = append(out, HostMemberProof{
			Tick: s.tick, Head: head, Receipt: cp.receipt,
			Chain: HostChain{
				Kind: HostChainKind, LogID: mine.LogID, Size: mine.Size, Salt: mine.Salt, Index: mine.Slot,
				Path: hexPath, TickSalt: s.tickSalt,
				Parent: HostChainParent{
					LogID: h.cfg.LogID, Checkpoint: HostChainCOSE{COSE: base64.RawURLEncoding.EncodeToString(cp.cp.Statement)},
					EntryIndex: s.seq - 1, InclusionProof: inclusion.Proof,
				},
			},
		})
	}
	return out, nil
}

type receiptedCheckpoint struct {
	cp      Checkpoint
	receipt WitnessReceipt
}

func (h *StampHost) receiptedCheckpoints(ctx context.Context) ([]receiptedCheckpoint, error) {
	rows, err := h.db.QueryContext(ctx, `SELECT statement, receipt FROM host_checkpoints WHERE receipt IS NOT NULL ORDER BY size`)
	if err != nil {
		return nil, err
	}
	var out []receiptedCheckpoint
	for rows.Next() {
		var st []byte
		var enc string
		if err := rows.Scan(&st, &enc); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		cp, err := checkpointFromStatement(st)
		if err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		var r WitnessReceipt
		if err := json.Unmarshal([]byte(enc), &r); err != nil {
			return nil, errors.Join(fmt.Errorf("%w: host receipt: %v", ErrCorrupt, err), rows.Close())
		}
		out = append(out, receiptedCheckpoint{cp: cp, receipt: r})
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// TickBeforeHead is the newest host tick cut before the host took a head of
// the member at least as large as size (a member's oldest unwitnessed
// checkpoint, Cadence.OldestUnwitnessed): a tick that covers that checkpoint is
// a later one, so MemberProofs is asked only after it and a poll does not
// rebuild the host's history. ok is false when the host holds no such head yet.
func (h *StampHost) TickBeforeHead(ctx context.Context, keyID, logID string, size uint64) (after uint64, ok bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	err = h.db.QueryRowContext(ctx, `SELECT after_tick FROM host_hands WHERE key_id = ? AND log_id = ? AND size >= ? ORDER BY size LIMIT 1`, keyID, logID, size).Scan(&after)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return after, err == nil, err
}

// Interval is the host's tick interval and Jitter its jitter, defaults filled.
func (h *StampHost) Interval() time.Duration { return h.cfg.Interval }
