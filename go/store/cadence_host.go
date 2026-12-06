// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"context"
	"encoding/base64"
	"fmt"
)

// A holder that joined a host (evidencebook#1085, HLW) does not send its
// shelf checkpoints to a witness. HandToHost gives the host the newest one,
// and AdoptHostProofs links the shelf's own checkpoints to the host
// checkpoints the witness has since registered.

// HandToHost gives host the shelf's newest finished checkpoint, with the
// consistency proof from the last one the host took for this shelf (the
// holder's own log makes it; the host checks it, HLW §2.2). It does nothing
// when the shelf has no checkpoint or the host already has the newest. The
// holder must have joined the host (StampHost.Join) under the shelf's key id
// and cadence log id (HostIdentity).
func (c *Cadence) HandToHost(ctx context.Context, h *StampHost) error {
	c.shelf.mu.Lock()
	defer c.shelf.mu.Unlock()
	if c.shelf.released {
		return ErrReleased
	}
	last, ok, err := c.lastLocked(ctx)
	if err != nil || !ok {
		return err
	}
	// The newest tick that holds a checkpoint: a stamp stored but not finished
	// has none yet.
	for last.CheckpointSize == 0 {
		if last.N == 1 {
			return nil
		}
		if last, err = c.tickLocked(ctx, last.N-1); err != nil {
			return err
		}
	}
	newest, err := checkpointFromStatement(last.Checkpoint)
	if err != nil {
		return err
	}
	held, ok, err := h.LastHead(ctx, newest.KeyID, newest.LogID)
	if err != nil {
		return err
	}
	var proof *ConsistencyEvidence
	if ok {
		prev, err := checkpointFromStatement(held)
		if err != nil {
			return err
		}
		if prev.TreeSize >= newest.TreeSize {
			return nil
		}
		evidence, err := c.log.ProveConsistency(ctx, prev, newest)
		if err != nil {
			return err
		}
		proof = &evidence
	}
	return h.Hand(ctx, last.Checkpoint, proof)
}

// HostIdentity is the member id this shelf joins a host under: the key id of
// its checkpoints and the id of its cadence log. It needs one finished
// checkpoint; ErrNotFound before that.
func (c *Cadence) HostIdentity(ctx context.Context) (keyID, logID string, err error) {
	c.shelf.mu.Lock()
	defer c.shelf.mu.Unlock()
	if c.shelf.released {
		return "", "", ErrReleased
	}
	last, ok, err := c.lastLocked(ctx)
	if err != nil {
		return "", "", err
	}
	for ok && last.CheckpointSize == 0 && last.N > 1 {
		if last, err = c.tickLocked(ctx, last.N-1); err != nil {
			return "", "", err
		}
	}
	if !ok || last.CheckpointSize == 0 {
		return "", "", fmt.Errorf("%w: no finished checkpoint yet", ErrNotFound)
	}
	cp, err := checkpointFromStatement(last.Checkpoint)
	if err != nil {
		return "", "", err
	}
	return cp.KeyID, cp.LogID, nil
}

// AdoptHostProofs witnesses the shelf's finished, not yet witnessed ticks
// through the host's proofs (StampHost.MemberProofs): a tick whose checkpoint
// is the proof's head, or a prefix of it, takes the receipt with a host chain,
// with the head and its consistency proof when the head is later. The receipt
// is checked as any other (Witnessed), so a proof that does not verify leaves
// the tick unwitnessed. It reports the ticks it witnessed.
func (c *Cadence) AdoptHostProofs(ctx context.Context, proofs []HostMemberProof) ([]uint64, error) {
	c.shelf.mu.Lock()
	rows, err := c.shelf.db.QueryContext(ctx, `SELECT tick FROM cadence_ticks WHERE witnessed = 0 AND checkpoint_size > 0 ORDER BY tick`)
	if err != nil {
		c.shelf.mu.Unlock()
		return nil, err
	}
	var open []uint64
	for rows.Next() {
		var n uint64
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			c.shelf.mu.Unlock()
			return nil, err
		}
		open = append(open, n)
	}
	err = rows.Err()
	rows.Close()
	c.shelf.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var done []uint64
	for _, n := range open {
		receipt, ok, err := c.hostReceiptFor(ctx, n, proofs)
		if err != nil {
			return done, err
		}
		if !ok {
			continue
		}
		check, err := c.Witnessed(ctx, n, receipt)
		if err != nil {
			return done, err
		}
		if check.State == WitnessVerified {
			done = append(done, n)
		}
	}
	return done, nil
}

// hostReceiptFor builds, for tick n, the receipt through the earliest proof
// whose head the tick's checkpoint is or precedes.
func (c *Cadence) hostReceiptFor(ctx context.Context, n uint64, proofs []HostMemberProof) (WitnessReceipt, bool, error) {
	c.shelf.mu.Lock()
	defer c.shelf.mu.Unlock()
	if c.shelf.released {
		return WitnessReceipt{}, false, ErrReleased
	}
	tick, err := c.tickLocked(ctx, n)
	if err != nil {
		return WitnessReceipt{}, false, err
	}
	covered, err := checkpointFromStatement(tick.Checkpoint)
	if err != nil {
		return WitnessReceipt{}, false, err
	}
	for _, p := range proofs {
		head, err := checkpointFromStatement(p.Head)
		if err != nil || head.LogID != covered.LogID || head.KeyID != covered.KeyID || head.TreeSize < covered.TreeSize {
			continue
		}
		chain := p.Chain
		if head.TreeSize > covered.TreeSize {
			proof, err := c.log.ProveConsistency(ctx, covered, head)
			if err != nil {
				// Not an extension of this checkpoint (or not held): another proof may be.
				continue
			}
			chain.Head = &HostChainHead{Checkpoint: HostChainCOSE{COSE: base64.RawURLEncoding.EncodeToString(p.Head)}, ConsistencyProof: proof.Proof}
		} else if head.Root != covered.Root {
			continue
		}
		receipt := p.Receipt
		receipt.HostChain = &chain
		return receipt, true, nil
	}
	return WitnessReceipt{}, false, nil
}

// OldestUnwitnessed is the MMR size of the oldest finished checkpoint of the
// shelf that no witness has registered, false when there is none.
func (c *Cadence) OldestUnwitnessed(ctx context.Context) (size uint64, ok bool, err error) {
	c.shelf.mu.Lock()
	defer c.shelf.mu.Unlock()
	if c.shelf.released {
		return 0, false, ErrReleased
	}
	var n uint64
	if err := c.shelf.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(tick), 0) FROM cadence_ticks WHERE witnessed = 0 AND checkpoint_size > 0`).Scan(&n); err != nil || n == 0 {
		return 0, false, err
	}
	tick, err := c.tickLocked(ctx, n)
	return tick.CheckpointSize, err == nil, err
}
