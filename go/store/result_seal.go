// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
)

// SealResultOnce seals result, an Evidence Result v0 document the caller has
// already checked, as SealResult does with Book.Append, at most once: when
// the book already holds an evidence_result record about subject whose
// statement is result's canonical form and whose links include every one of
// links, that record is returned and nothing is appended.
//
// The look-up and the seal run under the book's own report lock, so calls
// that may seal the same Result concurrently seal it once, and the look-up
// reads the committed log, with any record left pending by an earlier failed
// append committed first, never an index that may lag it. As SealResult, a
// failure after the record was committed returns it with the error, and so
// does a look-up whose commit of a pending record failed only to index it.
// The returned record is the caller's own copy.
func (b *Book) SealResultOnce(ctx context.Context, result json.RawMessage, subject string, links []Link) (Record, error) {
	canonical, err := canonicalStatement(result)
	if err != nil {
		return Record{}, err
	}
	b.reportMu.Lock()
	defer b.reportMu.Unlock()
	var indexErr error
	reuse := func() (Record, bool, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.released {
			return Record{}, false, ErrReleased
		}
		if err := b.flushPendingLocked(ctx); err != nil {
			if b.pending != nil {
				return Record{}, false, err
			}
			// Committed, but not indexed: the log holds it, so look on.
			indexErr = err
		}
		for _, record := range b.logLocked() {
			if record.Header.RecordType != RecordTypeEvidenceResult || record.Header.SubjectRef != subject || !hasLinks(record.Header.Links, links) {
				continue
			}
			if existing, err := canonicalStatement(record.Header.Statement); err == nil && bytes.Equal(existing, canonical) {
				return record.detached(), true, nil
			}
		}
		if indexErr != nil {
			return Record{}, false, indexErr
		}
		return Record{}, false, nil
	}
	sealed, _, _, err := b.SealResult(ctx, canonical, subject, links, reuse, func(entry Entry) (Record, error) { return b.Append(ctx, entry) })
	if err == nil && indexErr != nil {
		err = indexErr
	}
	return sealed, err
}

// hasLinks reports whether have holds every link of want.
func hasLinks(have, want []Link) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// SealResult seals statement, an Evidence Result v0 document the caller has
// already checked, as one RecordTypeEvidenceResult record about subject
// (the one contract the Result reports), with links, and makes sure a
// checkpoint covers it so a bundle can be built on it at once.
//
// reuse reports a record an earlier run sealed for the same Result; when it
// finds one, nothing is appended. add appends the entry: Book.Append for a
// book that seals its own records, or AppendCapsule for a caller that seals
// Capsules itself. A checkpoint is cut whenever none covers the record yet:
// on the first seal, and on a repeat whose earlier run sealed the record but
// failed before its checkpoint. checkpoint is that checkpoint's size, or 0
// when none was cut.
//
// A failure after add committed the record (an index or automatic
// checkpoint failure) returns the record with the error, so the caller never
// loses its id. Errors from reuse and add are returned as they are.
//
// It is not atomic: reuse, add and the checkpoint run one after another, so
// callers that may seal the same Result concurrently must serialize.
func (b *Book) SealResult(ctx context.Context, statement json.RawMessage, subject string, links []Link, reuse func() (Record, bool, error), add func(Entry) (Record, error)) (sealed Record, already bool, checkpoint uint64, err error) {
	if sealed, already, err = reuse(); err != nil {
		return Record{}, false, 0, err
	}
	if !already {
		if sealed, err = add(Entry{
			RecordType: RecordTypeEvidenceResult, EpistemicType: DerivedMetric,
			SubjectRef: subject, Links: links, Statement: statement,
		}); err != nil {
			if sealed.RecordID != "" {
				return sealed, false, 0, err
			}
			return Record{}, false, 0, err
		}
	}
	covered, err := b.CheckpointCovers(ctx, sealed.Seq)
	if err != nil {
		return sealed, already, 0, err
	}
	if !covered {
		cp, err := b.Checkpoint(ctx)
		if err != nil {
			return sealed, already, 0, err
		}
		checkpoint = cp.Entries
	}
	return sealed, already, checkpoint, nil
}

// CheckpointCovers reports whether the book's latest checkpoint covers seq.
func (b *Book) CheckpointCovers(ctx context.Context, seq uint64) (bool, error) {
	checkpoints, err := b.Checkpoints(ctx)
	if err != nil || len(checkpoints) == 0 {
		return false, err
	}
	return checkpoints[len(checkpoints)-1].Covers(seq), nil
}
