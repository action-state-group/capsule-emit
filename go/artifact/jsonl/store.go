// Package jsonl implements the artifact Store on a flat JSONL file.
// Each line is the exact JSON serialization of an artifact.Record using
// encoding/json/v2; the namespace is a construction-time scope and is NOT
// persisted per line. A single file holds exactly one namespace.
//
// The format is intentionally portable: StorageChecksum agrees with a
// TypeScript reader's JSON.stringify over the same record shape because
// encoding/json/v2 encodes an empty artifacts slice as [] (not null).
//
// Suitable for a single writer. No multi-process file locking is provided.
package jsonl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/action-state-group/capsule-emit/go/artifact/internal/index"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var _ artifact.IndexStore = (*Store)(nil)

type indexEntry struct {
	offset int64
	length int
}

// Store is a file-backed artifact store. Each persisted record occupies exactly
// one UTF-8 line terminated by \n. The in-memory index maps capsule_id to
// (offset, length) in the file, built by a single scan on New.
type Store struct {
	path   string
	config artifact.Config
	mu     sync.Mutex
	index  map[string]indexEntry
	// order lists Capsule IDs by first appearance in the file, which is
	// admission order; purge rewrites lines in place and keeps it.
	order []string
	// lookup is the index extension's in-memory index. Its declaration lives
	// only in this Store: a jsonl file stores records and nothing else.
	lookup index.Memory
}

// New validates the namespace, trusted keys and options, then opens the file and builds
// the in-memory index if it already exists. The file is not created here; call
// Init to create it if absent.
func New(path string, namespace string, trusted []ed25519.PublicKey, opts ...artifact.Option) (*Store, error) {
	config, err := artifact.NewConfig(namespace, trusted, opts...)
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, config: config, index: make(map[string]indexEntry)}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, err
	}
	defer f.Close()
	if err := s.scanIndex(f); err != nil {
		return nil, err
	}
	return s, nil
}

// scanIndex reads every line from r and populates s.index.
// Lines that cannot yield a capsule_id are silently skipped in the index; Get
// will return ErrCorrupt for lines that parse enough to be indexed but whose
// full record unmarshal fails. Last-occurrence-wins for duplicate capsule_ids.
func (s *Store) scanIndex(r io.Reader) error {
	lines := newLineReader(r)
	var offset int64
	for {
		token, err := lines.next()
		if err != nil {
			return err
		}
		if token == nil {
			return nil
		}
		line, terminated := bytes.CutSuffix(token, []byte{'\n'})
		if !terminated {
			return nil // a torn last line is never indexed, as in the other languages
		}
		var peek struct {
			CapsuleID string `json:"capsule_id"`
		}
		if err := jsonv2.Unmarshal(line, &peek); err == nil && peek.CapsuleID != "" {
			// Last-occurrence-wins as a defensive tie-break only.
			if _, seen := s.index[peek.CapsuleID]; !seen {
				s.order = append(s.order, peek.CapsuleID)
			}
			s.index[peek.CapsuleID] = indexEntry{offset: offset, length: len(line)}
		}
		offset += int64(len(token))
	}
}

// lineBufferSize is the read buffer of a lineReader. Lines up to this size are
// returned without a copy.
const lineBufferSize = 64 << 10

// lineReader reads the file's lines reusing its buffers, so a scan of the whole
// file does not allocate per line.
type lineReader struct {
	br   *bufio.Reader
	long []byte // accumulates a line longer than br's buffer
}

func newLineReader(r io.Reader) *lineReader {
	return &lineReader{br: bufio.NewReaderSize(r, lineBufferSize)}
}

// next returns the next line with its '\n', an unterminated final fragment as
// it is (so callers can tell a torn last line, from a crash mid-append, from a
// complete one), or nil at the end. A line has no length limit of its own: a
// store may hold records larger than this one admits. The returned slice is
// valid only until the following call.
func (l *lineReader) next() ([]byte, error) {
	line, err := l.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		l.long = l.long[:0]
		for errors.Is(err, bufio.ErrBufferFull) {
			l.long = append(l.long, line...)
			line, err = l.br.ReadSlice('\n')
		}
		l.long = append(l.long, line...)
		line = l.long
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) == 0 {
		return nil, nil
	}
	return line, nil
}

// Namespace returns the explicit storage scope.
func (s *Store) Namespace() string { return s.config.Namespace() }

// Init creates an empty file at s.path if it does not yet exist.
// Calling Init on an existing file is a no-op.
func (s *Store) Init(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return err
	}
	return f.Close()
}

// Put persists an immutable record. Config.Prepare admits it,
// matching sqlite's PutTx semantics. Byte-identical retries are admitted. A
// conflicting record (same capsule_id, different StorageChecksum) returns
// ErrConflict. Calling Put after Purge for the same capsule_id returns ErrPurged.
func (s *Store) Put(ctx context.Context, record artifact.Record) error {
	record, err := s.config.Prepare(record)
	if err != nil {
		return err
	}
	hash, err := record.StorageChecksum()
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if entry, exists := s.index[record.CapsuleID]; exists {
		existing, err := s.readAt(entry)
		if err != nil {
			return err
		}
		if existing.CapsuleID != record.CapsuleID {
			return fmt.Errorf("%w: index points to a different capsule", artifact.ErrCorrupt)
		}
		// Reads are fail-closed: verify the stored record before admitting a
		// retry, matching Get and the TypeScript backend.
		if err := s.config.Verify(existing); err != nil {
			return err
		}
		oldHash, err := existing.StorageChecksum()
		if err != nil {
			return err
		}
		if oldHash != hash {
			return artifact.ErrConflict
		}
		// Retry admitted only when no artifact has been purged.
		for _, a := range existing.Artifacts {
			if a.State == artifact.Purged {
				return artifact.ErrPurged
			}
		}
		return nil
	}

	data, err := jsonv2.Marshal(record)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(s.path, os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	offset, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}

	// Terminate a torn last line first, so the new record starts its own line
	// instead of merging into the damaged one and vanishing on the next open.
	var line []byte
	if offset > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, offset-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			line = append(line, '\n')
			offset++
		}
	}
	// Write data + newline as a single call to avoid a partial line on error.
	line = append(append(line, data...), '\n')
	if _, err := f.Write(line); err != nil {
		return err
	}

	s.index[record.CapsuleID] = indexEntry{offset: offset, length: len(data)}
	s.order = append(s.order, record.CapsuleID)
	return s.lookup.Add(record.CapsuleID, record.Capsule, record.Class)
}

// InitIndex creates the file as Init does, then declares paths for this Store
// and indexes the records in the file, in file order.
func (s *Store) InitIndex(ctx context.Context, paths []string) error {
	if err := s.Init(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.lookup
	fresh, err := s.lookup.Declare(paths)
	if err != nil || !fresh {
		return err
	}
	return s.indexAll(previous)
}

// Reindex replaces the declared paths and rebuilds the index from the file.
func (s *Store) Reindex(ctx context.Context, paths []string) error {
	normalized, err := index.NormalizePaths(paths)
	if err != nil {
		return err
	}
	if err := s.Init(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.lookup
	s.lookup.Reset(normalized)
	return s.indexAll(previous)
}

// indexAll adds every readable record to a freshly declared index. A line that
// no longer decodes as a record is left out; Get reports it as corrupt. On any
// other error it restores previous, so a retry starts over instead of finding
// the declaration in place over a partial index.
func (s *Store) indexAll(previous index.Memory) error {
	for _, id := range s.order {
		record, err := s.readAt(s.index[id])
		if errors.Is(err, artifact.ErrCorrupt) || (err == nil && record.CapsuleID != id) {
			continue
		}
		if err == nil {
			err = s.lookup.Add(id, record.Capsule, record.Class)
		}
		if err != nil && !errors.Is(err, artifact.ErrCorrupt) {
			s.lookup = previous
			return err
		}
	}
	return nil
}

// Find returns one page of IDs matching q in admission order.
func (s *Store) Find(_ context.Context, q artifact.Query) (artifact.Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookup.Find(q)
}

// Get loads a record by capsule ID, verifying the signer against trusted keys.
// Returns ErrInvalid for a malformed id, ErrNotFound if absent, ErrCorrupt if
// the stored line cannot be parsed, and ErrUntrustedSigner if the signer is
// not in the trusted set (fail-closed).
func (s *Store) Get(ctx context.Context, id string) (artifact.Record, error) {
	if !idPattern.MatchString(id) {
		return artifact.Record{}, artifact.ErrInvalid
	}
	s.mu.Lock()
	entry, exists := s.index[id]
	if !exists {
		s.mu.Unlock()
		return artifact.Record{}, artifact.ErrNotFound
	}
	// Hold the lock across the read so a concurrent Purge cannot rename the file
	// and invalidate entry's offset between the index lookup and the read.
	record, err := s.readAt(entry)
	s.mu.Unlock()
	if err != nil {
		return artifact.Record{}, err
	}
	if record.CapsuleID != id {
		return artifact.Record{}, fmt.Errorf("%w: index points to a different capsule", artifact.ErrCorrupt)
	}
	if err := s.config.Verify(record); err != nil {
		return artifact.Record{}, err
	}
	return record, nil
}

// readAt reads and unmarshals the record line described by entry.
// Returns ErrCorrupt if the bytes cannot be read or parsed as an artifact.Record.
func (s *Store) readAt(entry indexEntry) (artifact.Record, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return artifact.Record{}, err
	}
	defer f.Close()
	buf := make([]byte, entry.length)
	if _, err := f.ReadAt(buf, entry.offset); err != nil {
		return artifact.Record{}, fmt.Errorf("%w: read failed: %v", artifact.ErrCorrupt, err)
	}
	var record artifact.Record
	if err := jsonv2.Unmarshal(buf, &record); err != nil {
		return artifact.Record{}, fmt.Errorf("%w: parse failed: %v", artifact.ErrCorrupt, err)
	}
	// A missing or null member decodes to a nil slice, "" and [] do not: an
	// entry or an unsigned capsule must not read from a line that lacks them.
	if record.Capsule == nil || record.ProducerEnvelope == nil || record.Artifacts == nil {
		return artifact.Record{}, fmt.Errorf("%w: malformed record", artifact.ErrCorrupt)
	}
	return record, nil
}

// Purge erases business originals for all Present artifacts in the named record,
// replacing each with a tombstone (Content dropped, State set to Purged,
// ContentSHA256 preserved). Already-purged and never-retained artifacts are
// unchanged. Purge is idempotent. The StorageChecksum is invariant across purge
// because StorageChecksum normalizes Purged back to Present and drops Content.
//
// The whole file is rewritten to a temp file, then renamed over the original.
func (s *Store) Purge(ctx context.Context, id string) error {
	if !idPattern.MatchString(id) {
		return artifact.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.index[id]
	if !exists {
		return artifact.ErrNotFound
	}
	target, err := s.readAt(entry)
	if err != nil {
		return err
	}
	if target.CapsuleID != id {
		return fmt.Errorf("%w: index points to a different capsule", artifact.ErrCorrupt)
	}
	purged := target
	purged.Artifacts = append([]artifact.Artifact(nil), target.Artifacts...)
	for i := range purged.Artifacts {
		if purged.Artifacts[i].State == artifact.Present {
			purged.Artifacts[i].Content = nil
			purged.Artifacts[i].State = artifact.Purged
		}
	}
	return s.rewrite(id, purged)
}

// rewrite copies every line of the file to a temp file, replacing the line for
// targetID with the marshaled replacement, then renames the temp file over the
// original and rebuilds the in-memory index.
func (s *Store) rewrite(targetID string, replacement artifact.Record) (err error) {
	src, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer src.Close()

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".jsonl-rewrite-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()

	// A single cleanup closes the temp file and removes it unless the rewrite
	// commits via a successful rename, in place of a manual close on every
	// error return. A second close after the commit path is a harmless no-op.
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	// Preserve the source file's permission bits; os.CreateTemp makes 0600,
	// which would otherwise narrow an initialized 0644 store on first purge.
	// A stat/chmod failure aborts rather than silently narrowing the store.
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if err = tmp.Chmod(info.Mode().Perm()); err != nil {
		return err
	}

	lines := newLineReader(src)
	w := bufio.NewWriter(tmp)
	newIndex := make(map[string]indexEntry, len(s.index))
	var offset int64
	found := false

	for {
		token, readErr := lines.next()
		if readErr != nil {
			return readErr
		}
		if token == nil {
			break
		}
		line, terminated := bytes.CutSuffix(token, []byte{'\n'})
		if !terminated {
			// Keep a torn last line byte for byte, still unindexed.
			if _, err = w.Write(line); err != nil {
				return err
			}
			break
		}
		var peek struct {
			CapsuleID string `json:"capsule_id"`
		}
		_ = jsonv2.Unmarshal(line, &peek)

		// Every other line is written back verbatim.
		outLine := line
		if peek.CapsuleID == targetID {
			found = true
			if outLine, err = jsonv2.Marshal(replacement); err != nil {
				return err
			}
		}

		if _, err = w.Write(outLine); err != nil {
			return err
		}
		if err = w.WriteByte('\n'); err != nil {
			return err
		}
		if peek.CapsuleID != "" {
			newIndex[peek.CapsuleID] = indexEntry{offset: offset, length: len(outLine)}
		}
		offset += int64(len(outLine)) + 1
	}
	if !found {
		return fmt.Errorf("%w: target line vanished during rewrite", artifact.ErrCorrupt)
	}
	if err = w.Flush(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, s.path); err != nil {
		return err
	}
	s.index = newIndex
	committed = true
	return nil
}
