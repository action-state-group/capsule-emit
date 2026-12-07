// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

// The queue between the pipeline and the writer holds signed records, never
// raw spans. It is bounded by count and by bytes; a record that does not fit
// is dropped and counted, never waited for.
const (
	queueEntries = 4096
	queueBytes   = 64 << 20
)

// Counts are the exporter's running totals, exported as internal telemetry
// (metrics.go) and logged at shutdown.
type Counts struct {
	Sealed, Observed, Invalid, Failed, Dropped int64
}

type counters struct {
	sealed, observed, invalid, failed, dropped atomic.Int64
}

type capsuleExporter struct {
	config   *Config
	logger   *zap.Logger
	sealer   *Sealer
	entries  int
	maxBytes int64
	openSink func(path string) (io.WriteCloser, error)

	// queueMu guards queue and closed, and is held only to admit one record
	// (a non-blocking send) or to close the queue: never across conversion,
	// signing, I/O or logging.
	queueMu sync.RWMutex
	queue   chan []byte
	closed  bool
	queued  atomic.Int64 // bytes in the queue
	// done is closed when the writer has closed the output. writeErr and
	// closeErr, set before, are its first write error and the close's result.
	// The writer never logs: only shutdown does, after done.
	done     chan struct{}
	writeErr error
	closeErr error

	counts counters
}

func newExporter(config *Config, logger *zap.Logger) *capsuleExporter {
	return &capsuleExporter{
		config: config, logger: logger, entries: queueEntries, maxBytes: queueBytes,
		openSink: func(path string) (io.WriteCloser, error) { return openOutput(path) },
	}
}

// Counts returns a snapshot of the totals.
func (e *capsuleExporter) Counts() Counts {
	return Counts{
		Sealed: e.counts.sealed.Load(), Observed: e.counts.observed.Load(),
		Invalid: e.counts.invalid.Load(), Failed: e.counts.failed.Load(),
		Dropped: e.counts.dropped.Load(),
	}
}

// start loads the key and opens the output, so a bad config fails the
// Collector at start, not at the first span. The writer goroutine then owns
// the output alone: it writes every record and closes the file.
func (e *capsuleExporter) start(_ context.Context, _ component.Host) error {
	key, err := loadSigningKey(e.config.SigningKeyFile)
	if err != nil {
		return err
	}
	sealer, err := NewSealer(e.config.Operator, e.config.Developer, key, e.config.blockOptions())
	if err != nil {
		return err
	}
	sink, err := e.openSink(e.config.OutputPath)
	if err != nil {
		return err
	}
	e.sealer = sealer
	e.queue = make(chan []byte, e.entries)
	e.done = make(chan struct{})
	go e.run(sink)
	return nil
}

// openOutput opens the output for appending. It refuses a file that group or
// others can access, or one that ends in a partial line (left by an earlier
// failed write), which the next record would be joined onto.
func openOutput(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open output_path: %w", err)
	}
	fail := func(format string, args ...any) (*os.File, error) {
		_ = file.Close() // the open already failed the start; this error adds nothing
		return nil, fmt.Errorf(format, args...)
	}
	info, err := file.Stat()
	if err != nil {
		return fail("output_path: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fail("output_path %s is accessible to group or others (mode %v); allow only the Collector's user (chmod 600)", path, info.Mode().Perm())
	}
	if info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := file.ReadAt(last, info.Size()-1); err != nil {
			return fail("output_path: %w", err)
		}
		if last[0] != '\n' {
			return fail("output_path %s ends in a partial line from an earlier failed write; move it aside and start a new file", path)
		}
	}
	return file, nil
}

// shutdown stops intake and waits, until ctx ends, for the writer to write
// what is queued and close the output, then logs the totals and returns the
// close error. If ctx ends first it returns at once without logging; the
// writer finishes on its own.
func (e *capsuleExporter) shutdown(ctx context.Context) error {
	e.queueMu.Lock()
	started := e.queue != nil && !e.closed
	if started {
		e.closed = true
		close(e.queue)
	}
	e.queueMu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if e.writeErr != nil {
		e.logger.Error("capsule output write failed; no record was written after it", zap.Error(e.writeErr))
	}
	c := e.Counts()
	e.logger.Info("capsule exporter totals",
		zap.Int64("sealed", c.Sealed), zap.Int64("observed", c.Observed),
		zap.Int64("invalid", c.Invalid), zap.Int64("failed", c.Failed),
		zap.Int64("dropped", c.Dropped))
	return e.closeErr
}

// consumeTraces classifies each span and seals each effect, then queues the
// signed record for the writer, so a slow disk never delays the exporters
// after this one or the OTLP response. It always returns nil: the exporter
// observes the pipeline and must not cause a retry or a refusal. Logs name a
// problem's kind only, never a span name, id or attribute.
func (e *capsuleExporter) consumeTraces(_ context.Context, traces ptrace.Traces) error {
	resourceSpans := traces.ResourceSpans()
	for i := 0; i < resourceSpans.Len(); i++ {
		rs := resourceSpans.At(i)
		resource := Attributes(rs.Resource().Attributes())
		scopeSpans := rs.ScopeSpans()
		for j := 0; j < scopeSpans.Len(); j++ {
			spans := scopeSpans.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				e.handle(FactsFromSpan(spans.At(k), resource))
			}
		}
	}
	return nil
}

// handle runs on the request path: it only computes, counts and admits, and
// never logs or waits. Problems surface in the totals.
func (e *capsuleExporter) handle(facts SpanFacts) {
	if Classify(facts.Attributes) != Effect {
		e.counts.observed.Add(1)
		return
	}
	if e.sealer == nil { // not started
		e.counts.dropped.Add(1)
		return
	}
	line, err := e.sealer.Seal(facts)
	if err != nil {
		var invalid *invalidSpanError
		if errors.As(err, &invalid) {
			e.counts.invalid.Add(1)
		} else {
			e.counts.failed.Add(1)
		}
		return
	}
	if !e.admit(append(line, '\n')) {
		e.counts.dropped.Add(1)
	}
}

// admit queues one record if it fits the entry and byte budgets.
func (e *capsuleExporter) admit(line []byte) bool {
	size := int64(len(line))
	if e.queued.Add(size) > e.maxBytes {
		e.queued.Add(-size)
		return false
	}
	e.queueMu.RLock()
	defer e.queueMu.RUnlock()
	if e.closed {
		e.queued.Add(-size)
		return false
	}
	select {
	case e.queue <- line:
		return true
	default:
		e.queued.Add(-size)
		return false
	}
}

// run is the writer: the only goroutine that touches the output. After a
// failed write the file may end in a partial line, so it stops writing rather
// than join the next record onto it; later records count as failed, and a
// restart refuses the file (openOutput).
func (e *capsuleExporter) run(sink io.WriteCloser) {
	defer close(e.done)
	broken := false
	for line := range e.queue {
		e.queued.Add(-int64(len(line)))
		if broken {
			e.counts.failed.Add(1)
			continue
		}
		if _, err := sink.Write(line); err != nil {
			broken = true
			e.writeErr = err
			e.counts.failed.Add(1)
			continue
		}
		e.counts.sealed.Add(1)
	}
	if err := sink.Close(); err != nil {
		e.closeErr = fmt.Errorf("close output_path: %w", err)
	}
}

// FactsFromSpan reads the facts the block and classifier need from one span
// and its resource's converted attributes. The result holds no reference to
// the pdata, so it stays valid after ConsumeTraces returns.
func FactsFromSpan(span ptrace.Span, resource map[string]any) SpanFacts {
	facts := SpanFacts{
		Name:        span.Name(),
		Attributes:  Attributes(span.Attributes()),
		Resource:    resource,
		TraceID:     span.TraceID().String(),
		SpanID:      span.SpanID().String(),
		Flags:       span.Flags(),
		TraceState:  span.TraceState().AsRaw(),
		StatusError: span.Status().Code() == ptrace.StatusCodeError,
	}
	if parent := span.ParentSpanID(); !parent.IsEmpty() {
		facts.ParentSpanID = parent.String()
	}
	return facts
}

func loadSigningKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing_key_file: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("signing_key_file: expected a PEM PKCS #8 PRIVATE KEY")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing_key_file: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing_key_file: not an Ed25519 key")
	}
	return key, nil
}
