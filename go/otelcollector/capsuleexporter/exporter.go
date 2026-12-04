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

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

// queueSize bounds the effect spans waiting to be sealed. When it is full,
// further effect spans are dropped and counted, never waited for.
const queueSize = 4096

// Counts are the exporter's running totals, logged at shutdown.
type Counts struct {
	Sealed, Observed, Invalid, Failed, Dropped int
}

type capsuleExporter struct {
	config    *Config
	logger    *zap.Logger
	sealer    *Sealer
	queueSize int

	// queueMu guards queue and closed: ConsumeTraces sends under the read
	// lock, shutdown closes the queue under the write lock.
	queueMu sync.RWMutex
	queue   chan SpanFacts
	closed  bool
	done    chan struct{}

	mu     sync.Mutex // guards out, broken and counts
	out    io.WriteCloser
	broken bool
	counts Counts
}

func newExporter(config *Config, logger *zap.Logger) *capsuleExporter {
	return &capsuleExporter{config: config, logger: logger, queueSize: queueSize}
}

// start loads the key and opens the output, so a bad config fails the
// Collector at start, not at the first span. It refuses an output file that
// others can read or write, or one that ends in a partial line (left by an
// earlier failed write), which the next record would be joined onto.
func (e *capsuleExporter) start(_ context.Context, _ component.Host) error {
	key, err := loadSigningKey(e.config.SigningKeyFile)
	if err != nil {
		return err
	}
	sealer, err := NewSealer(e.config.Operator, e.config.Developer, key, e.config.blockOptions())
	if err != nil {
		return err
	}
	file, err := openOutput(e.config.OutputPath)
	if err != nil {
		return err
	}
	e.sealer, e.out = sealer, file
	e.queue = make(chan SpanFacts, e.queueSize)
	e.done = make(chan struct{})
	go e.run()
	return nil
}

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

// shutdown seals what is queued, then logs the totals and closes the output.
func (e *capsuleExporter) shutdown(ctx context.Context) error {
	e.queueMu.Lock()
	started := e.queue != nil && !e.closed
	if started {
		e.closed = true
		close(e.queue)
	}
	e.queueMu.Unlock()
	if started {
		select {
		case <-e.done:
		case <-ctx.Done():
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logger.Info("capsule exporter totals",
		zap.Int("sealed", e.counts.Sealed), zap.Int("observed", e.counts.Observed),
		zap.Int("invalid", e.counts.Invalid), zap.Int("failed", e.counts.Failed),
		zap.Int("dropped", e.counts.Dropped))
	if e.out == nil {
		return nil
	}
	err := e.out.Close()
	e.out = nil
	return err
}

// consumeTraces classifies each span and queues the effects for sealing on
// another goroutine, so a slow disk or signer never delays the exporters
// after this one or the OTLP response. It always returns nil: the exporter
// observes the pipeline and must not cause a retry or a refusal. Logs name a
// problem's kind only, never a span name, id or attribute.
func (e *capsuleExporter) consumeTraces(_ context.Context, traces ptrace.Traces) error {
	e.queueMu.RLock()
	defer e.queueMu.RUnlock()
	resourceSpans := traces.ResourceSpans()
	for i := 0; i < resourceSpans.Len(); i++ {
		rs := resourceSpans.At(i)
		resource := Attributes(rs.Resource().Attributes())
		scopeSpans := rs.ScopeSpans()
		for j := 0; j < scopeSpans.Len(); j++ {
			spans := scopeSpans.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				facts := FactsFromSpan(spans.At(k), resource)
				if Classify(facts.Attributes) != Effect {
					e.count(func(c *Counts) { c.Observed++ })
					continue
				}
				e.enqueue(facts)
			}
		}
	}
	return nil
}

func (e *capsuleExporter) enqueue(facts SpanFacts) {
	if e.queue == nil || e.closed {
		e.count(func(c *Counts) { c.Dropped++ })
		return
	}
	select {
	case e.queue <- facts:
	default:
		e.count(func(c *Counts) { c.Dropped++ })
		e.logger.Warn("capsule queue full; effect span dropped")
	}
}

func (e *capsuleExporter) count(add func(*Counts)) {
	e.mu.Lock()
	add(&e.counts)
	e.mu.Unlock()
}

func (e *capsuleExporter) run() {
	defer close(e.done)
	for facts := range e.queue {
		e.handle(facts)
	}
}

func (e *capsuleExporter) handle(facts SpanFacts) {
	line, err := e.sealer.Seal(facts)
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case err != nil:
		var invalid *invalidSpanError
		if errors.As(err, &invalid) {
			e.counts.Invalid++
			return
		}
		e.counts.Failed++
		e.logger.Warn("capsule seal failed")
	case line == nil:
		e.counts.Observed++
	default:
		e.write(line)
	}
}

// write appends one record. After a failed write the file may end in a
// partial line, so the exporter stops writing rather than join the next
// record onto it; later effect spans count as failed, and a restart refuses
// the file (openOutput).
func (e *capsuleExporter) write(line []byte) {
	if e.broken || e.out == nil {
		e.counts.Failed++
		return
	}
	if _, err := e.out.Write(append(line, '\n')); err != nil {
		e.broken = true
		e.counts.Failed++
		e.logger.Error("capsule output write failed; no further records are written", zap.Error(err))
		return
	}
	e.counts.Sealed++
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
