// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

// Counts are the exporter's running totals, logged at shutdown.
type Counts struct {
	Sealed, Observed, Invalid, Failed int
}

type capsuleExporter struct {
	config *Config
	logger *zap.Logger
	sealer *Sealer

	mu     sync.Mutex
	file   *os.File
	broken bool
	counts Counts
}

func newExporter(config *Config, logger *zap.Logger) *capsuleExporter {
	return &capsuleExporter{config: config, logger: logger}
}

// start loads the key and opens the output, so a bad config fails the
// Collector at start, not at the first span.
func (e *capsuleExporter) start(_ context.Context, _ component.Host) error {
	key, err := loadSigningKey(e.config.SigningKeyFile)
	if err != nil {
		return err
	}
	sealer, err := NewSealer(e.config.Operator, e.config.Developer, key, e.config.blockOptions())
	if err != nil {
		return err
	}
	file, err := os.OpenFile(e.config.OutputPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open output_path: %w", err)
	}
	e.sealer, e.file = sealer, file
	return nil
}

func (e *capsuleExporter) shutdown(context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logger.Info("capsule exporter totals",
		zap.Int("sealed", e.counts.Sealed), zap.Int("observed", e.counts.Observed),
		zap.Int("invalid", e.counts.Invalid), zap.Int("failed", e.counts.Failed))
	if e.file == nil {
		return nil
	}
	err := e.file.Close()
	e.file = nil
	return err
}

// consumeTraces seals each effect span and always returns nil: the
// exporter observes the pipeline and must not cause a retry or a refusal.
// Logs name a failure's kind only, never a span name, id or attribute.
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
// record onto it; later effect spans count as failed.
func (e *capsuleExporter) write(line []byte) {
	if e.broken || e.file == nil {
		e.counts.Failed++
		return
	}
	if _, err := e.file.Write(append(line, '\n')); err != nil {
		e.broken = true
		e.counts.Failed++
		e.logger.Error("capsule output write failed; no further records are written", zap.Error(err))
		return
	}
	e.counts.Sealed++
}

// FactsFromSpan reads the facts the block and classifier need from one span
// and its resource's converted attributes.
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
