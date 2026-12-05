// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	emit "github.com/action-state-group/capsule-emit/go"
)

// BlockKey is the compute_attestation member that holds the block, the same
// path the Python producer uses (python/capsule_emit/otel/block.py).
const BlockKey = "org.agentactioncapsule.otel"

var (
	traceIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	spanIDPattern  = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// SpanFacts is what the block and the classifier read from one span.
// Attribute values are already converted by AttributeValue: string, bool,
// int64, float64 or []any of those.
type SpanFacts struct {
	Name         string
	Attributes   map[string]any
	Resource     map[string]any
	TraceID      string
	SpanID       string
	ParentSpanID string
	// Flags is the OTLP span flags field; only its low 8 bits (the W3C trace
	// flags) are read.
	Flags uint32
	// TraceState is the W3C tracestate value exactly as the span carries it;
	// tracestate_digest is SHA-256 over these bytes, never a re-serialization.
	TraceState  string
	StatusError bool
}

// BlockOptions are the deployment's opt-ins.
type BlockOptions struct {
	// ClearTraceContext carries trace, span and parent ids and the span name
	// in clear. Off by default: the draft admits them clear only after a
	// privacy assessment this package cannot make.
	ClearTraceContext bool
	// AdmitConditional names the ClearSafeConditional rows the deployment
	// has checked and admits.
	AdmitConditional map[string]bool
	// semconvTable replaces SemconvAttributes; only the leak mutant tests set it.
	semconvTable map[string]Tier
}

// Digest is SHA-256 over the UTF-8 bytes of value, lowercase hex. The block
// digests a value as the span carried it, not as canonical JSON.
func Digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// BuildBlock returns the `org.agentactioncapsule.otel` block for one span.
// It fails only when the trace or span id is malformed or all zeros (W3C
// Trace Context: invalid), and then the span is not sealed. A malformed or
// all-zero parent id is treated as a root span.
func BuildBlock(facts SpanFacts, options BlockOptions) (map[string]any, error) {
	traceID, err := validID(facts.TraceID, traceIDPattern)
	if err != nil {
		return nil, fmt.Errorf("trace id: %w", err)
	}
	spanID, err := validID(facts.SpanID, spanIDPattern)
	if err != nil {
		return nil, fmt.Errorf("span id: %w", err)
	}
	block := map[string]any{
		"trace_id": maybeDigest(traceID, options.ClearTraceContext),
		"span_id":  maybeDigest(spanID, options.ClearTraceContext),
	}
	if parent, err := validID(facts.ParentSpanID, spanIDPattern); err == nil {
		block["parent_span_id"] = maybeDigest(parent, options.ClearTraceContext)
	}
	if flags := facts.Flags & 0xFF; flags != 0 {
		block["trace_flags"] = fmt.Sprintf("%02x", flags)
	}
	if facts.TraceState != "" {
		// The draft never admits tracestate in clear: vendor entries may
		// carry identifiers. No opt-in changes this.
		block["tracestate_digest"] = Digest(facts.TraceState)
	}
	if facts.Name != "" && options.ClearTraceContext {
		block["span_name"] = facts.Name
	}
	resource := map[string]any{}
	for key, value := range facts.Resource {
		if ResourceAttributes[key] != ClearSafe {
			continue
		}
		if clear, ok := clearValue(value); ok {
			resource[key] = clear
		}
	}
	if len(resource) > 0 {
		block["resource"] = resource
	}
	table := options.semconvTable
	if table == nil {
		table = SemconvAttributes
	}
	semconv := map[string]any{}
	for key, value := range facts.Attributes {
		switch table[key] {
		case ClearSafe:
		case ClearSafeConditional:
			if !options.AdmitConditional[key] {
				continue
			}
		case DigestOnly:
			if text, ok := value.(string); ok {
				semconv[key] = Digest(text)
			}
			continue
		default:
			continue
		}
		if clear, ok := clearValue(value); ok {
			semconv[key] = clear
		}
	}
	if len(semconv) > 0 {
		// source names the table that classified the span: the one
		// allow-list, transcribed against DefaultSemconvSource. It is set
		// last so no attribute can replace it.
		semconv["source"] = DefaultSemconvSource
		block["semconv"] = semconv
	}
	return block, nil
}

func maybeDigest(id string, clear bool) string {
	if clear {
		return id
	}
	return Digest(id)
}

func validID(value string, pattern *regexp.Regexp) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if !pattern.MatchString(normalized) {
		return "", fmt.Errorf("not lowercase hex of the W3C length")
	}
	if strings.Trim(normalized, "0") == "" {
		return "", fmt.Errorf("all zeros, which W3C Trace Context defines as invalid")
	}
	return normalized, nil
}

// clearValue is the value a clear-safe attribute carries in the block. A
// Capsule holds no floats, so a float becomes its RFC 8785 decimal string
// (emit.CanonicalizeForDigest, the Go twin of Python's float_to_str), also
// inside an array. NaN, an infinity or an integer outside +/-(2^53-1) has no
// representation: the whole attribute is omitted and the span still seals.
func clearValue(value any) (any, bool) {
	canonical, err := emit.CanonicalizeForDigest(value)
	if err != nil {
		return nil, false
	}
	return canonical, true
}
