// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baseFacts() SpanFacts {
	return SpanFacts{
		Name: "op", TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7",
		Attributes: map[string]any{}, Resource: map[string]any{},
	}
}

func TestBuildBlockRejectsBadIDs(t *testing.T) {
	for name, mutate := range map[string]func(*SpanFacts){
		"zero trace":  func(f *SpanFacts) { f.TraceID = "00000000000000000000000000000000" },
		"short trace": func(f *SpanFacts) { f.TraceID = "abc" },
		"zero span":   func(f *SpanFacts) { f.SpanID = "0000000000000000" },
		"non-hex":     func(f *SpanFacts) { f.SpanID = "zz00000000000000" },
	} {
		facts := baseFacts()
		mutate(&facts)
		_, err := BuildBlock(facts, BlockOptions{})
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), facts.TraceID, "errors must not carry ids")
	}
}

func TestBuildBlockParentAndFlags(t *testing.T) {
	facts := baseFacts()
	facts.ParentSpanID = "zz"
	facts.Flags = 0x300
	block, err := BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.NotContains(t, block, "parent_span_id", "a malformed parent means a root span")
	assert.NotContains(t, block, "trace_flags", "low 8 bits zero")
	assert.NotContains(t, block, "span_name", "span name only with the opt-in")
	assert.NotContains(t, block, "semconv", "semconv only when something besides source")
	assert.NotContains(t, block, "resource")
	assert.Equal(t, Digest("4bf92f3577b34da6a3ce929d0e0e4736"), block["trace_id"])
}

func TestBuildBlockNonFiniteFloatsOmitted(t *testing.T) {
	facts := baseFacts()
	facts.Attributes = map[string]any{
		"gen_ai.request.temperature":  math.NaN(),
		"gen_ai.request.top_p":        math.Inf(1),
		"gen_ai.request.top_k":        []any{0.5, math.Inf(-1)},
		"gen_ai.request.seed":         int64(-9007199254740992),
		"gen_ai.request.max_tokens":   int64(9007199254740991),
		"gen_ai.request.choice.count": -0.0,
	}
	block, err := BuildBlock(facts, BlockOptions{SemconvSource: "x@1"})
	require.NoError(t, err)
	semconv := block["semconv"].(map[string]any)
	assert.Equal(t, map[string]any{"source": "x@1", "gen_ai.request.max_tokens": int64(9007199254740991), "gen_ai.request.choice.count": "0"}, semconv)
}

func TestBuildBlockDigestOnlyStringsOnly(t *testing.T) {
	facts := baseFacts()
	facts.Attributes = map[string]any{"gen_ai.response.id": "r", "gen_ai.request.previous_response.id": true}
	block, err := BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"source": DefaultSemconvSource, "gen_ai.response.id": Digest("r")}, block["semconv"])
}
