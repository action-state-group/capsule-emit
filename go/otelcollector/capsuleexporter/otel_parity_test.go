// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap"
)

// The collector decodes the exporter's config with unused keys refused, so a
// semconv_source override (capsule-emit#577) fails at configuration time.
func TestConfigRefusesSemconvSource(t *testing.T) {
	base := map[string]any{
		"operator": "acme", "developer": "agent@v1",
		"signing_key_file": "key.pem", "output_path": "records.jsonl",
	}
	cfg := NewFactory().CreateDefaultConfig()
	require.NoError(t, confmap.NewFromStringMap(base).Unmarshal(cfg))
	for _, value := range []string{"", "x@1", DefaultSemconvSource} {
		withOverride := map[string]any{"semconv_source": value}
		for key, v := range base {
			withOverride[key] = v
		}
		err := confmap.NewFromStringMap(withOverride).Unmarshal(NewFactory().CreateDefaultConfig())
		assert.ErrorContains(t, err, "semconv_source", value)
	}
}

func TestSemconvSourceIsTheTableSource(t *testing.T) {
	facts := baseFacts()
	facts.Attributes = map[string]any{"gen_ai.provider.name": "local"}
	block, err := BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gen_ai.provider.name": "local", "source": DefaultSemconvSource}, block["semconv"])

	facts.Attributes = map[string]any{"some.unlisted": "x"}
	block, err = BuildBlock(facts, BlockOptions{})
	require.NoError(t, err)
	assert.NotContains(t, block, "semconv")

	// Even a table that admitted an attribute named "source" could not
	// replace it.
	table := map[string]Tier{"source": ClearSafe, "gen_ai.provider.name": ClearSafe}
	facts.Attributes = map[string]any{"source": "x@1", "gen_ai.provider.name": "local"}
	block, err = BuildBlock(facts, BlockOptions{semconvTable: table})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gen_ai.provider.name": "local", "source": DefaultSemconvSource}, block["semconv"])
}

// tracestate_digest covers the value as received, whitespace included
// (capsule-emit#576).
func TestTraceStateDigestIsOverTheRawValue(t *testing.T) {
	for _, raw := range []string{"a=1,b=2", "a=1 , b=2"} {
		facts := baseFacts()
		facts.TraceState = raw
		block, err := BuildBlock(facts, BlockOptions{})
		require.NoError(t, err)
		assert.Equal(t, Digest(raw), block["tracestate_digest"], raw)
	}
	assert.NotEqual(t, Digest("a=1,b=2"), Digest("a=1 , b=2"))
}

// The "clear" vectors, through the running exporter to its sealed records:
// every record's block equals the reference, and the empty-name span
// carries no span_name.
func TestExporterClearConfigMatchesTheVectors(t *testing.T) {
	cfg, _ := testConfig(t)
	cfg.ClearTraceContext = true
	cfg.AdmitConditional = []string{"gen_ai.workflow.name"}
	runExporter(t, cfg, fixtureTraces(t))

	var clear vectorConfig
	for _, config := range computeVectors(t).Configs {
		if config.Name == "clear" {
			clear = config
		}
	}
	require.Equal(t, "clear", clear.Name)
	want := map[[2]string]vectorSpan{}
	for _, span := range clear.Spans {
		if span.Classification == string(Effect) {
			want[[2]string{span.TraceID, span.SpanID}] = span
		}
	}

	emptyName := 0
	lines := readLines(t, cfg.OutputPath)
	require.Len(t, lines, len(want))
	for _, line := range lines {
		var record struct {
			ModelAttestation struct {
				ComputeAttestation map[string]any `json:"compute_attestation"`
			} `json:"model_attestation"`
		}
		require.NoError(t, json.Unmarshal(line, &record))
		block, _ := record.ModelAttestation.ComputeAttestation[BlockKey].(map[string]any)
		require.NotNil(t, block)
		key := [2]string{block["trace_id"].(string), block["span_id"].(string)}
		span, ok := want[key]
		require.True(t, ok, "sealed a span the vectors do not, or twice: %v", key)
		delete(want, key)
		assert.Equal(t, span.Block, block, span.Name)
		if span.Name == "" {
			emptyName++
			assert.NotContains(t, block, "span_name")
		}
	}
	assert.Empty(t, want, "effect spans the exporter did not seal")
	assert.Equal(t, 1, emptyName, "the vectors hold one empty-name effect span")
}
