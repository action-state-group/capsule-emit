// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
)

func writeKey(t *testing.T, dir string) (string, ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	path := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path, public
}

func testConfig(t *testing.T) (*Config, ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	key, public := writeKey(t, dir)
	return &Config{Operator: "acme", Developer: "agent@v1", SigningKeyFile: key, OutputPath: filepath.Join(dir, "records.jsonl")}, public
}

func fixtureTraces(t *testing.T) ptrace.Traces {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorsDir, "fixture.json"))
	require.NoError(t, err)
	traces, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces(data)
	require.NoError(t, err)
	return traces
}

func runExporter(t *testing.T, cfg *Config, batches ...ptrace.Traces) {
	t.Helper()
	factory := NewFactory()
	exp, err := factory.CreateTraces(context.Background(), exportertest.NewNopSettings(component.MustNewType(TypeName)), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))
	var wg sync.WaitGroup
	for _, batch := range batches {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, exp.ConsumeTraces(context.Background(), batch))
		}()
	}
	wg.Wait()
	require.NoError(t, exp.Shutdown(context.Background()))
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

func TestConfigValidate(t *testing.T) {
	cfg := &Config{}
	err := cfg.Validate()
	for _, field := range []string{"operator", "developer", "signing_key_file", "output_path"} {
		assert.ErrorContains(t, err, field+" is required")
	}
	cfg, _ = testConfig(t)
	assert.NoError(t, cfg.Validate())
	cfg.AdmitConditional = []string{"gen_ai.workflow.name", "gen_ai.tool.name"}
	assert.ErrorContains(t, cfg.Validate(), `"gen_ai.tool.name" is not a clear-safe-conditional row`)
}

func TestExporterSealsEffectSpansConcurrently(t *testing.T) {
	cfg, public := testConfig(t)
	runExporter(t, cfg, fixtureTraces(t), fixtureTraces(t), fixtureTraces(t))
	lines := readLines(t, cfg.OutputPath)
	vectors := computeVectors(t)
	effects := 0
	for _, span := range vectors.Configs[0].Spans {
		if span.Classification == string(Effect) {
			effects++
		}
	}
	require.Len(t, lines, 3*effects)
	for _, line := range lines {
		_, err := VerifyRecord(line, public)
		require.NoError(t, err)
	}
}

func TestExporterStartFailsOnBadConfig(t *testing.T) {
	cfg, _ := testConfig(t)
	cfg.SigningKeyFile = filepath.Join(t.TempDir(), "missing.pem")
	exp, err := NewFactory().CreateTraces(context.Background(), exportertest.NewNopSettings(component.MustNewType(TypeName)), cfg)
	require.NoError(t, err)
	require.ErrorContains(t, exp.Start(context.Background(), componenttest.NewNopHost()), "signing_key_file")

	cfg, _ = testConfig(t)
	require.NoError(t, os.WriteFile(cfg.SigningKeyFile, []byte("not pem"), 0o600))
	_, err = loadSigningKey(cfg.SigningKeyFile)
	require.ErrorContains(t, err, "PEM PKCS #8")

	cfg, _ = testConfig(t)
	cfg.OutputPath = filepath.Join(t.TempDir(), "no-such-dir", "out.jsonl")
	exp, err = NewFactory().CreateTraces(context.Background(), exportertest.NewNopSettings(component.MustNewType(TypeName)), cfg)
	require.NoError(t, err)
	require.ErrorContains(t, exp.Start(context.Background(), componenttest.NewNopHost()), "output_path")
}

func TestExporterNeverFailsThePipelineAndStopsAfterWriteError(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.file.Close()) // every later write fails
	require.NoError(t, exp.consumeTraces(context.Background(), fixtureTraces(t)))
	assert.True(t, exp.broken)
	assert.Zero(t, exp.counts.Sealed)
	assert.Equal(t, 9, exp.counts.Failed)
	assert.Equal(t, 1, exp.counts.Invalid)
	assert.Equal(t, 11, exp.counts.Observed)
	exp.file = nil
	require.NoError(t, exp.shutdown(context.Background()))
}

func TestExporterDoesNotMutateSpans(t *testing.T) {
	cfg, _ := testConfig(t)
	traces := fixtureTraces(t)
	before, err := (&ptrace.JSONMarshaler{}).MarshalTraces(traces)
	require.NoError(t, err)
	runExporter(t, cfg, traces)
	after, err := (&ptrace.JSONMarshaler{}).MarshalTraces(traces)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

// sentinels are every attribute value in the fixture that carries the
// marker: values of never-enters, unlisted and nested attributes.
func sentinels(t *testing.T) []string {
	t.Helper()
	var out []string
	var walk func(pcommon.Value)
	walk = func(v pcommon.Value) {
		switch v.Type() {
		case pcommon.ValueTypeStr:
			if strings.Contains(v.Str(), "SENTINEL") {
				out = append(out, v.Str())
			}
		case pcommon.ValueTypeSlice:
			for i := 0; i < v.Slice().Len(); i++ {
				walk(v.Slice().At(i))
			}
		case pcommon.ValueTypeMap:
			v.Map().Range(func(_ string, item pcommon.Value) bool { walk(item); return true })
		}
	}
	collect := func(m pcommon.Map) { m.Range(func(_ string, v pcommon.Value) bool { walk(v); return true }) }
	traces := fixtureTraces(t)
	for i := 0; i < traces.ResourceSpans().Len(); i++ {
		rs := traces.ResourceSpans().At(i)
		collect(rs.Resource().Attributes())
		for j := 0; j < rs.ScopeSpans().Len(); j++ {
			for k := 0; k < rs.ScopeSpans().At(j).Spans().Len(); k++ {
				collect(rs.ScopeSpans().At(j).Spans().At(k).Attributes())
			}
		}
	}
	require.GreaterOrEqual(t, len(out), 20)
	return out
}

// leaks reports each sentinel found in records, in clear or as its SHA-256.
func leaks(records []byte, sentinels []string) []string {
	var found []string
	for _, s := range sentinels {
		if bytes.Contains(records, []byte(s)) {
			found = append(found, "clear: "+s)
		}
		if bytes.Contains(records, []byte(Digest(s))) {
			found = append(found, "digest: "+s)
		}
	}
	return found
}

func TestLeakNeverEntersAppearsInNoRecord(t *testing.T) {
	marks := sentinels(t)
	for _, clear := range []bool{false, true} {
		cfg, _ := testConfig(t)
		cfg.ClearTraceContext = clear
		cfg.AdmitConditional = []string{"gen_ai.workflow.name", "gen_ai.tool.call.id", "gen_ai.data_source.id", "gen_ai.memory.store.id", "gen_ai.prompt.name", "gen_ai.prompt.version"}
		runExporter(t, cfg, fixtureTraces(t))
		data, err := os.ReadFile(cfg.OutputPath)
		require.NoError(t, err)
		require.NotEmpty(t, data)
		assert.Empty(t, leaks(data, marks), "clear_trace_context=%v", clear)
	}
}

// TestLeakMutantsAreCaught plants a never-enters row in a copy of the
// allow-list, once clear and once digest-only, and shows the leak check
// catches each: the check is not vacuous.
func TestLeakMutantsAreCaught(t *testing.T) {
	marks := sentinels(t)
	facts := loadFixtureSpans(t)
	for _, tier := range []Tier{ClearSafe, DigestOnly} {
		table := make(map[string]Tier, len(SemconvAttributes)+1)
		for k, v := range SemconvAttributes {
			table[k] = v
		}
		table["gen_ai.tool.call.arguments"] = tier
		require.True(t, IsNeverEnters("gen_ai.tool.call.arguments"))
		sealer, _ := newTestSealer(t, BlockOptions{semconvTable: table})
		var records []byte
		for _, f := range facts {
			line, err := sealer.Seal(f)
			if err == nil && line != nil {
				records = append(records, line...)
			}
		}
		assert.NotEmpty(t, leaks(records, marks), "mutant tier %s not caught", tier)
	}
}
