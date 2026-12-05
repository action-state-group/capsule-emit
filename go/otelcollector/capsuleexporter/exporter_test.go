// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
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

// fixtureCounts are the shared fixture's observations, its sealable effects
// and its effects with an invalid block, so the lifecycle tests below keep
// their meaning when the shared vectors gain spans.
func fixtureCounts(t *testing.T) (observed, sealable, invalid int64) {
	t.Helper()
	for _, facts := range loadFixtureSpans(t) {
		if Classify(facts.Attributes) == Observation {
			observed++
			continue
		}
		if _, err := BuildBlock(facts, BlockOptions{}); err != nil {
			invalid++
		} else {
			sealable++
		}
	}
	return observed, sealable, invalid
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

type failingWriter struct{ closed atomic.Bool }

func (w *failingWriter) Write([]byte) (int, error) { return 3, errors.New("disk full") }
func (w *failingWriter) Close() error              { w.closed.Store(true); return nil }

// withSink makes the exporter write to sink instead of opening output_path.
func withSink(exp *capsuleExporter, sink io.WriteCloser) {
	exp.openSink = func(string) (io.WriteCloser, error) { return sink, nil }
}

func TestExporterNeverFailsThePipelineAndStopsAfterWriteError(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	writer := &failingWriter{}
	withSink(exp, writer)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.consumeTraces(context.Background(), fixtureTraces(t)))
	require.NoError(t, exp.shutdown(context.Background()))
	assert.True(t, writer.closed.Load())
	observed, sealable, invalid := fixtureCounts(t)
	assert.Equal(t, Counts{Observed: observed, Invalid: invalid, Failed: sealable}, exp.Counts())
}

// blockingWriter stands for a stalled disk: every write waits for release.
type blockingWriter struct {
	release chan struct{}
	writes  chan struct{}
	closed  atomic.Bool
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.writes <- struct{}{}
	<-w.release
	return len(p), nil
}
func (w *blockingWriter) Close() error { w.closed.Store(true); return nil }

func consumeWithin(t *testing.T, exp *capsuleExporter, traces ptrace.Traces) {
	t.Helper()
	consumed := make(chan error, 1)
	go func() { consumed <- exp.consumeTraces(context.Background(), traces) }()
	select {
	case err := <-consumed:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("ConsumeTraces waited on a stalled sink")
	}
}

func TestExporterStalledSinkNeverBlocksThePipeline(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	exp.entries = 2
	writer := &blockingWriter{release: make(chan struct{}), writes: make(chan struct{}, 100)}
	withSink(exp, writer)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))

	// First batch: once the writer is stuck in its first write, the queue
	// holds at most two records.
	consumeWithin(t, exp, fixtureTraces(t))
	<-writer.writes
	// Second batch, observations and effects, while the write is stalled.
	consumeWithin(t, exp, fixtureTraces(t))
	c := exp.Counts()
	observed, sealable, invalid := fixtureCounts(t)
	assert.Equal(t, 2*observed, c.Observed, "observations are counted while the sink is stalled")
	assert.Equal(t, 2*invalid, c.Invalid)
	assert.Equal(t, 2*sealable-3, c.Dropped, "one in the write, two queued, the rest dropped")

	// Shutdown returns at its deadline while the write is still stalled.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- exp.shutdown(ctx) }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waited past its deadline")
	}
	assert.False(t, writer.closed.Load())

	// Released, the writer finishes the queue and closes the sink itself.
	close(writer.release)
	<-exp.done
	assert.True(t, writer.closed.Load())
	assert.Equal(t, int64(3), exp.Counts().Sealed)
}

// stalledLog stands for a log destination that never accepts a write; entered
// reports each write that has started.
type stalledLog struct {
	release chan struct{}
	entered chan struct{}
}

func (l stalledLog) Write(p []byte) (int, error) {
	l.entered <- struct{}{}
	<-l.release
	return len(p), nil
}

func stalledLogger() (*zap.Logger, stalledLog) {
	logs := stalledLog{release: make(chan struct{}), entered: make(chan struct{}, 100)}
	core := zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(logs), zap.DebugLevel)
	return zap.New(core), logs
}

// With the log stalled, intake never waits, a failed write is still
// counted, and the writer still finishes and closes the output: it never
// logs, so its completion cannot hang on the log.
func TestExporterStalledLogNeverBlocksThePipelineOrTheWriter(t *testing.T) {
	cfg, _ := testConfig(t)
	logger, logs := stalledLogger()
	exp := newExporter(cfg, logger)
	exp.entries = 1
	writer := &blockingWriter{release: make(chan struct{}), writes: make(chan struct{}, 100)}
	withSink(exp, writer)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	consumeWithin(t, exp, fixtureTraces(t)) // fills the queue and drops
	consumeWithin(t, exp, fixtureTraces(t))
	assert.Positive(t, exp.Counts().Dropped)

	// Shutdown with no deadline, as on SIGTERM: the writer drains, closes the
	// output and finishes without logging; shutdown's own totals line is the
	// first log write.
	stopped := make(chan error, 1)
	go func() { stopped <- exp.shutdown(context.Background()) }()
	close(writer.release)
	select {
	case <-logs.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the writer did not finish")
	}
	assert.True(t, writer.closed.Load())
	close(logs.release)
	require.NoError(t, <-stopped)
}

func TestExporterShutdownReturnsAtDeadlineWhileWriteStalls(t *testing.T) {
	cfg, _ := testConfig(t)
	logger, logs := stalledLogger()
	exp := newExporter(cfg, logger)
	writer := &blockingWriter{release: make(chan struct{}), writes: make(chan struct{}, 100)}
	withSink(exp, writer)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	consumeWithin(t, exp, fixtureTraces(t))
	<-writer.writes
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- exp.shutdown(ctx) }()
	select {
	case err := <-stopped:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown waited past its deadline")
	}
	assert.Empty(t, logs.entered, "shutdown logs nothing at its deadline")
	close(writer.release)
	<-exp.done
	close(logs.release)
}

type closeFailingWriter struct{}

func (closeFailingWriter) Write(p []byte) (int, error) { return len(p), nil }
func (closeFailingWriter) Close() error                { return errors.New("close failed") }

func TestExporterShutdownReturnsCloseError(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	withSink(exp, closeFailingWriter{})
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.consumeTraces(context.Background(), fixtureTraces(t)))
	require.ErrorContains(t, exp.shutdown(context.Background()), "close failed")
	_, sealable, _ := fixtureCounts(t)
	assert.Equal(t, sealable, exp.Counts().Sealed)
}

func TestExporterQueueByteBudget(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	exp.maxBytes = 1
	writer := &blockingWriter{release: make(chan struct{}), writes: make(chan struct{}, 100)}
	withSink(exp, writer)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	consumeWithin(t, exp, fixtureTraces(t))
	_, sealable, _ := fixtureCounts(t)
	assert.Equal(t, sealable, exp.Counts().Dropped, "no record fits a 1-byte budget")
	assert.Equal(t, int64(0), exp.queued.Load())
	close(writer.release)
	require.NoError(t, exp.shutdown(context.Background()))
	assert.Equal(t, int64(0), exp.Counts().Sealed)
}

func TestExporterRefusesUnsafeOutputFile(t *testing.T) {
	cfg, _ := testConfig(t)
	require.NoError(t, os.WriteFile(cfg.OutputPath, []byte("{}\n{\"partial"), 0o600))
	_, err := openOutput(cfg.OutputPath)
	require.ErrorContains(t, err, "partial line")

	require.NoError(t, os.WriteFile(cfg.OutputPath, []byte("{}\n"), 0o600))
	file, err := openOutput(cfg.OutputPath)
	require.NoError(t, err, "a complete file is appended to")
	require.NoError(t, file.Close())

	require.NoError(t, os.Chmod(cfg.OutputPath, 0o644))
	_, err = openOutput(cfg.OutputPath)
	require.ErrorContains(t, err, "accessible to group or others")

	empty := filepath.Join(t.TempDir(), "new.jsonl")
	file, err = openOutput(empty)
	require.NoError(t, err)
	info, err := file.Stat()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.NoError(t, file.Close())
}

func TestExporterShutdownWithoutStart(t *testing.T) {
	cfg, _ := testConfig(t)
	exp := newExporter(cfg, zap.NewNop())
	require.NoError(t, exp.consumeTraces(context.Background(), fixtureTraces(t)))
	require.NoError(t, exp.shutdown(context.Background()))
	observed, sealable, invalid := fixtureCounts(t)
	assert.Equal(t, Counts{Observed: observed, Dropped: sealable + invalid}, exp.Counts())
}

func TestFactsFromSpanStatus(t *testing.T) {
	for code, isError := range map[ptrace.StatusCode]bool{
		ptrace.StatusCodeUnset: false, ptrace.StatusCodeOk: false, ptrace.StatusCodeError: true,
	} {
		span := ptrace.NewSpan()
		span.Status().SetCode(code)
		assert.Equal(t, isError, FactsFromSpan(span, nil).StatusError, code.String())
	}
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
		table := make(map[string]Tier, len(semconvAttributes)+1)
		for k, v := range semconvAttributes {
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
