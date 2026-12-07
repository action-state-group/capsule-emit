// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
)

func telemetrySettings(tel *componenttest.Telemetry, name string) exporter.Settings {
	typ := component.MustNewType(TypeName)
	settings := exportertest.NewNopSettings(typ)
	settings.ID = component.NewIDWithName(typ, name)
	settings.TelemetrySettings = tel.NewTelemetrySettings()
	return settings
}

func newTelemetry(t *testing.T) *componenttest.Telemetry {
	t.Helper()
	tel := componenttest.NewTelemetry()
	t.Cleanup(func() { assert.NoError(t, tel.Shutdown(context.Background())) })
	return tel
}

// exported reads the five metrics of one exporter instance, as a Counts.
func exported(t require.TestingT, tel *componenttest.Telemetry, id string) Counts {
	var c Counts
	for name, field := range map[string]*int64{
		"otelcol_exporter_capsule_sealed_spans":   &c.Sealed,
		"otelcol_exporter_capsule_observed_spans": &c.Observed,
		"otelcol_exporter_capsule_invalid_spans":  &c.Invalid,
		"otelcol_exporter_capsule_failed_spans":   &c.Failed,
		"otelcol_exporter_capsule_dropped_spans":  &c.Dropped,
	} {
		m, err := tel.GetMetric(name)
		require.NoError(t, err)
		require.Equal(t, "{spans}", m.Unit, name)
		sum, ok := m.Data.(metricdata.Sum[int64])
		require.True(t, ok, name)
		require.True(t, sum.IsMonotonic, name)
		found := false
		for _, point := range sum.DataPoints {
			if v, _ := point.Attributes.Value(attribute.Key("exporter")); v.AsString() == id {
				*field, found = point.Value, true
			}
		}
		require.True(t, found, "%s has no point for exporter %s", name, id)
	}
	return c
}

// waitFor waits for the writer to have counted want, while the exporter runs.
func waitFor(t *testing.T, tel *componenttest.Telemetry, id string, want Counts) {
	t.Helper()
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, want, exported(c, tel, id))
	}, 10*time.Second, 10*time.Millisecond)
}

func TestMetricsThroughTheFactory(t *testing.T) {
	tel := newTelemetry(t)
	cfg, _ := testConfig(t)
	exp, err := NewFactory().CreateTraces(context.Background(), telemetrySettings(tel, "a"), cfg)
	require.NoError(t, err)
	other, _ := testConfig(t)
	idle, err := NewFactory().CreateTraces(context.Background(), telemetrySettings(tel, "b"), other)
	require.NoError(t, err)
	assert.Equal(t, Counts{}, exported(t, tel, "capsule/a"), "every series exists at zero before any span")

	require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, idle.Start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.ConsumeTraces(context.Background(), fixtureTraces(t)))
	observed, sealable, invalid := fixtureCounts(t)
	require.Positive(t, observed)
	require.Positive(t, sealable)
	require.Positive(t, invalid)
	want := Counts{Sealed: sealable, Observed: observed, Invalid: invalid}
	waitFor(t, tel, "capsule/a", want)
	assert.Equal(t, Counts{}, exported(t, tel, "capsule/b"), "instances are counted apart")

	require.NoError(t, exp.Shutdown(context.Background()))
	require.NoError(t, idle.Shutdown(context.Background()))
	assert.Equal(t, want, exported(t, tel, "capsule/a"), "the totals are still read after shutdown")
}

func TestMetricsCountAFailedWrite(t *testing.T) {
	tel := newTelemetry(t)
	cfg, _ := testConfig(t)
	inner := newExporter(cfg, zap.NewNop())
	withSink(inner, &failingWriter{})
	exp, err := newTraces(context.Background(), telemetrySettings(tel, "a"), cfg, inner)
	require.NoError(t, err)
	require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.ConsumeTraces(context.Background(), fixtureTraces(t)))
	observed, sealable, invalid := fixtureCounts(t)
	waitFor(t, tel, "capsule/a", Counts{Observed: observed, Invalid: invalid, Failed: sealable})
	require.NoError(t, exp.Shutdown(context.Background()))
}

// A Seal error that is not the span's fault counts as failed: the zero signing
// identity makes the library's own signing step refuse.
func TestMetricsCountAFailedSeal(t *testing.T) {
	tel := newTelemetry(t)
	cfg, _ := testConfig(t)
	inner := newExporter(cfg, zap.NewNop())
	exp, err := newTraces(context.Background(), telemetrySettings(tel, "a"), cfg, inner)
	require.NoError(t, err)
	traces := fixtureTraces(t)
	observed, sealable, invalid := fixtureCounts(t)
	require.Positive(t, sealable)
	require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))
	inner.sealer.identity = emit.SigningIdentity{}
	require.NoError(t, exp.ConsumeTraces(context.Background(), traces))
	require.NoError(t, exp.Shutdown(context.Background()))
	want := Counts{Observed: observed, Invalid: invalid, Failed: sealable}
	assert.Equal(t, want, exported(t, tel, "capsule/a"))
	assert.Equal(t, want, inner.Counts())
	written, err := os.ReadFile(cfg.OutputPath)
	require.NoError(t, err)
	assert.Empty(t, written)
}

func TestMetricsCountDrops(t *testing.T) {
	tel := newTelemetry(t)
	cfg, _ := testConfig(t)
	inner := newExporter(cfg, zap.NewNop())
	inner.maxBytes = 1
	exp, err := newTraces(context.Background(), telemetrySettings(tel, "a"), cfg, inner)
	require.NoError(t, err)
	require.NoError(t, exp.Start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, exp.ConsumeTraces(context.Background(), fixtureTraces(t)))
	observed, sealable, invalid := fixtureCounts(t)
	assert.Equal(t, Counts{Observed: observed, Invalid: invalid, Dropped: sealable}, exported(t, tel, "capsule/a"))
	require.NoError(t, exp.Shutdown(context.Background()))
}

type refusingProvider struct{ noop.MeterProvider }

func (refusingProvider) Meter(string, ...metric.MeterOption) metric.Meter { return refusingMeter{} }

type refusingMeter struct{ noop.Meter }

func (refusingMeter) Int64ObservableCounter(string, ...metric.Int64ObservableCounterOption) (metric.Int64ObservableCounter, error) {
	return nil, errors.New("refused")
}

func TestMetricsRegistrationErrorFailsCreation(t *testing.T) {
	cfg, _ := testConfig(t)
	settings := exportertest.NewNopSettings(component.MustNewType(TypeName))
	settings.MeterProvider = refusingProvider{}
	_, err := NewFactory().CreateTraces(context.Background(), settings, cfg)
	require.ErrorContains(t, err, "register otelcol_exporter_capsule_sealed_spans: refused")
}

type refusingCallbacks struct{ noop.MeterProvider }

func (refusingCallbacks) Meter(string, ...metric.MeterOption) metric.Meter { return refusingRegister{} }

type refusingRegister struct{ noop.Meter }

func (refusingRegister) RegisterCallback(metric.Callback, ...metric.Observable) (metric.Registration, error) {
	return nil, errors.New("no callbacks")
}

func TestMetricsCallbackErrorFailsCreation(t *testing.T) {
	cfg, _ := testConfig(t)
	settings := exportertest.NewNopSettings(component.MustNewType(TypeName))
	settings.MeterProvider = refusingCallbacks{}
	_, err := NewFactory().CreateTraces(context.Background(), settings, cfg)
	require.ErrorContains(t, err, "register the exporter's metrics: no callbacks")
}
