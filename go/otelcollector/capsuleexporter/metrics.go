// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"context"
	"fmt"
	"sync/atomic"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const scopeName = "github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter"

// registerMetrics exports the exporter's totals as the Collector's internal
// telemetry. Each counter reads its total when the meter provider collects, so
// neither the request path nor the writer does more work, and every series
// exists at zero from the start.
//
// The callbacks stay registered after shutdown, so that the provider's final
// collection still reads what the shutdown drain counted.
func registerMetrics(provider metric.MeterProvider, id component.ID, counts *counters) error {
	meter := provider.Meter(scopeName)
	attrs := metric.WithAttributes(attribute.String("exporter", id.String()))
	totals := []struct {
		name, description string
		total             *atomic.Int64
	}{
		{"otelcol_exporter_capsule_sealed_spans", "Effect spans sealed and written.", &counts.sealed},
		{"otelcol_exporter_capsule_observed_spans", "Spans classified as observations, which are not sealed.", &counts.observed},
		{"otelcol_exporter_capsule_invalid_spans", "Effect spans not sealed for a malformed or all-zero id.", &counts.invalid},
		{"otelcol_exporter_capsule_failed_spans", "Effect spans that failed to seal or to be written.", &counts.failed},
		{"otelcol_exporter_capsule_dropped_spans", "Effect spans dropped because the writer's queue could not take them.", &counts.dropped},
	}
	instruments := make([]metric.Observable, len(totals))
	counters := make([]metric.Int64ObservableCounter, len(totals))
	for i, m := range totals {
		counter, err := meter.Int64ObservableCounter(m.name, metric.WithDescription(m.description), metric.WithUnit("{spans}"))
		if err != nil {
			return fmt.Errorf("register %s: %w", m.name, err)
		}
		counters[i], instruments[i] = counter, counter
	}
	// Not WithInt64Callback: a second exporter instance gets the first's
	// instruments back, and their creation callbacks would be ignored.
	if _, err := meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		for i, m := range totals {
			o.ObserveInt64(counters[i], m.total.Load(), attrs)
		}
		return nil
	}, instruments...); err != nil {
		return fmt.Errorf("register the exporter's metrics: %w", err)
	}
	return nil
}
