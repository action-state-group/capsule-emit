// SPDX-License-Identifier: Apache-2.0

// Package capsuleexporter is an OpenTelemetry Collector exporter that seals
// one signed Agent Action Capsule per effect span. It is the reference for
// span classification, the default-deny allow-list and the
// `org.agentactioncapsule.otel` block; the Python CapsuleOTelSpanExporter and
// seal_otlp_file are ports that pass the shared vectors in test-vectors/otel.
//
// It only observes: as an exporter it cannot change the spans other
// components see, and it never returns an error to the pipeline, so a failed
// seal never causes a retry or a refusal upstream.
package capsuleexporter

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
)

// TypeName is the exporter's type in a Collector config.
const TypeName = "capsule"

// NewFactory returns the `capsule` exporter factory.
func NewFactory() exporter.Factory {
	return exporter.NewFactory(
		component.MustNewType(TypeName),
		func() component.Config { return &Config{} },
		exporter.WithTraces(createTraces, component.StabilityLevelDevelopment),
	)
}

func createTraces(ctx context.Context, settings exporter.Settings, cfg component.Config) (exporter.Traces, error) {
	return newTraces(ctx, settings, cfg, newExporter(cfg.(*Config), settings.Logger))
}

// newTraces wires exp into the Collector: its lifecycle, and its totals as
// internal telemetry.
func newTraces(ctx context.Context, settings exporter.Settings, cfg component.Config, exp *capsuleExporter) (exporter.Traces, error) {
	traces, err := exporterhelper.NewTraces(ctx, settings, cfg, exp.consumeTraces,
		exporterhelper.WithStart(exp.start),
		exporterhelper.WithShutdown(exp.shutdown),
		exporterhelper.WithCapabilities(consumer.Capabilities{MutatesData: false}),
	)
	if err != nil {
		return nil, err
	}
	// Last, so that a failed creation leaves no series behind.
	if err := registerMetrics(settings.MeterProvider, settings.ID, &exp.counts); err != nil {
		return nil, err
	}
	return traces, nil
}
