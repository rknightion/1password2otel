package telemetry

import (
	"context"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/rknightion/1password2otel/internal/telemetry/semconv"
)

func TestMetricsResourceOmitsServiceVersionAndPublishesBuildInfo(t *testing.T) {
	// Verify MetricsResourceAttributes strips service.version even if present in OTEL_RESOURCE_ATTRIBUTES.
	resAttrs := MetricsResourceAttributes("deployment.environment.name=production,service.version=9.9.9,host.name=test-host")
	for _, kv := range resAttrs {
		if string(kv.Key) == "service.version" {
			t.Fatalf("MetricsResourceAttributes unexpectedly kept service.version=%q", kv.Value.AsString())
		}
	}

	// Verify observingMetricExporter strips service.version even when sdkmetric merges resource.Environment().
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=production,service.version=9.9.9,host.name=test-host")

	reader := sdkmetric.NewManualReader()
	m, err := New(context.Background(), Config{
		Region: "eu",
		Build:  BuildMetadata{Version: "v0.1.0", Commit: "abc1234"},
		Reader: reader,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = m.Shutdown(context.Background()) }()

	// Before any poll succeeds, the collector last success and checkpoint.timestamp must be omitted.
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	stripped := stripResourceAttr(rm.Resource, "service.version")
	for _, kv := range stripped.Attributes() {
		if string(kv.Key) == "service.version" {
			t.Fatalf("stripResourceAttr failed to remove service.version=%q", kv.Value.AsString())
		}
	}

	names := make(map[string]bool)
	for _, sm := range rm.ScopeMetrics {
		for _, metric := range sm.Metrics {
			names[metric.Name] = true
		}
	}
	if !names[semconv.BuildInfoName] {
		t.Fatalf("missing %s", semconv.BuildInfoName)
	}
	if !names[semconv.ProcessStartTimeName] {
		t.Fatalf("missing %s", semconv.ProcessStartTimeName)
	}
	if names[semconv.IoM7kniExporterCollectorLastSuccessTimestampName] {
		t.Fatalf("%s must be omitted until first successful poll", semconv.IoM7kniExporterCollectorLastSuccessTimestampName)
	}
	if names[semconv.CheckpointTimestampName] {
		t.Fatalf("%s must be omitted until first event observed", semconv.CheckpointTimestampName)
	}

	// After recording a successful poll and lag observation, gauges and exact histogram buckets appear.
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	m.SetLastSuccess(CollectorAuditEvents, now)
	m.SetCheckpointTimestamp(now.Add(-10 * time.Second))
	m.SetStreamCaughtUp(true)
	m.SetRateLimitRemaining("audit_events", 590)
	m.RecordEventLags(context.Background(), now, now.Add(-10*time.Second), now.Add(-15*time.Second), true, true)

	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect after poll: %v", err)
	}

	foundLag := false
	for _, sm := range rm.ScopeMetrics {
		for _, metric := range sm.Metrics {
			names[metric.Name] = true
			if metric.Name == semconv.EventIngestLagName {
				hist, ok := metric.Data.(metricdata.Histogram[float64])
				if !ok || len(hist.DataPoints) == 0 {
					t.Fatalf("unexpected histogram data for %s", metric.Name)
				}
				found300 := false
				for _, b := range hist.DataPoints[0].Bounds {
					if b == 300 {
						found300 = true
					}
				}
				if !found300 {
					t.Fatalf("ingest lag bounds %v missing exact 300s alert bucket", hist.DataPoints[0].Bounds)
				}
				foundLag = true
			}
		}
	}
	if !foundLag {
		t.Fatalf("missing %s histogram", semconv.EventIngestLagName)
	}
	if !names[semconv.IoM7kniExporterCollectorLastSuccessTimestampName] || !names[semconv.RatelimitRemainingName] {
		t.Fatalf("missing expected gauges after poll")
	}
}
