package telemetry

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.yaml.in/yaml/v4"
)

type registryFile struct {
	Groups []struct {
		Name       string `yaml:"metric_name"`
		Instrument string `yaml:"instrument"`
		Unit       string `yaml:"unit"`
		Attributes []struct {
			Ref string `yaml:"ref"`
		} `yaml:"attributes"`
	} `yaml:"groups"`
	Imports struct {
		Metrics []string `yaml:"metrics"`
	} `yaml:"imports"`
}

func readRegistry(t *testing.T, name string) registryFile {
	t.Helper()
	data, err := os.ReadFile("../../telemetry/registry/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var doc registryFile
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

type emitted struct {
	instrument string
	unit       string
	keys       map[string]bool
}

func keysOf[N any](points []N, attrs func(N) attribute.Set, keys map[string]bool) {
	for _, p := range points {
		set := attrs(p)
		for _, kv := range set.ToSlice() {
			keys[string(kv.Key)] = true
		}
	}
}

// recordEverything drives each recorder once and returns what the SDK collected.
func recordEverything(t *testing.T) map[string]emitted {
	t.Helper()
	ctx := context.Background()
	reader := sdkmetric.NewManualReader()
	m, err := New(ctx, Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(ctx) })

	now := time.Now()
	m.SetLastSuccess(CollectorAuditEvents, now)
	m.SetCheckpointTimestamp(now)
	m.SetStreamCaughtUp(true)
	m.SetRateLimitRemaining("audit_events", 1)
	m.RecordCollection(ctx, CollectorAuditEvents, time.Second, "500")
	_ = m.ObserveRefresh(CollectorMetadataSDK, func(context.Context) error { return errors.New("synthetic") })(ctx)
	m.RecordPollRequest(ctx, "audit_events", "2xx")
	m.RecordOAuthRefresh(ctx, "ok")
	m.RecordPaginationReset(ctx, "token_expired")
	m.RecordRetentionGap(ctx)
	m.RecordEventFetched(ctx, "vault")
	m.RecordEventEmitted(ctx, "vault", "vault_admin", "user", "success")
	m.RecordAutomationUsage(ctx, "other", "other", "item_read")
	m.RecordEventExcluded(ctx, "unclassified", "other")
	m.RecordEventLags(ctx, now, now, now, true, true)
	m.RecordExportRequest(ctx, "logs", "ok")
	m.RecordExportDropped(ctx, "logs", "rejected_record", 1)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]emitted{}
	for _, sm := range rm.ScopeMetrics {
		for _, metric := range sm.Metrics {
			e := emitted{unit: metric.Unit, keys: map[string]bool{}}
			switch d := metric.Data.(type) {
			case metricdata.Gauge[int64]:
				e.instrument = "gauge"
				keysOf(d.DataPoints, func(p metricdata.DataPoint[int64]) attribute.Set { return p.Attributes }, e.keys)
			case metricdata.Gauge[float64]:
				e.instrument = "gauge"
				keysOf(d.DataPoints, func(p metricdata.DataPoint[float64]) attribute.Set { return p.Attributes }, e.keys)
			case metricdata.Sum[int64]:
				e.instrument = "counter"
				keysOf(d.DataPoints, func(p metricdata.DataPoint[int64]) attribute.Set { return p.Attributes }, e.keys)
			case metricdata.Histogram[float64]:
				e.instrument = "histogram"
				keysOf(d.DataPoints, func(p metricdata.HistogramDataPoint[float64]) attribute.Set { return p.Attributes }, e.keys)
			default:
				t.Fatalf("%s: unexpected data type %T", metric.Name, d)
			}
			out[metric.Name] = e
		}
	}
	return out
}

// TestInstrumentsMatchTelemetryRegistry compares what the exporter registers
// with telemetry/registry, both ways. The generated constants cannot catch a
// metric missing from one side, a wrong kind or a wrong attribute.
func TestInstrumentsMatchTelemetryRegistry(t *testing.T) {
	got := recordEverything(t)
	declared := map[string]bool{}

	// The shared registry defines the imported metrics. Their kind, unit and
	// attributes are restated here, with region, which this exporter adds.
	name, region, errType := "io.m7kni.exporter.collector.name", "region", "error.type"
	shared := map[string]struct {
		instrument, unit string
		keys             []string
	}{
		"io.m7kni.exporter.collector.last_success.timestamp": {"gauge", "s", []string{name, region}},
		"io.m7kni.exporter.collector.duration":               {"histogram", "s", []string{errType, name, region}},
		"io.m7kni.exporter.collector.errors":                 {"counter", "{error}", []string{errType, name, region}},
	}
	imports := readRegistry(t, "shared.yaml").Imports.Metrics
	if len(imports) != len(shared) {
		t.Errorf("shared.yaml imports %v, want %d metrics", imports, len(shared))
	}

	check := func(metric, instrument, unit string, keys []string) {
		declared[metric] = true
		e, ok := got[metric]
		if !ok {
			t.Errorf("%s is in the registry but not registered", metric)
			return
		}
		if e.instrument != instrument || e.unit != unit {
			t.Errorf("%s is a %s in %s, registry says %s in %s", metric, e.instrument, e.unit, instrument, unit)
		}
		var have []string
		for k := range e.keys {
			have = append(have, k)
		}
		slices.Sort(have)
		slices.Sort(keys)
		if !slices.Equal(have, keys) {
			t.Errorf("%s attributes = %v, registry says %v", metric, have, keys)
		}
	}
	for _, metric := range imports {
		want := shared[metric]
		check(metric, want.instrument, want.unit, want.keys)
	}
	for _, g := range readRegistry(t, "metrics.yaml").Groups {
		var keys []string
		for _, a := range g.Attributes {
			keys = append(keys, a.Ref)
		}
		check(g.Name, g.Instrument, g.Unit, keys)
	}
	for metric := range got {
		if !declared[metric] {
			t.Errorf("%s is registered but not in the registry", metric)
		}
	}
}

func TestCollectionCutShortByShutdownIsNotRecorded(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	m, err := New(context.Background(), Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = m.ObserveRefresh(CollectorMetadataSDK, func(ctx context.Context) error { return ctx.Err() })(ctx)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, metric := range sm.Metrics {
			switch metric.Name {
			case "io.m7kni.exporter.collector.duration", "io.m7kni.exporter.collector.errors",
				"io.m7kni.exporter.collector.last_success.timestamp":
				t.Errorf("%s recorded for a cancelled collection", metric.Name)
			}
		}
	}
}
