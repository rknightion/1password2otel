// Package telemetry configures the OpenTelemetry Go SDK metrics pipeline and
// exposes Weaver-backed instruments for 1password2otel.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	otelsemconv "go.opentelemetry.io/otel/semconv/v1.43.0"

	"github.com/rknightion/1password2otel/internal/telemetry/semconv"
)

// Collector names carried on the shared collector metrics.
const (
	CollectorAuditEvents         = "audit_events"
	CollectorMetadataSDK         = "metadata_sdk"
	CollectorMetadataCatalogFile = "metadata_catalog_file"
)

// error.type values that are not an HTTP status code.
const (
	ErrorTypeDecode  = "decode"
	ErrorTypeTimeout = "timeout"
	ErrorTypeOther   = "_OTHER"
)

const (
	serviceName = "1password2otel"

	// defaultExportTimeout matches the OTLP exporter's own default.
	defaultExportTimeout = 10 * time.Second
)

var (
	pollDurationBuckets  = []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60}
	ingestLagBuckets     = []float64{1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600}
	clientSyncLagBuckets = []float64{5, 30, 300, 3600, 86400, 604800}
)

// BuildMetadata identifies the running binary on build_info and Logs Resources.
type BuildMetadata struct {
	Version string
	Commit  string
	Date    string
}

// Config configures the OTel SDK MeterProvider and OTLP/HTTP metrics exporter.
type Config struct {
	Region          string
	Build           BuildMetadata
	MetricsEndpoint string
	Compression     string
	Timeout         time.Duration
	Interval        time.Duration
	Headers         map[string]string
	AuthHeader      string
	StartTime       time.Time
	// Reader overrides the default PeriodicReader+otlpmetrichttp pipeline (for unit tests).
	Reader sdkmetric.Reader
}

// Metrics owns the OTel SDK MeterProvider and the Weaver-registered instruments.
type Metrics struct {
	provider *sdkmetric.MeterProvider
	region   attribute.KeyValue

	// Observable gauge backing state.
	mu            sync.RWMutex
	startTimeSec  float64
	lastSuccess   map[string]float64
	hasCheckpoint bool
	checkpointSec float64
	caughtUp      int64
	ratelimitByEP map[string]int64

	// Synchronous instruments.
	collectorTime    metric.Float64Histogram
	collectorErrors  metric.Int64Counter
	pollRequests     metric.Int64Counter
	paginationResets metric.Int64Counter
	retentionGaps    metric.Int64Counter
	eventsFetched    metric.Int64Counter
	eventsEmitted    metric.Int64Counter
	automationUsage  metric.Int64Counter
	eventsExcluded   metric.Int64Counter
	ingestLag        metric.Float64Histogram
	clientSyncLag    metric.Float64Histogram
	exportRequests   metric.Int64Counter
	exportDropped    metric.Int64Counter
	oauthRefresh     metric.Int64Counter
}

// New constructs the OTel SDK MeterProvider and registers all instruments.
func New(ctx context.Context, cfg Config) (*Metrics, error) {
	start := cfg.StartTime
	if start.IsZero() {
		start = time.Now().UTC()
	}

	m := &Metrics{
		region:        semconv.RegionKey.String(cfg.Region),
		startTimeSec:  float64(start.UnixNano()) / float64(time.Second),
		caughtUp:      0,
		ratelimitByEP: make(map[string]int64),
		lastSuccess:   make(map[string]float64),
	}

	reader := cfg.Reader
	if reader == nil {
		exp, err := newOTLPMetricExporter(ctx, cfg, m)
		if err != nil {
			return nil, err
		}
		interval := cfg.Interval
		if interval <= 0 {
			interval = 30 * time.Second
		}
		reader = sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(interval))
	}

	res := resource.NewSchemaless(MetricsResourceAttributes(os.Getenv("OTEL_RESOURCE_ATTRIBUTES"))...)
	views := []sdkmetric.View{
		sdkmetric.NewView(
			sdkmetric.Instrument{Name: semconv.IoM7kniExporterCollectorDurationName},
			sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{Boundaries: pollDurationBuckets}},
		),
		sdkmetric.NewView(
			sdkmetric.Instrument{Name: semconv.EventIngestLagName},
			sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{Boundaries: ingestLagBuckets}},
		),
		sdkmetric.NewView(
			sdkmetric.Instrument{Name: semconv.EventClientSyncLagName},
			sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{Boundaries: clientSyncLagBuckets}},
		),
	}

	m.provider = sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(reader),
		sdkmetric.WithView(views...),
	)

	if err := m.registerInstruments(cfg.Build); err != nil {
		_ = m.provider.Shutdown(ctx)
		return nil, err
	}
	return m, nil
}

func newOTLPMetricExporter(ctx context.Context, cfg Config, m *Metrics) (sdkmetric.Exporter, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultExportTimeout
	}
	tr, err := MetricsTransport()
	if err != nil {
		return nil, err
	}
	// A supplied client replaces the exporter's own, so it carries the timeout.
	opts := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpointURL(cfg.MetricsEndpoint),
		otlpmetrichttp.WithHTTPClient(WithoutRedirects(&http.Client{Transport: tr, Timeout: timeout})),
	}
	if strings.EqualFold(cfg.Compression, "none") {
		opts = append(opts, otlpmetrichttp.WithCompression(otlpmetrichttp.NoCompression))
	} else {
		opts = append(opts, otlpmetrichttp.WithCompression(otlpmetrichttp.GzipCompression))
	}
	hdrs := make(map[string]string, len(cfg.Headers)+1)
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}
	if cfg.AuthHeader != "" {
		hdrs["Authorization"] = cfg.AuthHeader
	}
	if len(hdrs) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(hdrs))
	}

	base, err := otlpmetrichttp.New(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("telemetry: init otlp metric exporter: %w", err)
	}
	return &observingMetricExporter{Exporter: base, metrics: m, timeout: timeout}, nil
}

type observingMetricExporter struct {
	sdkmetric.Exporter
	metrics *Metrics
	timeout time.Duration
}

func (e *observingMetricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	// Defensively strip service.version from the Metrics Resource even if
	// OTEL_RESOURCE_ATTRIBUTES injected it via resource.Environment().
	if rm != nil && rm.Resource != nil {
		rm.Resource = stripResourceAttr(rm.Resource, "service.version")
	}
	// Bound the whole export, retries included.
	exportCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	err := e.Exporter.Export(exportCtx, rm)
	if e.metrics != nil {
		if err != nil {
			e.metrics.RecordExportRequest(ctx, "metrics", "error")
		} else {
			e.metrics.RecordExportRequest(ctx, "metrics", "ok")
		}
	}
	return err
}

func stripResourceAttr(res *resource.Resource, dropKey attribute.Key) *resource.Resource {
	if res == nil {
		return nil
	}
	attrs := res.Attributes()
	filtered := make([]attribute.KeyValue, 0, len(attrs))
	changed := false
	for _, kv := range attrs {
		if kv.Key == dropKey {
			changed = true
			continue
		}
		filtered = append(filtered, kv)
	}
	if !changed {
		return res
	}
	return resource.NewWithAttributes(res.SchemaURL(), filtered...)
}

func (m *Metrics) registerInstruments(build BuildMetadata) error {
	meter := m.provider.Meter(serviceName)
	var err error

	buildVersion := strings.TrimSpace(build.Version)
	if buildVersion == "" {
		buildVersion = "dev"
	}
	buildCommit := strings.TrimSpace(build.Commit)
	if buildCommit == "" {
		buildCommit = "none"
	}
	buildAttrs := metric.WithAttributes(
		semconv.VersionKey.String(buildVersion),
		semconv.CommitKey.String(buildCommit),
		semconv.GoVersionKey.String(runtime.Version()),
	)

	if _, err = meter.Int64ObservableGauge(
		semconv.BuildInfoName,
		metric.WithUnit(semconv.BuildInfoUnit),
		metric.WithDescription(semconv.BuildInfoDescription),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(1, buildAttrs)
			return nil
		}),
	); err != nil {
		return err
	}

	if _, err = meter.Float64ObservableGauge(
		semconv.ProcessStartTimeName,
		metric.WithUnit(semconv.ProcessStartTimeUnit),
		metric.WithDescription(semconv.ProcessStartTimeDescription),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			o.Observe(m.startTimeSec)
			return nil
		}),
	); err != nil {
		return err
	}

	if _, err = meter.Float64ObservableGauge(
		semconv.IoM7kniExporterCollectorLastSuccessTimestampName,
		metric.WithUnit(semconv.IoM7kniExporterCollectorLastSuccessTimestampUnit),
		metric.WithDescription(semconv.IoM7kniExporterCollectorLastSuccessTimestampDescription),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			m.mu.RLock()
			defer m.mu.RUnlock()
			for collector, ts := range m.lastSuccess {
				o.Observe(ts, metric.WithAttributes(semconv.IoM7kniExporterCollectorNameKey.String(collector), m.region))
			}
			return nil
		}),
	); err != nil {
		return err
	}

	if _, err = meter.Float64ObservableGauge(
		semconv.CheckpointTimestampName,
		metric.WithUnit(semconv.CheckpointTimestampUnit),
		metric.WithDescription(semconv.CheckpointTimestampDescription),
		metric.WithFloat64Callback(func(_ context.Context, o metric.Float64Observer) error {
			m.mu.RLock()
			ok, ts := m.hasCheckpoint, m.checkpointSec
			m.mu.RUnlock()
			if ok {
				o.Observe(ts, metric.WithAttributes(m.region))
			}
			return nil
		}),
	); err != nil {
		return err
	}

	if _, err = meter.Int64ObservableGauge(
		semconv.StreamCaughtUpName,
		metric.WithUnit(semconv.StreamCaughtUpUnit),
		metric.WithDescription(semconv.StreamCaughtUpDescription),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			m.mu.RLock()
			v := m.caughtUp
			m.mu.RUnlock()
			o.Observe(v, metric.WithAttributes(m.region))
			return nil
		}),
	); err != nil {
		return err
	}

	if _, err = meter.Int64ObservableGauge(
		semconv.RatelimitRemainingName,
		metric.WithUnit(semconv.RatelimitRemainingUnit),
		metric.WithDescription(semconv.RatelimitRemainingDescription),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			m.mu.RLock()
			for ep, rem := range m.ratelimitByEP {
				o.Observe(rem, metric.WithAttributes(semconv.EndpointKey.String(ep)))
			}
			m.mu.RUnlock()
			return nil
		}),
	); err != nil {
		return err
	}

	if m.collectorTime, err = meter.Float64Histogram(
		semconv.IoM7kniExporterCollectorDurationName,
		metric.WithUnit(semconv.IoM7kniExporterCollectorDurationUnit),
		metric.WithDescription(semconv.IoM7kniExporterCollectorDurationDescription),
	); err != nil {
		return err
	}
	if m.collectorErrors, err = meter.Int64Counter(
		semconv.IoM7kniExporterCollectorErrorsName,
		metric.WithUnit(semconv.IoM7kniExporterCollectorErrorsUnit),
		metric.WithDescription(semconv.IoM7kniExporterCollectorErrorsDescription),
	); err != nil {
		return err
	}
	if m.pollRequests, err = meter.Int64Counter(
		semconv.PollRequestsName,
		metric.WithUnit(semconv.PollRequestsUnit),
		metric.WithDescription(semconv.PollRequestsDescription),
	); err != nil {
		return err
	}
	if m.paginationResets, err = meter.Int64Counter(
		semconv.PaginationResetsName,
		metric.WithUnit(semconv.PaginationResetsUnit),
		metric.WithDescription(semconv.PaginationResetsDescription),
	); err != nil {
		return err
	}
	if m.retentionGaps, err = meter.Int64Counter(
		semconv.RetentionGapsName,
		metric.WithUnit(semconv.RetentionGapsUnit),
		metric.WithDescription(semconv.RetentionGapsDescription),
	); err != nil {
		return err
	}
	if m.eventsFetched, err = meter.Int64Counter(
		semconv.EventsFetchedName,
		metric.WithUnit(semconv.EventsFetchedUnit),
		metric.WithDescription(semconv.EventsFetchedDescription),
	); err != nil {
		return err
	}
	if m.eventsEmitted, err = meter.Int64Counter(
		semconv.EventsEmittedName,
		metric.WithUnit(semconv.EventsEmittedUnit),
		metric.WithDescription(semconv.EventsEmittedDescription),
	); err != nil {
		return err
	}
	if m.automationUsage, err = meter.Int64Counter(
		semconv.AutomationUsageName,
		metric.WithUnit(semconv.AutomationUsageUnit),
		metric.WithDescription(semconv.AutomationUsageDescription),
	); err != nil {
		return err
	}
	if m.eventsExcluded, err = meter.Int64Counter(
		semconv.EventsExcludedName,
		metric.WithUnit(semconv.EventsExcludedUnit),
		metric.WithDescription(semconv.EventsExcludedDescription),
	); err != nil {
		return err
	}
	if m.ingestLag, err = meter.Float64Histogram(
		semconv.EventIngestLagName,
		metric.WithUnit(semconv.EventIngestLagUnit),
		metric.WithDescription(semconv.EventIngestLagDescription),
	); err != nil {
		return err
	}
	if m.clientSyncLag, err = meter.Float64Histogram(
		semconv.EventClientSyncLagName,
		metric.WithUnit(semconv.EventClientSyncLagUnit),
		metric.WithDescription(semconv.EventClientSyncLagDescription),
	); err != nil {
		return err
	}
	if m.exportRequests, err = meter.Int64Counter(
		semconv.ExportRequestsName,
		metric.WithUnit(semconv.ExportRequestsUnit),
		metric.WithDescription(semconv.ExportRequestsDescription),
	); err != nil {
		return err
	}
	if m.exportDropped, err = meter.Int64Counter(
		semconv.ExportDroppedName,
		metric.WithUnit(semconv.ExportDroppedUnit),
		metric.WithDescription(semconv.ExportDroppedDescription),
	); err != nil {
		return err
	}
	if m.oauthRefresh, err = meter.Int64Counter(
		semconv.OAuthTokenRefreshName,
		metric.WithUnit(semconv.OAuthTokenRefreshUnit),
		metric.WithDescription(semconv.OAuthTokenRefreshDescription),
	); err != nil {
		return err
	}
	return nil
}

// Shutdown flushes pending metrics and stops the MeterProvider.
func (m *Metrics) Shutdown(ctx context.Context) error {
	if m == nil || m.provider == nil {
		return nil
	}
	return m.provider.Shutdown(ctx)
}

// ForceFlush pushes pending metrics immediately.
func (m *Metrics) ForceFlush(ctx context.Context) error {
	if m == nil || m.provider == nil {
		return nil
	}
	return m.provider.ForceFlush(ctx)
}

// SetLastSuccess records when collector last succeeded (including a
// collection that found nothing new). No series exists before the first call.
func (m *Metrics) SetLastSuccess(collector string, ts time.Time) {
	if m == nil || ts.IsZero() {
		return
	}
	m.mu.Lock()
	m.lastSuccess[collector] = float64(ts.UTC().UnixNano()) / float64(time.Second)
	m.mu.Unlock()
}

// SetCheckpointTimestamp updates checkpoint.timestamp (activity recency only).
func (m *Metrics) SetCheckpointTimestamp(ts time.Time) {
	if m == nil || ts.IsZero() {
		return
	}
	m.mu.Lock()
	m.hasCheckpoint = true
	m.checkpointSec = float64(ts.UTC().UnixNano()) / float64(time.Second)
	m.mu.Unlock()
}

// SetStreamCaughtUp sets stream.caught_up to 1 (caught up) or 0 (lagging / blocked).
func (m *Metrics) SetStreamCaughtUp(caughtUp bool) {
	if m == nil {
		return
	}
	var v int64
	if caughtUp {
		v = 1
	}
	m.mu.Lock()
	m.caughtUp = v
	m.mu.Unlock()
}

// SetRateLimitRemaining records the latest RateLimit-Remaining value for endpoint.
func (m *Metrics) SetRateLimitRemaining(endpoint string, remaining int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.ratelimitByEP[endpoint] = int64(remaining)
	m.mu.Unlock()
}

// RecordCollection records one collection's duration. A non-empty errType marks
// it failed and counts one error. A collection cut short by shutdown is not recorded.
func (m *Metrics) RecordCollection(ctx context.Context, collector string, d time.Duration, errType string) {
	if m == nil || (errType != "" && errors.Is(ctx.Err(), context.Canceled)) {
		return
	}
	attrs := []attribute.KeyValue{semconv.IoM7kniExporterCollectorNameKey.String(collector), m.region}
	if errType != "" {
		attrs = append(attrs, otelsemconv.ErrorTypeKey.String(errType))
		m.RecordCollectorError(ctx, collector, errType)
	}
	m.collectorTime.Record(ctx, d.Seconds(), metric.WithAttributes(attrs...))
}

// RecordCollectorError counts an error a collector met, whether or not it
// failed the whole collection.
func (m *Metrics) RecordCollectorError(ctx context.Context, collector, errType string) {
	if m == nil {
		return
	}
	m.collectorErrors.Add(ctx, 1, metric.WithAttributes(
		semconv.IoM7kniExporterCollectorNameKey.String(collector),
		otelsemconv.ErrorTypeKey.String(errType),
		m.region,
	))
}

// ErrorType classifies err for error.type where no HTTP status is known.
func ErrorType(err error) string {
	var netErr net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return ErrorTypeTimeout
	default:
		return ErrorTypeOther
	}
}

// ObserveRefresh wraps a periodic refresh so that each run reports the shared
// collector metrics. It returns refresh unchanged when m is nil.
func (m *Metrics) ObserveRefresh(collector string, refresh func(context.Context) error) func(context.Context) error {
	if m == nil {
		return refresh
	}
	return func(ctx context.Context) error {
		start := time.Now()
		err := refresh(ctx)
		m.RecordCollection(ctx, collector, time.Since(start), ErrorType(err))
		if err == nil {
			m.SetLastSuccess(collector, time.Now())
		}
		return err
	}
}

// RecordPollRequest increments poll.requests for an upstream API call.
func (m *Metrics) RecordPollRequest(ctx context.Context, endpoint, statusClass string) {
	if m == nil {
		return
	}
	m.pollRequests.Add(ctx, 1, metric.WithAttributes(
		semconv.EndpointKey.String(endpoint),
		semconv.StatusClassKey.String(statusClass),
	))
}

// RecordOAuthRefresh increments oauth.token.refresh by outcome.
func (m *Metrics) RecordOAuthRefresh(ctx context.Context, result string) {
	if m == nil {
		return
	}
	m.oauthRefresh.Add(ctx, 1, metric.WithAttributes(semconv.ResultKey.String(result)))
}

// RecordPaginationReset increments pagination.resets by reason.
func (m *Metrics) RecordPaginationReset(ctx context.Context, reason string) {
	if m == nil {
		return
	}
	m.paginationResets.Add(ctx, 1, metric.WithAttributes(semconv.ReasonKey.String(reason)))
}

// RecordRetentionGap increments retention.gaps when scan_watermark exceeds 120d.
func (m *Metrics) RecordRetentionGap(ctx context.Context) {
	if m == nil {
		return
	}
	m.retentionGaps.Add(ctx, 1)
}

// RecordEventFetched increments events.fetched for a deduplicated raw event.
func (m *Metrics) RecordEventFetched(ctx context.Context, category string) {
	if m == nil {
		return
	}
	m.eventsFetched.Add(ctx, 1, metric.WithAttributes(semconv.CategoryKey.String(category)))
}

// RecordEventEmitted increments events.emitted after OTLP acknowledgement.
func (m *Metrics) RecordEventEmitted(ctx context.Context, category, actionGroup, actorType, outcome string) {
	if m == nil {
		return
	}
	m.eventsEmitted.Add(ctx, 1, metric.WithAttributes(
		semconv.CategoryKey.String(category),
		semconv.ActionGroupKey.String(actionGroup),
		semconv.ActorTypeKey.String(actorType),
		semconv.OutcomeKey.String(outcome),
	))
}

// RecordAutomationUsage increments automation.usage for item reads/writes.
func (m *Metrics) RecordAutomationUsage(ctx context.Context, vaultAlias, principalAlias, actionGroup string) {
	if m == nil {
		return
	}
	m.automationUsage.Add(ctx, 1, metric.WithAttributes(
		semconv.VaultAliasKey.String(vaultAlias),
		semconv.PrincipalAliasKey.String(principalAlias),
		semconv.ActionGroupKey.String(actionGroup),
	))
}

// RecordEventExcluded increments events.excluded for a deduplicated dropped event.
func (m *Metrics) RecordEventExcluded(ctx context.Context, reason, category string) {
	if m == nil {
		return
	}
	m.eventsExcluded.Add(ctx, 1, metric.WithAttributes(
		semconv.ReasonKey.String(reason),
		semconv.CategoryKey.String(category),
	))
}

// RecordEventLags observes ingest lag (observed - insert) and client sync lag (insert - create).
func (m *Metrics) RecordEventLags(ctx context.Context, observed, insertTime, createTime time.Time, hasInsert, hasCreate bool) {
	if m == nil || !hasInsert {
		return
	}
	ingest := observed.Sub(insertTime).Seconds()
	if ingest < 0 {
		ingest = 0
	}
	m.ingestLag.Record(ctx, ingest)
	if hasCreate {
		syncLag := insertTime.Sub(createTime).Seconds()
		if syncLag < 0 {
			syncLag = 0
		}
		m.clientSyncLag.Record(ctx, syncLag)
	}
}

// RecordExportRequest increments export.requests by signal and result.
func (m *Metrics) RecordExportRequest(ctx context.Context, signal, result string) {
	if m == nil {
		return
	}
	m.exportRequests.Add(ctx, 1, metric.WithAttributes(
		semconv.SignalKey.String(signal),
		semconv.ResultKey.String(result),
	))
}

// RecordExportDropped increments export.dropped by count, signal, and reason.
func (m *Metrics) RecordExportDropped(ctx context.Context, signal, reason string, count int64) {
	if m == nil || count <= 0 {
		return
	}
	m.exportDropped.Add(ctx, count, metric.WithAttributes(
		semconv.SignalKey.String(signal),
		semconv.ReasonKey.String(reason),
	))
}

// MetricsResourceAttributes returns OTel Resource attributes for the metrics
// pipeline. service.version is intentionally omitted to prevent active-series
// doubling on rolling deploys (version is published on build_info instead).
func MetricsResourceAttributes(envRaw string) []attribute.KeyValue {
	parsed := ParseResourceAttributesEnv(envRaw)
	out := make([]attribute.KeyValue, 0, len(parsed)+1)
	hasServiceName := false
	for _, kv := range parsed {
		if kv.Key == "service.version" {
			continue
		}
		if kv.Key == "service.name" {
			hasServiceName = true
		}
		out = append(out, kv)
	}
	if !hasServiceName {
		out = append(out, attribute.String("service.name", serviceName))
	}
	return out
}

// LogsResourceAttributes returns OTel Resource attributes for the logs pipeline,
// including service.name and the binary's own service.version (taking precedence
// over any service.version in OTEL_RESOURCE_ATTRIBUTES).
func LogsResourceAttributes(version, envRaw string) []attribute.KeyValue {
	parsed := ParseResourceAttributesEnv(envRaw)
	out := make([]attribute.KeyValue, 0, len(parsed)+2)
	hasServiceName := false
	v := strings.TrimSpace(version)
	for _, kv := range parsed {
		if kv.Key == "service.version" && v != "" {
			continue
		}
		if kv.Key == "service.name" {
			hasServiceName = true
		}
		out = append(out, kv)
	}
	if !hasServiceName {
		out = append(out, attribute.String("service.name", serviceName))
	}
	if v != "" {
		out = append(out, attribute.String("service.version", v))
	}
	return out
}

// ParseResourceAttributesEnv parses standard W3C/OTel OTEL_RESOURCE_ATTRIBUTES
// ("k1=v1,k2=v2").
func ParseResourceAttributesEnv(raw string) []attribute.KeyValue {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []attribute.KeyValue
	for pair := range strings.SplitSeq(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		if unescaped, err := url.QueryUnescape(v); err == nil {
			v = unescaped
		}
		out = append(out, attribute.String(k, v))
	}
	return out
}
