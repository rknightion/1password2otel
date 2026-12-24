// Package otlp provides a synchronous OTLP/HTTP protobuf log exporter with
// explicit PartialSuccess accounting and HTTP 400/413 binary-split isolation.
package otlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/1password2otel/internal/events"
	"github.com/rknightion/1password2otel/internal/telemetry"
)

const (
	defaultBatchSize   = 128
	defaultTimeout     = 15 * time.Second
	defaultMaxRetries  = 2
	maxResponseBytes   = 1 << 20 // 1 MiB
	maxSanitisedErrLen = 200
)

// LogExporterConfig configures the synchronous OTLP/HTTP protobuf log exporter.
type LogExporterConfig struct {
	Endpoint    string
	Compression string
	Timeout     time.Duration
	BatchSize   int
	Headers     map[string]string
	AuthHeader  string
	Version     string
	HTTPClient  *http.Client
	Metrics     *telemetry.Metrics
	Logger      *slog.Logger
	MaxRetries  int
	BaseBackoff time.Duration
}

// ExportResult summarises the synchronous outcome of exporting a slice of log records.
type ExportResult struct {
	// Accepted contains records from fully acknowledged requests.
	Accepted []*events.LogRecord
	// PoisonDropped contains single records permanently rejected with HTTP 400/413.
	PoisonDropped []*events.LogRecord
	// PartialBatches contains every record in partially acknowledged requests.
	// OTLP PartialSuccess reports only a rejected count, not which records were
	// rejected, so these records are kept separate from Accepted.
	PartialBatches []*events.LogRecord
	// PartialAccepted is the backend-reported accepted count across partial batches.
	PartialAccepted int
	PartialRejected int64
}

// AcceptedCount returns the total number of records acknowledged by the backend,
// combining fully accepted batches and the accepted count from partial batches.
func (r ExportResult) AcceptedCount() int {
	return len(r.Accepted) + r.PartialAccepted
}

// LogExporter sends audit LogRecords synchronously over OTLP/HTTP protobuf.
type LogExporter struct {
	endpoint    string
	gzip        bool
	batchSize   int
	headers     map[string]string
	authHeader  string
	version     string
	resource    *resourcepb.Resource
	httpClient  *http.Client
	metrics     *telemetry.Metrics
	logger      *slog.Logger
	maxRetries  int
	baseBackoff time.Duration
}

// NewLogExporter constructs a synchronous OTLP/HTTP protobuf LogExporter.
func NewLogExporter(cfg LogExporterConfig) (*LogExporter, error) {
	ep := strings.TrimSpace(cfg.Endpoint)
	if ep == "" {
		return nil, errors.New("otlp: logs endpoint must not be empty")
	}
	bs := cfg.BatchSize
	if bs <= 0 {
		bs = defaultBatchSize
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	hc := cfg.HTTPClient
	if hc == nil {
		tr, err := telemetry.LogsTransport()
		if err != nil {
			return nil, err
		}
		hc = &http.Client{Transport: tr, Timeout: timeout}
	}
	hc = telemetry.WithoutRedirects(hc)
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries == 0 {
		maxRetries = defaultMaxRetries
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 250 * time.Millisecond
	}

	hdrs := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}

	resAttrs := telemetry.LogsResourceAttributes(cfg.Version, os.Getenv("OTEL_RESOURCE_ATTRIBUTES"))
	pbAttrs := make([]*commonpb.KeyValue, 0, len(resAttrs))
	for _, kv := range resAttrs {
		pbAttrs = append(pbAttrs, &commonpb.KeyValue{
			Key:   string(kv.Key),
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: kv.Value.AsString()}},
		})
	}

	return &LogExporter{
		endpoint:    ep,
		gzip:        !strings.EqualFold(cfg.Compression, "none"),
		batchSize:   bs,
		headers:     hdrs,
		authHeader:  cfg.AuthHeader,
		version:     strings.TrimSpace(cfg.Version),
		resource:    &resourcepb.Resource{Attributes: pbAttrs},
		httpClient:  hc,
		metrics:     cfg.Metrics,
		logger:      logger,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
	}, nil
}

// Check verifies the configured OTLP/HTTP logs endpoint by sending a valid,
// empty ExportLogsServiceRequest (zero log records; the OTLP specification
// defines resource_logs as repeated and allows an empty request) using the
// exporter's configured TLS transport, headers, authentication, and redirect
// policy.
func (e *LogExporter) Check(ctx context.Context) error {
	payload, err := e.marshalRequest(&collectorlogspb.ExportLogsServiceRequest{})
	if err != nil {
		return fmt.Errorf("otlp: marshal preflight logs protobuf: %w", err)
	}

	statusCode, respBody, retryAfter, reqErr := e.postWithRetries(ctx, payload)
	if reqErr != nil {
		return reqErr
	}
	if statusCode >= 200 && statusCode < 300 {
		if _, err := decodeLogsResponse(statusCode, respBody); err != nil {
			return err
		}
		return nil
	}
	if retryAfter > 0 {
		return fmt.Errorf("otlp: logs preflight HTTP %d (retry_after=%s)", statusCode, retryAfter)
	}
	return fmt.Errorf("otlp: logs preflight HTTP %d: %s", statusCode, truncateSanitised(string(respBody)))
}

// ExportBatch sends one batch (of any length, chunked internally to BatchSize)
// synchronously. Transient errors return a non-nil error together with any
// earlier batches that were already acknowledged so callers can persist dedup
// entries without advancing scan_watermark.
func (e *LogExporter) ExportBatch(ctx context.Context, records []*events.LogRecord) (ExportResult, error) {
	var total ExportResult
	for start := 0; start < len(records); start += e.batchSize {
		end := min(start+e.batchSize, len(records))
		if err := e.sendChunk(ctx, records[start:end], &total); err != nil {
			return total, err
		}
	}
	return total, nil
}

func (e *LogExporter) sendChunk(ctx context.Context, chunk []*events.LogRecord, total *ExportResult) error {
	payload, err := e.marshal(chunk)
	if err != nil {
		return fmt.Errorf("otlp: marshal logs protobuf: %w", err)
	}

	statusCode, respBody, retryAfter, reqErr := e.postWithRetries(ctx, payload)
	if reqErr != nil {
		e.metrics.RecordExportRequest(ctx, "logs", "error")
		return reqErr
	}

	// HTTP 200 OK: inspect ExportLogsServiceResponse.PartialSuccess.
	if statusCode >= 200 && statusCode < 300 {
		pbResp, err := decodeLogsResponse(statusCode, respBody)
		if err != nil {
			e.metrics.RecordExportRequest(ctx, "logs", "error")
			return err
		}
		if ps := pbResp.GetPartialSuccess(); ps != nil && ps.GetRejectedLogRecords() > 0 {
			rejected := ps.GetRejectedLogRecords()
			e.metrics.RecordExportRequest(ctx, "logs", "partial_rejection")
			e.metrics.RecordExportDropped(ctx, "logs", "partial_rejection", rejected)
			e.logger.Warn("otlp logs export reported partial rejection; continuing without retrying accepted records",
				"batch_size", len(chunk),
				"rejected_log_records", rejected,
				"backend_error", truncateSanitised(ps.GetErrorMessage()),
			)
			acceptedCount := 0
			if rejected < int64(len(chunk)) {
				acceptedCount = len(chunk) - int(rejected)
			}
			total.PartialAccepted += acceptedCount
			total.PartialBatches = append(total.PartialBatches, chunk...)
			total.PartialRejected += rejected
			return nil
		}
		e.metrics.RecordExportRequest(ctx, "logs", "ok")
		total.Accepted = append(total.Accepted, chunk...)
		return nil
	}

	// HTTP 400 or 413: binary-split batch to isolate poison record(s).
	if statusCode == http.StatusBadRequest || statusCode == http.StatusRequestEntityTooLarge {
		if len(chunk) == 1 {
			e.metrics.RecordExportRequest(ctx, "logs", "error")
			e.metrics.RecordExportDropped(ctx, "logs", "rejected_record", 1)
			e.logger.Warn("otlp logs export permanently rejected single record; dropping poison record",
				"event_id", chunk[0].EventID,
				"http_status", statusCode,
				"backend_error", truncateSanitised(string(respBody)),
			)
			total.PoisonDropped = append(total.PoisonDropped, chunk...)
			return nil
		}

		mid := len(chunk) / 2
		if err := e.sendChunk(ctx, chunk[:mid], total); err != nil {
			return err
		}
		return e.sendChunk(ctx, chunk[mid:], total)
	}

	// Non-recoverable 4xx (such as 401/403) or exhausted 429/5xx.
	e.metrics.RecordExportRequest(ctx, "logs", "error")
	if retryAfter > 0 {
		return fmt.Errorf("otlp: logs export HTTP %d (retry_after=%s)", statusCode, retryAfter)
	}
	return fmt.Errorf("otlp: logs export HTTP %d: %s", statusCode, truncateSanitised(string(respBody)))
}

func (e *LogExporter) postWithRetries(ctx context.Context, payload []byte) (int, []byte, time.Duration, error) {
	var lastStatus int
	var lastBody []byte
	var lastRetryAfter time.Duration
	var lastErr error

	attempts := e.maxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := e.baseBackoff << (attempt - 1)
			if lastRetryAfter > 0 && lastRetryAfter < 5*time.Second {
				wait = lastRetryAfter
			}
			select {
			case <-ctx.Done():
				return 0, nil, 0, ctx.Err()
			case <-time.After(wait):
			}
		}

		status, body, ra, err := e.postOnce(ctx, payload)
		if err != nil {
			lastErr = err
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return 0, nil, 0, err
			}
			continue
		}
		lastErr = nil
		lastStatus = status
		lastBody = body
		lastRetryAfter = ra

		if status == http.StatusTooManyRequests || status >= 500 {
			continue
		}
		return status, body, ra, nil
	}
	return lastStatus, lastBody, lastRetryAfter, lastErr
}

func (e *LogExporter) postOnce(ctx context.Context, payload []byte) (int, []byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, 0, fmt.Errorf("otlp: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Accept", "application/x-protobuf")
	if e.gzip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	if e.authHeader != "" {
		req.Header.Set("Authorization", e.authHeader)
	}

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("otlp: send logs request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, 0, fmt.Errorf("otlp: read logs response: %w", err)
	}
	var ra time.Duration
	if rawRA := strings.TrimSpace(resp.Header.Get("Retry-After")); rawRA != "" {
		if secs, convErr := strconv.Atoi(rawRA); convErr == nil && secs > 0 {
			ra = time.Duration(secs) * time.Second
		}
	}
	return resp.StatusCode, body, ra, nil
}

func (e *LogExporter) marshal(records []*events.LogRecord) ([]byte, error) {
	pbRecords := make([]*logspb.LogRecord, 0, len(records))
	for _, r := range records {
		attrs := make([]*commonpb.KeyValue, 0, len(r.Attributes))
		for _, a := range r.Attributes {
			attrs = append(attrs, &commonpb.KeyValue{
				Key:   a.Key,
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: a.Value}},
			})
		}
		pbRecords = append(pbRecords, &logspb.LogRecord{
			TimeUnixNano:         safeUnixNano(r.Timestamp),
			ObservedTimeUnixNano: safeUnixNano(r.ObservedTime),
			SeverityNumber:       logspb.SeverityNumber(r.SeverityNumber),
			SeverityText:         r.SeverityText,
			EventName:            r.EventName,
			Body:                 &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: r.Body}},
			Attributes:           attrs,
		})
	}

	req := &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: e.resource,
				ScopeLogs: []*logspb.ScopeLogs{
					{
						Scope: &commonpb.InstrumentationScope{
							Name:    "1password2otel",
							Version: e.version,
						},
						LogRecords: pbRecords,
					},
				},
			},
		},
	}

	return e.marshalRequest(req)
}

func (e *LogExporter) marshalRequest(req *collectorlogspb.ExportLogsServiceRequest) ([]byte, error) {
	raw, err := proto.Marshal(req)
	if err != nil {
		return nil, err
	}
	if !e.gzip {
		return raw, nil
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeLogsResponse(statusCode int, respBody []byte) (*collectorlogspb.ExportLogsServiceResponse, error) {
	var pbResp collectorlogspb.ExportLogsServiceResponse
	if len(respBody) == 0 {
		return &pbResp, nil
	}
	if err := proto.Unmarshal(respBody, &pbResp); err != nil {
		return nil, fmt.Errorf("otlp: decode logs response HTTP %d: %w", statusCode, err)
	}
	return &pbResp, nil
}

func safeUnixNano(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	ns := t.UTC().UnixNano()
	if ns < 0 {
		return 0
	}
	return uint64(ns)
}

func truncateSanitised(raw string) string {
	s := strings.Join(strings.Fields(raw), " ")
	if len(s) > maxSanitisedErrLen {
		return s[:maxSanitisedErrLen]
	}
	return s
}
