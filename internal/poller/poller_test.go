package poller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rknightion/1password2otel/internal/checkpoint"
	"github.com/rknightion/1password2otel/internal/events"
	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/otlp"
	"github.com/rknightion/1password2otel/internal/telemetry"
	"github.com/rknightion/1password2otel/internal/telemetry/semconv"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

type stubEventsClient struct {
	fn func(ctx context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error)
}

func (s *stubEventsClient) ListAuditEvents(ctx context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
	return s.fn(ctx, req)
}

type discardLogSink struct{}

func (discardLogSink) ExportBatch(_ context.Context, records []*events.LogRecord) (otlp.ExportResult, error) {
	return otlp.ExportResult{Accepted: records}, nil
}

type benchNoopLogSink struct{}

func (benchNoopLogSink) ExportBatch(_ context.Context, _ []*events.LogRecord) (otlp.ExportResult, error) {
	return otlp.ExportResult{}, nil
}

func BenchmarkPollerProcessAndExportPageOverlap(b *testing.B) {
	dir := b.TempDir()
	st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "BENCH_OVERLAP_CID"), 20000)
	if err != nil {
		b.Fatalf("checkpoint.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	const dupCount = 100
	const newCount = 20 // 100 / 120 = 83.3% overlap duplicates

	page := make([]json.RawMessage, 0, dupCount+newCount)
	for i := range dupCount {
		id := fmt.Sprintf("DUP_%05d", i)
		ts := now.Add(-4*time.Minute + time.Duration(i)*time.Second)
		st.Record(id, ts)
		page = append(page, rawEventJSON(id, ts, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"))
	}
	for i := range newCount {
		id := fmt.Sprintf("NEW_%05d", i)
		ts := now.Add(-30*time.Second + time.Duration(i)*time.Second)
		page = append(page, rawEventJSON(id, ts, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"))
	}

	proc := events.NewProcessor(events.ProcessorConfig{Mode: "tenant"})
	p, err := New(Config{
		Interval:             time.Minute,
		InitialLookback:      time.Hour,
		Overlap:              5 * time.Minute,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          1000,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
	}, &stubEventsClient{}, proc, st, benchNoopLogSink{}, nil)
	if err != nil {
		b.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := p.processAndExportPage(ctx, page, now); err != nil {
			b.Fatalf("processAndExportPage: %v", err)
		}
	}
}

func BenchmarkPollerOnePageLivePoll(b *testing.B) {
	dir := b.TempDir()
	st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "BENCH_CID"), 20000)
	if err != nil {
		b.Fatalf("checkpoint.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	st.ForceScanWatermark(now.Add(-2 * time.Minute))
	for i := range 10000 {
		st.Record(fmt.Sprintf("SEED_%05d", i), now.Add(-10*time.Second))
	}

	var seq int
	client := &stubEventsClient{
		fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			seq++
			ev := rawEventJSON(fmt.Sprintf("LIVE_%d", seq), now.Add(-time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")
			return onepassword.ListAuditEventsResponse{
				Results:    []json.RawMessage{ev},
				ServerTime: now,
			}, nil
		},
	}

	proc := events.NewProcessor(events.ProcessorConfig{Mode: "tenant"})
	p, err := New(Config{
		Interval:             time.Minute,
		InitialLookback:      time.Hour,
		Overlap:              time.Hour,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          100,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
	}, client, proc, st, discardLogSink{}, nil)
	if err != nil {
		b.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		now = now.Add(time.Millisecond)
		if err := p.PollOnce(ctx); err != nil {
			b.Fatalf("PollOnce: %v", err)
		}
	}
}

type stubLogSink struct {
	records []*events.LogRecord
	failErr error
}

func (s *stubLogSink) ExportBatch(_ context.Context, records []*events.LogRecord) (otlp.ExportResult, error) {
	if s.failErr != nil {
		return otlp.ExportResult{}, s.failErr
	}
	s.records = append(s.records, records...)
	return otlp.ExportResult{Accepted: records}, nil
}

func rawEventJSON(id string, insertTime time.Time, category, action, vaultID, vaultType string) json.RawMessage {
	payload := map[string]any{
		"id":          id,
		"create_time": insertTime.Add(-2 * time.Second).UTC().Format(time.RFC3339Nano),
		"insert_time": insertTime.UTC().Format(time.RFC3339Nano),
		"category":    category,
		"action":      action,
		"actor":       map[string]any{"type": "service-account", "id": "SA_1"},
		"targets": []map[string]any{
			{"type": "vault", "id": vaultID, "vault": map[string]any{"id": vaultID, "type": vaultType}},
			{"type": "vault-item", "id": "ITEM_1", "vault_item": map[string]any{"id": "ITEM_1", "version": 1}},
		},
		"outcome": map[string]any{"result": "success"},
	}
	b, _ := json.Marshal(payload)
	return b
}

func TestPollerQuietAccount48HoursNoReplayLoop(t *testing.T) {
	dir := t.TempDir()
	st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_1"), 1000)
	if err != nil {
		t.Fatalf("checkpoint.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	evTime := now.Add(-10 * time.Minute)
	allEvents := []struct {
		ts  time.Time
		raw json.RawMessage
	}{
		{evTime, rawEventJSON("EVT_ALLOW", evTime, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")},
		{evTime.Add(time.Second), rawEventJSON("EVT_EXCL", evTime.Add(time.Second), "vault-item-usage", "vault-item.fetch", "V_PERS", "P")},
	}

	client := &stubEventsClient{
		fn: func(_ context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			var out []json.RawMessage
			for _, item := range allEvents {
				if req.StartTime != nil && !item.ts.After(*req.StartTime) {
					continue
				}
				if req.EndTime != nil && !item.ts.Before(*req.EndTime) {
					continue
				}
				out = append(out, item.raw)
			}
			return onepassword.ListAuditEventsResponse{
				Results:    out,
				ServerTime: now,
			}, nil
		},
	}

	sink := &stubLogSink{}
	proc := events.NewProcessor(events.ProcessorConfig{
		Mode:   "scoped",
		Vaults: map[string]string{"V_AUTO": "automation"},
	})
	p, err := New(Config{
		Interval:             time.Minute,
		InitialLookback:      time.Hour,
		Overlap:              5 * time.Minute,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          100,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
	}, client, proc, st, sink, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Simulate 48 hours of quiet polls (every hour).
	for step := 0; step < 48; step++ {
		if err := p.PollOnce(context.Background()); err != nil {
			t.Fatalf("PollOnce step %d: %v", step, err)
		}
		now = now.Add(time.Hour)
	}

	if len(sink.records) != 1 || sink.records[0].EventID != "EVT_ALLOW" {
		t.Fatalf("emitted records = %d, want exactly 1 (EVT_ALLOW)", len(sink.records))
	}
	// scan_watermark must have tracked forward across quiet hours while dedup stayed pruned (0 entries).
	if st.DedupSize() != 0 {
		t.Fatalf("expected quiet-period dedup to prune cleanly to 0, got %d", st.DedupSize())
	}
	if !st.LastEventInsertTime().Equal(evTime.Add(time.Second)) {
		t.Fatalf("LastEventInsertTime = %s, want %s", st.LastEventInsertTime(), evTime.Add(time.Second))
	}
}

func TestPollerOTLPOutageBlocksWatermarkUntilRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_1"), 1000)
	if err != nil {
		t.Fatalf("checkpoint.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	evTime := now.Add(-3 * time.Minute)
	ev := rawEventJSON("EVT_1", evTime, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")

	client := &stubEventsClient{
		fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{
				Results:    []json.RawMessage{ev},
				ServerTime: now,
			}, nil
		},
	}

	sink := &stubLogSink{failErr: errors.New("otlp 503")}
	proc := events.NewProcessor(events.ProcessorConfig{Mode: "tenant"})
	p, err := New(Config{
		InitialLookback:      10 * time.Minute,
		Overlap:              5 * time.Minute,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          100,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
	}, client, proc, st, sink, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First poll fails on OTLP 503: scan_watermark must remain at initial_lookback (now - 10m).
	if err := p.PollOnce(context.Background()); err == nil {
		t.Fatalf("expected PollOnce to fail during OTLP outage")
	}
	if !st.ScanWatermark().Equal(now.Add(-10 * time.Minute)) {
		t.Fatalf("scan_watermark advanced during OTLP failure: %s", st.ScanWatermark())
	}

	// OTLP recovers: next poll delivers EVT_1 and advances scan_watermark.
	sink.failErr = nil
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after recovery: %v", err)
	}
	if len(sink.records) != 1 || sink.records[0].EventID != "EVT_1" {
		t.Fatalf("expected EVT_1 delivered after recovery, got %d", len(sink.records))
	}
	if !st.ScanWatermark().Equal(now.Add(-2 * time.Minute)) {
		t.Fatalf("scan_watermark after recovery = %s, want %s", st.ScanWatermark(), now.Add(-2*time.Minute))
	}
}

func TestPollerPartialAckRestart(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var page []json.RawMessage
	for i, id := range []string{"A", "B", "C", "D", "E"} {
		page = append(page, rawEventJSON(id, now.Add(-4*time.Minute+time.Duration(i)*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"))
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: now}, nil
	}}
	partial, err := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{
		PartialSuccess: &collectorlogspb.ExportLogsPartialSuccess{RejectedLogRecords: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		batchSize     int
		beforeFailure []int // 200 carries a partial acknowledgement; 204 accepts the whole request.
		want          []string
	}{
		{"chunks", 2, []int{200}, []string{"C", "D", "E"}},
		{"split", 4, []int{413, 200}, []string{"C", "D", "E"}},
		{"nested split", 4, []int{400, 200, 413, 204}, []string{"D", "E"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				i := int(requests.Add(1)) - 1
				if i >= len(tc.beforeFailure) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				status := tc.beforeFailure[i]
				w.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = w.Write(partial)
				}
			}))
			defer srv.Close()
			exporter, err := otlp.NewLogExporter(otlp.LogExporterConfig{Endpoint: srv.URL, BatchSize: tc.batchSize, MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			poll := func(sink LogSink) error {
				st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_1"), 1000)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				p, err := New(Config{InitialLookback: 10 * time.Minute, Clock: func() time.Time { return now }}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, nil)
				if err != nil {
					t.Fatal(err)
				}
				return p.PollOnce(t.Context())
			}
			if err := poll(exporter); err == nil || int(requests.Load()) != len(tc.beforeFailure)+1 {
				t.Fatalf("expected failure at 503, got %v after %d requests", err, requests.Load())
			}
			recovered := &stubLogSink{}
			if err := poll(recovered); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, rec := range recovered.records {
				got = append(got, rec.EventID)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("retried IDs after restart = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPollerAdaptiveSliceHalvingOnPageToken400AndBackfill(t *testing.T) {
	dir := t.TempDir()
	st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_1"), 1000)
	if err != nil {
		t.Fatalf("checkpoint.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	st.ForceScanWatermark(now.Add(-4 * time.Hour))

	evTS := now.Add(-3 * time.Hour)
	expiredOnce := false
	client := &stubEventsClient{
		fn: func(_ context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			if req.PageToken == "tok-expire" && !expiredOnce {
				expiredOnce = true
				return onepassword.ListAuditEventsResponse{}, &onepassword.APIError{
					StatusCode: http.StatusBadRequest,
					Code:       "invalid_argument",
				}
			}
			inWindow := (req.StartTime == nil || evTS.After(*req.StartTime)) &&
				(req.EndTime == nil || evTS.Before(*req.EndTime))
			if !expiredOnce && req.PageToken == "" {
				return onepassword.ListAuditEventsResponse{
					Results:       []json.RawMessage{rawEventJSON("EVT_SLICE", evTS, "vault-item-usage", "vault-item.fetch", "V1", "U")},
					NextPageToken: "tok-expire",
					ServerTime:    now,
				}, nil
			}
			var results []json.RawMessage
			if inWindow {
				results = []json.RawMessage{rawEventJSON("EVT_SLICE", evTS, "vault-item-usage", "vault-item.fetch", "V1", "U")}
			}
			return onepassword.ListAuditEventsResponse{
				Results:    results,
				ServerTime: now,
			}, nil
		},
	}

	sink := &stubLogSink{}
	proc := events.NewProcessor(events.ProcessorConfig{Mode: "tenant"})
	p, err := New(Config{
		Overlap:              5 * time.Minute,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          100,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
	}, client, proc, st, sink, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First PollOnce hits 400 on page_token and halves sliceDuration from 1h to 30m.
	if err := p.PollOnce(context.Background()); err == nil {
		t.Fatalf("expected page_token 400 error on first attempt")
	}
	if p.sliceDuration != 30*time.Minute {
		t.Fatalf("sliceDuration = %s, want 30m", p.sliceDuration)
	}

	// Second PollOnce drains cleanly without duplicating EVT_SLICE!
	if err := p.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after slice halving: %v", err)
	}
	if len(sink.records) != 1 {
		t.Fatalf("delivered = %d, want 1 deduplicated event", len(sink.records))
	}

	// Backfill runs ephemerally without modifying checkpoint watermark.
	wmBefore := st.ScanWatermark()
	bfSummary, err := p.Backfill(context.Background(), now.Add(-3*time.Hour-5*time.Minute), now.Add(-2*time.Hour-5*time.Minute), false)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if bfSummary.Slices != 1 || bfSummary.Emitted != 1 {
		t.Fatalf("Backfill summary = %+v", bfSummary)
	}
	if !st.ScanWatermark().Equal(wmBefore) {
		t.Fatalf("Backfill mutated checkpoint watermark: %s -> %s", wmBefore, st.ScanWatermark())
	}
}

func TestBackfillSliceRetry(t *testing.T) {
	since := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	before := since.Add(2 * time.Minute)
	refused := &onepassword.APIError{StatusCode: http.StatusBadRequest, Code: "invalid_argument"}
	forbidden := &onepassword.APIError{StatusCode: http.StatusForbidden, Code: "permission_denied"}
	const next = "next"
	type step struct {
		query string
		more  bool
		err   error
	}
	wide := step{query: "0s..2m0s", more: true}
	narrow := step{query: "0s..1m0s", more: true}
	rejectedPage := step{query: next, err: refused}
	morePages := step{query: next, more: true}
	for _, tc := range []struct {
		name       string
		steps      []step
		wantSlices int
		wantErr    error
		wantCap    bool
	}{
		{"recovers at one minute", []step{wide, rejectedPage, {query: narrow.query}, {query: "1m0s..2m0s"}}, 2, nil, false},
		{"refusal at minimum", []step{wide, rejectedPage, narrow, rejectedPage}, 0, refused, false},
		{"page cap at minimum", []step{wide, morePages, narrow, morePages}, 0, nil, true},
		{"non-retryable continuation", []step{wide, {query: next, err: forbidden}}, 0, forbidden, false},
		{"bad request without continuation", []step{{query: wide.query, err: refused}}, 0, refused, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &stubEventsClient{fn: func(_ context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
				query := req.PageToken
				if query == "" && req.StartTime != nil && req.EndTime != nil {
					start := req.StartTime.Sub(since).Round(time.Second)
					end := req.EndTime.Sub(since).Round(time.Second)
					query = fmt.Sprintf("%s..%s", start, end)
				}
				if calls >= len(tc.steps) {
					t.Fatalf("unexpected extra request %q", query)
				}
				want := tc.steps[calls]
				calls++
				if query != want.query {
					t.Fatalf("request %d = %q, want %q", calls, query, want.query)
				}
				var resp onepassword.ListAuditEventsResponse
				if want.more {
					resp.NextPageToken = next
				}
				return resp, want.err
			}}
			p, err := New(Config{CatchupSliceDuration: 2 * time.Minute, MaxPagesPerSlice: 2}, client,
				events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, &stubLogSink{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			summary, err := p.Backfill(t.Context(), since, before, false)
			if calls < len(tc.steps) {
				t.Fatalf("Backfill stopped before request %q: %v", tc.steps[calls].query, err)
			}
			if tc.wantCap {
				if err == nil || !strings.Contains(err.Error(), "exceeded max_pages_per_slice even at minimum 1m0s") {
					t.Errorf("Backfill error = %v, want page cap at one minute", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Errorf("Backfill error = %v, want %v", err, tc.wantErr)
			}
			if summary.Slices != tc.wantSlices {
				t.Errorf("Backfill completed %d slices, want %d", summary.Slices, tc.wantSlices)
			}
		})
	}
}

func TestPollerPartialAckRecordsMetricsForAllBatchEvents(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	page := []json.RawMessage{
		rawEventJSON("E1", now.Add(-4*time.Minute), "sign-in", "sign-in.evaluate", "V_AUTO", "U"),
		rawEventJSON("E2", now.Add(-3*time.Minute), "vault", "vault.access.grant", "V_AUTO", "U"),
		rawEventJSON("E3", now.Add(-2*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: now}, nil
	}}
	partial, err := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{
		PartialSuccess: &collectorlogspb.ExportLogsPartialSuccess{RejectedLogRecords: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(partial)
	}))
	defer srv.Close()

	reader := sdkmetric.NewManualReader()
	metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

	exporter, err := otlp.NewLogExporter(otlp.LogExporterConfig{
		Endpoint:   srv.URL,
		BatchSize:  10,
		HTTPClient: srv.Client(),
		Metrics:    metrics,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := checkpoint.Open(t.TempDir(), checkpoint.Fingerprint("eu", "CID_1"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	p, err := New(Config{
		InitialLookback: 10 * time.Minute,
		Clock:           func() time.Time { return now },
	}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, exporter, metrics)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PollOnce(t.Context()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	emittedByGroup := map[string]int64{}
	var automationTotal, droppedPartial int64
	var ingestLagCount, syncLagCount uint64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case semconv.EventsEmittedName:
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					ag, _ := dp.Attributes.Value(semconv.ActionGroupKey)
					emittedByGroup[ag.AsString()] += dp.Value
				}
			case semconv.AutomationUsageName:
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					automationTotal += dp.Value
				}
			case semconv.ExportDroppedName:
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					reason, _ := dp.Attributes.Value(semconv.ReasonKey)
					if reason.AsString() == "partial_rejection" {
						droppedPartial += dp.Value
					}
				}
			case semconv.EventIngestLagName:
				for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					ingestLagCount += dp.Count
				}
			case semconv.EventClientSyncLagName:
				for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					syncLagCount += dp.Count
				}
			}
		}
	}

	if emittedByGroup["sign_in"] != 1 || emittedByGroup["vault_access"] != 1 || emittedByGroup["item_read"] != 1 {
		t.Fatalf("events.emitted by action_group = %v, want sign_in=1 vault_access=1 item_read=1", emittedByGroup)
	}
	if automationTotal != 1 {
		t.Fatalf("automation.usage = %d, want 1", automationTotal)
	}
	if ingestLagCount != 3 || syncLagCount != 3 {
		t.Fatalf("lag counts ingest=%d sync=%d, want 3 and 3", ingestLagCount, syncLagCount)
	}
	if droppedPartial != 2 {
		t.Fatalf("export.dropped partial_rejection = %d, want 2", droppedPartial)
	}
}

func TestPollerBackfillPartialAckCountsAcceptedRecords(t *testing.T) {
	since := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	before := since.Add(2 * time.Minute)
	page := []json.RawMessage{
		rawEventJSON("E1", since.Add(10*time.Second), "sign-in", "sign-in.evaluate", "V_AUTO", "U"),
		rawEventJSON("E2", since.Add(20*time.Second), "vault", "vault.access.grant", "V_AUTO", "U"),
		rawEventJSON("E3", since.Add(30*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		rawEventJSON("E4", since.Add(40*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: before}, nil
	}}
	partial, err := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{
		PartialSuccess: &collectorlogspb.ExportLogsPartialSuccess{RejectedLogRecords: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		if calls.Add(1) == 1 {
			_, _ = w.Write(partial)
		}
	}))
	defer srv.Close()

	exporter, err := otlp.NewLogExporter(otlp.LogExporterConfig{
		Endpoint:   srv.URL,
		BatchSize:  3,
		HTTPClient: srv.Client(),
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{CatchupSliceDuration: 10 * time.Minute}, client,
		events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, exporter, nil)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := p.Backfill(t.Context(), since, before, false)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if summary.Fetched != 4 || summary.Emitted != 2 || summary.Dropped != 2 {
		t.Fatalf("BackfillSummary = %+v, want Fetched=4 Emitted=2 Dropped=2", summary)
	}
}

func TestPollerBackfillLogsAndCountsDecodeErrors(t *testing.T) {
	since := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	before := since.Add(2 * time.Minute)
	page := []json.RawMessage{
		json.RawMessage(`"SYNTHETIC_PAYLOAD_CANARY"`),
		rawEventJSON("E1", since.Add(10*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		json.RawMessage(`{"id":12345,"actor":{"name":"SYNTHETIC_ACTOR_CANARY"}}`),
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: before}, nil
	}}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	sink := &stubLogSink{}
	p, err := New(Config{CatchupSliceDuration: 10 * time.Minute, Logger: logger}, client,
		events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, sink, nil)
	if err != nil {
		t.Fatal(err)
	}

	summary, err := p.Backfill(t.Context(), since, before, false)
	if err != nil {
		t.Fatalf("Backfill unexpected error: %v", err)
	}
	if len(sink.records) != 1 || sink.records[0].EventID != "E1" {
		t.Fatalf("emitted records = %+v, want [E1]", sink.records)
	}

	rawSummary, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	var got map[string]int
	if err := json.Unmarshal(rawSummary, &got); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if got["DecodeErrors"] != 2 {
		t.Fatalf("backfill summary DecodeErrors = %d (summary=%s), want 2", got["DecodeErrors"], rawSummary)
	}
	if got["Slices"] != 1 || got["Fetched"] != 1 || got["Emitted"] != 1 {
		t.Fatalf("backfill summary = %s, want Slices=1 Fetched=1 Emitted=1", rawSummary)
	}

	logs := logBuf.String()
	if strings.Contains(logs, "SYNTHETIC_PAYLOAD_CANARY") || strings.Contains(logs, "SYNTHETIC_ACTOR_CANARY") {
		t.Fatalf("backfill warning leaked raw payload canary: %s", logs)
	}
	var warnCount int
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		if entry.Level == "WARN" && entry.Msg == "failed to decode upstream audit event; skipping malformed record" && entry.Error != "" {
			warnCount++
		}
	}
	if warnCount != 2 {
		t.Fatalf("decode warning count = %d (logs=%s), want 2", warnCount, logs)
	}
}

func TestPollerCheckpointSaveCountAndCrashSafety(t *testing.T) {
	t.Run("one-page live poll saves once", func(t *testing.T) {
		dir := t.TempDir()
		fp := checkpoint.Fingerprint("eu", "CID_SAVE_1")
		st, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		st.ForceScanWatermark(now.Add(-5 * time.Minute))
		if err := st.Save(); err != nil {
			t.Fatalf("initial Save: %v", err)
		}
		savesBefore := st.SaveCount()

		evTime := now.Add(-3 * time.Minute)
		client := &stubEventsClient{
			fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
				return onepassword.ListAuditEventsResponse{
					Results:    []json.RawMessage{rawEventJSON("EVT_1PAGE", evTime, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")},
					ServerTime: now,
				}, nil
			},
		}
		sink := &stubLogSink{}
		p, err := New(Config{
			Interval:             time.Minute,
			Overlap:              5 * time.Minute,
			LateIndexMargin:      2 * time.Minute,
			MaxPageSize:          100,
			MaxPagesPerSlice:     10,
			CatchupSliceDuration: time.Hour,
			Clock:                func() time.Time { return now },
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if got := st.SaveCount() - savesBefore; got != 1 {
			t.Fatalf("1-page live poll SaveCount delta = %d, want 1", got)
		}
		if len(sink.records) != 1 || sink.records[0].EventID != "EVT_1PAGE" {
			t.Fatalf("emitted = %+v, want [EVT_1PAGE]", sink.records)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		st2, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("re-Open: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if !st2.ScanWatermark().Equal(now.Add(-2 * time.Minute)) {
			t.Fatalf("reloaded ScanWatermark = %s, want %s", st2.ScanWatermark(), now.Add(-2*time.Minute))
		}
		if !st2.LastEventInsertTime().Equal(evTime) {
			t.Fatalf("reloaded LastEventInsertTime = %s, want %s", st2.LastEventInsertTime(), evTime)
		}
		if !st2.Has("EVT_1PAGE") {
			t.Fatalf("expected EVT_1PAGE in reloaded dedup")
		}
	})

	t.Run("two-page slice saves mid-slice and once at end of slice", func(t *testing.T) {
		dir := t.TempDir()
		fp := checkpoint.Fingerprint("eu", "CID_SAVE_2")
		st, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		wm0 := now.Add(-10 * time.Minute)
		st.ForceScanWatermark(wm0)
		if err := st.Save(); err != nil {
			t.Fatalf("initial Save: %v", err)
		}
		savesBefore := st.SaveCount()

		ev1Time := now.Add(-4 * time.Minute)
		ev2Time := now.Add(-3 * time.Minute)
		var midSliceSaves uint64
		var midSliceDiskState checkpoint.State

		client := &stubEventsClient{
			fn: func(_ context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
				if req.PageToken == "" {
					return onepassword.ListAuditEventsResponse{
						Results:       []json.RawMessage{rawEventJSON("EVT_P1", ev1Time, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")},
						NextPageToken: "page-2",
						ServerTime:    now,
					}, nil
				}
				if req.PageToken != "page-2" {
					t.Fatalf("unexpected PageToken %q", req.PageToken)
				}
				midSliceSaves = st.SaveCount() - savesBefore
				raw, readErr := os.ReadFile(filepath.Join(dir, "checkpoint.json"))
				if readErr != nil {
					t.Fatalf("read mid-slice checkpoint.json: %v", readErr)
				}
				if unmarshalErr := json.Unmarshal(raw, &midSliceDiskState); unmarshalErr != nil {
					t.Fatalf("unmarshal mid-slice checkpoint.json: %v", unmarshalErr)
				}
				return onepassword.ListAuditEventsResponse{
					Results:    []json.RawMessage{rawEventJSON("EVT_P2", ev2Time, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")},
					ServerTime: now,
				}, nil
			},
		}
		sink := &stubLogSink{}
		p, err := New(Config{
			Interval:             time.Minute,
			Overlap:              5 * time.Minute,
			LateIndexMargin:      2 * time.Minute,
			MaxPageSize:          100,
			MaxPagesPerSlice:     10,
			CatchupSliceDuration: time.Hour,
			Clock:                func() time.Time { return now },
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if midSliceSaves != 1 {
			t.Fatalf("mid-slice SaveCount delta = %d, want 1", midSliceSaves)
		}
		if !midSliceDiskState.ScanWatermark.Equal(wm0) {
			t.Fatalf("mid-slice ScanWatermark on disk = %s, want unchanged %s", midSliceDiskState.ScanWatermark, wm0)
		}
		if len(midSliceDiskState.Dedup) != 1 {
			t.Fatalf("mid-slice dedup len on disk = %d, want 1", len(midSliceDiskState.Dedup))
		}
		if got := st.SaveCount() - savesBefore; got != 2 {
			t.Fatalf("2-page slice total SaveCount delta = %d, want 2", got)
		}
		if len(sink.records) != 2 {
			t.Fatalf("emitted count = %d, want 2", len(sink.records))
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		st2, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("re-Open: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if !st2.ScanWatermark().Equal(now.Add(-2 * time.Minute)) {
			t.Fatalf("reloaded ScanWatermark = %s, want %s", st2.ScanWatermark(), now.Add(-2*time.Minute))
		}
		if !st2.Has("EVT_P1") || !st2.Has("EVT_P2") {
			t.Fatalf("expected both EVT_P1 and EVT_P2 in reloaded dedup")
		}
	})

	t.Run("export failure saves acked dedup without advancing watermark", func(t *testing.T) {
		dir := t.TempDir()
		fp := checkpoint.Fingerprint("eu", "CID_SAVE_ERR")
		st, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		wm0 := now.Add(-10 * time.Minute)
		st.ForceScanWatermark(wm0)
		if err := st.Save(); err != nil {
			t.Fatalf("initial Save: %v", err)
		}
		savesBefore := st.SaveCount()

		client := &stubEventsClient{
			fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
				return onepassword.ListAuditEventsResponse{
					Results: []json.RawMessage{
						rawEventJSON("EVT_ACKED", now.Add(-4*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
						rawEventJSON("EVT_FAILED", now.Add(-3*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
					},
					ServerTime: now,
				}, nil
			},
		}
		partialSink := &partialFailLogSink{failErr: errors.New("otlp 503")}
		p, err := New(Config{
			Interval:             time.Minute,
			Overlap:              5 * time.Minute,
			LateIndexMargin:      2 * time.Minute,
			MaxPageSize:          100,
			MaxPagesPerSlice:     10,
			CatchupSliceDuration: time.Hour,
			Clock:                func() time.Time { return now },
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, partialSink, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err == nil {
			t.Fatalf("expected PollOnce to fail on export error")
		}
		if got := st.SaveCount() - savesBefore; got != 1 {
			t.Fatalf("export-failure SaveCount delta = %d, want 1", got)
		}
		if !st.ScanWatermark().Equal(wm0) {
			t.Fatalf("ScanWatermark advanced on export failure: got %s, want %s", st.ScanWatermark(), wm0)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		st2, err := checkpoint.Open(dir, fp, 1000)
		if err != nil {
			t.Fatalf("re-Open: %v", err)
		}
		defer func() { _ = st2.Close() }()
		if !st2.ScanWatermark().Equal(wm0) {
			t.Fatalf("reloaded ScanWatermark = %s, want %s", st2.ScanWatermark(), wm0)
		}
		if !st2.Has("EVT_ACKED") {
			t.Fatalf("expected ACKed event EVT_ACKED in reloaded dedup")
		}
		if st2.Has("EVT_FAILED") {
			t.Fatalf("unexpected failed event EVT_FAILED in reloaded dedup")
		}
	})
}

type partialFailLogSink struct {
	failErr error
}

func (s *partialFailLogSink) ExportBatch(_ context.Context, records []*events.LogRecord) (otlp.ExportResult, error) {
	return otlp.ExportResult{Accepted: records[:1]}, s.failErr
}

func TestPollOnceSurfacesCheckpointSaveErrorAfterExportFailure(t *testing.T) {
	dir := t.TempDir()
	fp := checkpoint.Fingerprint("eu", "CID_SAVE_FAIL")
	st, err := checkpoint.Open(dir, fp, 1000)
	if err != nil {
		t.Fatalf("checkpoint.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = st.Close()
	})

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	wm0 := now.Add(-10 * time.Minute)
	st.ForceScanWatermark(wm0)
	if err := st.Save(); err != nil {
		t.Fatalf("initial Save: %v", err)
	}

	// Make state directory read-only so Save() fails when persisting post-export dedup.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod 0o500: %v", err)
	}

	client := &stubEventsClient{
		fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{
				Results: []json.RawMessage{
					rawEventJSON("EVT_ACKED", now.Add(-4*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
					rawEventJSON("EVT_FAILED", now.Add(-3*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
				},
				ServerTime: now,
			}, nil
		},
	}

	exportErr := fmt.Errorf("otlp export: %w", context.DeadlineExceeded)
	partialSink := &partialFailLogSink{failErr: exportErr}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	reader := sdkmetric.NewManualReader()
	metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

	p, err := New(Config{
		Interval:             time.Minute,
		Overlap:              5 * time.Minute,
		LateIndexMargin:      2 * time.Minute,
		MaxPageSize:          100,
		MaxPagesPerSlice:     10,
		CatchupSliceDuration: time.Hour,
		Clock:                func() time.Time { return now },
		Logger:               logger,
	}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, partialSink, metrics)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = p.PollOnce(t.Context())
	if err == nil {
		t.Fatalf("expected PollOnce to fail")
	}
	if !errors.Is(err, exportErr) {
		t.Fatalf("PollOnce error = %v, want underlying export error %v", err, exportErr)
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("PollOnce error = %v, want checkpoint save permission error surfaced", err)
	}
	if !st.ScanWatermark().Equal(wm0) {
		t.Fatalf("ScanWatermark advanced on export failure: got %s, want %s", st.ScanWatermark(), wm0)
	}

	var warnFound bool
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
			Error string `json:"error"`
		}
		if uErr := json.Unmarshal([]byte(line), &entry); uErr != nil {
			t.Fatalf("unmarshal log line %q: %v", line, uErr)
		}
		if entry.Level == "WARN" &&
			strings.Contains(strings.ToLower(entry.Msg), "dedup") &&
			strings.Contains(strings.ToLower(entry.Msg), "replay") &&
			entry.Error != "" {
			warnFound = true
		}
	}
	if !warnFound {
		t.Fatalf("expected WARN log about dedup save failure and replay risk, got: %s", logBuf.String())
	}

	var rm metricdata.ResourceMetrics
	if cErr := reader.Collect(t.Context(), &rm); cErr != nil {
		t.Fatalf("Collect: %v", cErr)
	}
	errByType := map[string]int64{}
	var durationTimeoutCount uint64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case semconv.IoM7kniExporterCollectorErrorsName:
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					et, _ := dp.Attributes.Value("error.type")
					errByType[et.AsString()] += dp.Value
				}
			case semconv.IoM7kniExporterCollectorDurationName:
				for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					et, _ := dp.Attributes.Value("error.type")
					if et.AsString() == telemetry.ErrorTypeTimeout {
						durationTimeoutCount += dp.Count
					}
				}
			}
		}
	}
	if durationTimeoutCount != 1 {
		t.Fatalf("collector duration timeout count = %d, want 1", durationTimeoutCount)
	}
	if errByType[telemetry.ErrorTypeTimeout] != 1 || errByType[telemetry.ErrorTypeOther] != 1 {
		t.Fatalf("collector errors by type = %v, want timeout=1 _OTHER=1", errByType)
	}
}

func TestBackfillDryRun(t *testing.T) {
	since := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	before := since.Add(2 * time.Minute)
	page := []json.RawMessage{
		rawEventJSON("E_ALLOW_1", since.Add(10*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		rawEventJSON("E_ALLOW_1", since.Add(10*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		rawEventJSON("E_EXCL_1", since.Add(20*time.Second), "vault-item-usage", "vault-item.fetch", "V_PERS", "P"),
		json.RawMessage(`{"id":123}`),
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: before}, nil
	}}
	proc := events.NewProcessor(events.ProcessorConfig{
		Mode:   "scoped",
		Vaults: map[string]string{"V_AUTO": "automation"},
	})
	p, err := New(Config{CatchupSliceDuration: 10 * time.Minute, Logger: slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil))}, client, proc, nil, nil, nil)
	if err != nil {
		t.Fatalf("New with nil sink: %v", err)
	}

	summary, err := p.Backfill(t.Context(), since, before, true)
	if err != nil {
		t.Fatalf("Backfill dry-run: %v", err)
	}
	if !summary.DryRun || summary.Slices != 1 || summary.Fetched != 2 || summary.Emitted != 0 || summary.WouldEmit != 1 || summary.Excluded != 1 || summary.Dropped != 0 || summary.DecodeErrors != 1 {
		t.Fatalf("unexpected dry-run summary: %+v", summary)
	}

	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if got["DryRun"] != true || got["WouldEmit"] != float64(1) || got["Emitted"] != float64(0) {
		t.Fatalf("dry-run JSON = %s, want DryRun=true WouldEmit=1 Emitted=0", raw)
	}

	// Empty dry-run still renders DryRun=true and WouldEmit=0 explicitly.
	emptyClient := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{ServerTime: before}, nil
	}}
	pEmpty, err := New(Config{CatchupSliceDuration: 10 * time.Minute}, emptyClient, proc, nil, nil, nil)
	if err != nil {
		t.Fatalf("New empty: %v", err)
	}
	emptySummary, err := pEmpty.Backfill(t.Context(), since, before, true)
	if err != nil {
		t.Fatalf("empty Backfill dry-run: %v", err)
	}
	emptyRaw, err := json.Marshal(emptySummary)
	if err != nil {
		t.Fatalf("marshal empty summary: %v", err)
	}
	if !strings.Contains(string(emptyRaw), `"WouldEmit":0`) || !strings.Contains(string(emptyRaw), `"DryRun":true`) {
		t.Fatalf("empty dry-run JSON = %s, want explicit DryRun=true and WouldEmit=0", emptyRaw)
	}
}

func TestBackfillRateLimitPacing(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	since := now.Add(-2 * time.Minute)
	before := now

	t.Run("paces between pages and slices with clamped wait and skips trailing sleep", func(t *testing.T) {
		var step int
		client := &stubEventsClient{fn: func(_ context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			step++
			switch step {
			case 1:
				// Slice 1 page 1: low remaining with reset beyond maxRateLimitWait -> clamped sleep 30s before page 2.
				return onepassword.ListAuditEventsResponse{
					NextPageToken: "p2",
					RateLimit:     onepassword.RateLimit{Present: true, Remaining: rateLimitLowWater - 1, Reset: now.Add(2 * time.Minute)},
				}, nil
			case 2:
				// Slice 1 page 2: low remaining with 8s until reset, more slices remain -> sleep 8s before slice 2.
				if req.PageToken != "p2" {
					t.Fatalf("step 2 PageToken = %q, want p2", req.PageToken)
				}
				return onepassword.ListAuditEventsResponse{
					RateLimit: onepassword.RateLimit{Present: true, Remaining: 1, Reset: now.Add(8 * time.Second)},
				}, nil
			case 3:
				// Slice 2 (final slice): remaining >= low water -> no sleep, and even if low, final slice must not sleep.
				return onepassword.ListAuditEventsResponse{
					RateLimit: onepassword.RateLimit{Present: true, Remaining: 0, Reset: now.Add(20 * time.Second)},
				}, nil
			default:
				t.Fatalf("unexpected step %d", step)
				return onepassword.ListAuditEventsResponse{}, nil
			}
		}}

		var sleeps []time.Duration
		p, err := New(Config{
			CatchupSliceDuration: time.Minute,
			MaxPagesPerSlice:     5,
			Clock:                func() time.Time { return now },
			Sleep: func(_ context.Context, d time.Duration) error {
				sleeps = append(sleeps, d)
				return nil
			},
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, &stubLogSink{}, nil)
		if err != nil {
			t.Fatal(err)
		}

		summary, err := p.Backfill(t.Context(), since, before, false)
		if err != nil {
			t.Fatalf("Backfill: %v", err)
		}
		if summary.Slices != 2 {
			t.Fatalf("Slices = %d, want 2", summary.Slices)
		}
		wantSleeps := []time.Duration{maxRateLimitWait, 8 * time.Second}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("sleeps = %v, want %v", sleeps, wantSleeps)
		}
	})

	t.Run("does not sleep when headroom is at or above threshold", func(t *testing.T) {
		var step int
		client := &stubEventsClient{fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			step++
			rl := onepassword.RateLimit{Present: true, Remaining: rateLimitLowWater, Reset: now.Add(15 * time.Second)}
			if step == 1 {
				return onepassword.ListAuditEventsResponse{NextPageToken: "p2", RateLimit: rl}, nil
			}
			return onepassword.ListAuditEventsResponse{RateLimit: rl}, nil
		}}

		var sleeps int
		p, err := New(Config{
			CatchupSliceDuration: time.Minute,
			MaxPagesPerSlice:     5,
			Clock:                func() time.Time { return now },
			Sleep: func(_ context.Context, _ time.Duration) error {
				sleeps++
				return nil
			},
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, &stubLogSink{}, nil)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := p.Backfill(t.Context(), since, before, false); err != nil {
			t.Fatalf("Backfill: %v", err)
		}
		if sleeps != 0 {
			t.Fatalf("sleeps = %d, want 0 when Remaining == %d", sleeps, rateLimitLowWater)
		}
	})

	t.Run("respects context cancellation during rate-limit sleep", func(t *testing.T) {
		client := &stubEventsClient{fn: func(_ context.Context, _ onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{
				NextPageToken: "p2",
				RateLimit:     onepassword.RateLimit{Present: true, Remaining: 0, Reset: now.Add(10 * time.Second)},
			}, nil
		}}

		ctx, cancel := context.WithCancel(t.Context())
		p, err := New(Config{
			CatchupSliceDuration: time.Minute,
			MaxPagesPerSlice:     5,
			Clock:                func() time.Time { return now },
			Sleep: func(c context.Context, _ time.Duration) error {
				cancel()
				return c.Err()
			},
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, &stubLogSink{}, nil)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := p.Backfill(ctx, since, before, false); !errors.Is(err, context.Canceled) {
			t.Fatalf("Backfill error = %v, want context.Canceled", err)
		}
	})
}

func TestPollerOverlapDedupSkipsProjectionAndPreservesWatermarkAndErrorHandling(t *testing.T) {
	collectMetrics := func(t *testing.T, reader *sdkmetric.ManualReader) (fetched int64, decodeErrs int64) {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &rm); err != nil {
			t.Fatalf("Collect metrics: %v", err)
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch m.Name {
				case semconv.EventsFetchedName:
					for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
						fetched += dp.Value
					}
				case semconv.IoM7kniExporterCollectorErrorsName:
					for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
						et, _ := dp.Attributes.Value("error.type")
						if et.AsString() == telemetry.ErrorTypeDecode {
							decodeErrs += dp.Value
						}
					}
				}
			}
		}
		return fetched, decodeErrs
	}

	t.Run("overlap duplicates skip full projection and advance watermark", func(t *testing.T) {
		dir := t.TempDir()
		st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_DEDUP_SKIP"), 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		st.ForceScanWatermark(now.Add(-5 * time.Minute))
		st.Record("EVT_DUP_MALFORMED", now.Add(-4*time.Minute))
		st.Record("EVT_DUP_OK", now.Add(-3*time.Minute))

		dupLatestTS := now.Add(-90 * time.Second)
		page := []json.RawMessage{
			json.RawMessage(fmt.Sprintf(`{"id":" EVT_DUP_MALFORMED ","insert_time":%q,"actor":123}`, dupLatestTS.Format(time.RFC3339Nano))),
			rawEventJSON("EVT_DUP_OK", now.Add(-3*time.Minute), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
			rawEventJSON("EVT_NEW", now.Add(-150*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		}
		client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{Results: page, ServerTime: now}, nil
		}}

		reader := sdkmetric.NewManualReader()
		metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
		if err != nil {
			t.Fatalf("telemetry.New: %v", err)
		}
		t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		sink := &stubLogSink{}
		p, err := New(Config{
			Overlap:         5 * time.Minute,
			LateIndexMargin: 2 * time.Minute,
			Clock:           func() time.Time { return now },
			Logger:          logger,
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, metrics)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if len(sink.records) != 1 || sink.records[0].EventID != "EVT_NEW" {
			t.Fatalf("emitted = %+v, want [EVT_NEW]", sink.records)
		}
		if logBuf.Len() != 0 {
			t.Fatalf("expected zero warnings when duplicate malformed nested body is skipped, got: %s", logBuf.String())
		}
		fetched, decodeErrs := collectMetrics(t, reader)
		if fetched != 1 || decodeErrs != 0 {
			t.Fatalf("metrics fetched=%d decodeErrs=%d, want 1 and 0", fetched, decodeErrs)
		}
		if !st.LastEventInsertTime().Equal(dupLatestTS) {
			t.Fatalf("LastEventInsertTime = %s, want %s", st.LastEventInsertTime(), dupLatestTS)
		}
		if !st.ScanWatermark().Equal(dupLatestTS) {
			t.Fatalf("ScanWatermark = %s, want %s", st.ScanWatermark(), dupLatestTS)
		}
	})

	t.Run("duplicate-only page advances watermark and last event insert time", func(t *testing.T) {
		dir := t.TempDir()
		st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_DUP_ONLY"), 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		st.ForceScanWatermark(now.Add(-5 * time.Minute))
		st.RecordEventInsertTime(now.Add(-4 * time.Minute))
		st.Record("EVT_DUP_ONLY", now.Add(-4*time.Minute))

		dupTS := now.Add(-60 * time.Second)
		client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{
				Results:    []json.RawMessage{rawEventJSON("EVT_DUP_ONLY", dupTS, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U")},
				ServerTime: now,
			}, nil
		}}

		reader := sdkmetric.NewManualReader()
		metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
		if err != nil {
			t.Fatalf("telemetry.New: %v", err)
		}
		t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

		sink := &stubLogSink{}
		p, err := New(Config{
			Overlap:         5 * time.Minute,
			LateIndexMargin: 2 * time.Minute,
			Clock:           func() time.Time { return now },
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, metrics)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if len(sink.records) != 0 {
			t.Fatalf("emitted = %d, want 0", len(sink.records))
		}
		fetched, decodeErrs := collectMetrics(t, reader)
		if fetched != 0 || decodeErrs != 0 {
			t.Fatalf("metrics fetched=%d decodeErrs=%d, want 0 and 0", fetched, decodeErrs)
		}
		if !st.LastEventInsertTime().Equal(dupTS) {
			t.Fatalf("LastEventInsertTime = %s, want %s", st.LastEventInsertTime(), dupTS)
		}
		if !st.ScanWatermark().Equal(dupTS) {
			t.Fatalf("ScanWatermark = %s, want %s", st.ScanWatermark(), dupTS)
		}
	})

	t.Run("first-sight valid header with malformed nested body still errors without advancing maxInsert", func(t *testing.T) {
		dir := t.TempDir()
		st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_BAD_NESTED"), 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		st.ForceScanWatermark(now.Add(-10 * time.Minute))

		goodTS := now.Add(-3 * time.Minute)
		badTS := now.Add(-30 * time.Second)
		page := []json.RawMessage{
			rawEventJSON("EVT_GOOD", goodTS, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
			json.RawMessage(fmt.Sprintf(`{"id":"EVT_BAD_NESTED","insert_time":%q,"targets":"not-an-array"}`, badTS.Format(time.RFC3339Nano))),
		}
		client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{Results: page, ServerTime: now}, nil
		}}

		reader := sdkmetric.NewManualReader()
		metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
		if err != nil {
			t.Fatalf("telemetry.New: %v", err)
		}
		t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		sink := &stubLogSink{}
		p, err := New(Config{
			Overlap:         5 * time.Minute,
			LateIndexMargin: 2 * time.Minute,
			Clock:           func() time.Time { return now },
			Logger:          logger,
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, metrics)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if len(sink.records) != 1 || sink.records[0].EventID != "EVT_GOOD" {
			t.Fatalf("emitted = %+v, want [EVT_GOOD]", sink.records)
		}
		if st.Has("EVT_BAD_NESTED") {
			t.Fatalf("malformed nested record must not be added to dedup store")
		}
		if !st.LastEventInsertTime().Equal(goodTS) {
			t.Fatalf("LastEventInsertTime = %s, want %s (must not advance to bad record %s)", st.LastEventInsertTime(), goodTS, badTS)
		}
		if !st.ScanWatermark().Equal(now.Add(-2 * time.Minute)) {
			t.Fatalf("ScanWatermark = %s, want safe_head %s", st.ScanWatermark(), now.Add(-2*time.Minute))
		}
		fetched, decodeErrs := collectMetrics(t, reader)
		if fetched != 1 || decodeErrs != 1 {
			t.Fatalf("metrics fetched=%d decodeErrs=%d, want 1 and 1", fetched, decodeErrs)
		}
		if !strings.Contains(logBuf.String(), "failed to decode upstream audit event; skipping malformed record") {
			t.Fatalf("expected decode warning log, got: %s", logBuf.String())
		}
	})

	t.Run("empty or whitespace id bypasses dedup and falls through to Process", func(t *testing.T) {
		dir := t.TempDir()
		st, err := checkpoint.Open(dir, checkpoint.Fingerprint("eu", "CID_EMPTY_ID"), 1000)
		if err != nil {
			t.Fatalf("checkpoint.Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
		st.ForceScanWatermark(now.Add(-5 * time.Minute))

		ts1 := now.Add(-90 * time.Second)
		ts2 := now.Add(-80 * time.Second)
		page := []json.RawMessage{
			rawEventJSON("   ", ts1, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
			rawEventJSON("", ts2, "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		}
		client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
			return onepassword.ListAuditEventsResponse{Results: page, ServerTime: now}, nil
		}}

		reader := sdkmetric.NewManualReader()
		metrics, err := telemetry.New(t.Context(), telemetry.Config{Region: "eu", Reader: reader})
		if err != nil {
			t.Fatalf("telemetry.New: %v", err)
		}
		t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

		sink := &stubLogSink{}
		p, err := New(Config{
			Overlap:         5 * time.Minute,
			LateIndexMargin: 2 * time.Minute,
			Clock:           func() time.Time { return now },
		}, client, events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), st, sink, metrics)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		if err := p.PollOnce(t.Context()); err != nil {
			t.Fatalf("PollOnce: %v", err)
		}
		if len(sink.records) != 2 {
			t.Fatalf("emitted = %d, want 2", len(sink.records))
		}
		fetched, decodeErrs := collectMetrics(t, reader)
		if fetched != 2 || decodeErrs != 0 {
			t.Fatalf("metrics fetched=%d decodeErrs=%d, want 2 and 0", fetched, decodeErrs)
		}
		if !st.LastEventInsertTime().Equal(ts2) {
			t.Fatalf("LastEventInsertTime = %s, want %s", st.LastEventInsertTime(), ts2)
		}
	})
}

func TestPollerBackfillDedupBeforeProjectionAndDecodeErrors(t *testing.T) {
	since := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	before := since.Add(2 * time.Minute)
	page := []json.RawMessage{
		rawEventJSON("BF_1", since.Add(10*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		// Duplicate of BF_1 with malformed nested payload: must skip before Process (no decode error).
		json.RawMessage(fmt.Sprintf(`{"id":" BF_1 ","insert_time":%q,"targets":"bad"}`, since.Add(10*time.Second).Format(time.RFC3339Nano))),
		// First-sight valid header with malformed nested payload: must fail Process, count DecodeErrors, and NOT poison seen.
		json.RawMessage(fmt.Sprintf(`{"id":"BF_BAD_NESTED","insert_time":%q,"actor":123}`, since.Add(20*time.Second).Format(time.RFC3339Nano))),
		// Subsequent valid event with the same ID must still be emitted because seen was not poisoned.
		rawEventJSON("BF_BAD_NESTED", since.Add(25*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		// Whitespace/empty IDs bypass dedup.
		rawEventJSON("  ", since.Add(30*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
		rawEventJSON("", since.Add(35*time.Second), "vault-item-usage", "vault-item.fetch", "V_AUTO", "U"),
	}
	client := &stubEventsClient{fn: func(context.Context, onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error) {
		return onepassword.ListAuditEventsResponse{Results: page, ServerTime: before}, nil
	}}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	sink := &stubLogSink{}
	p, err := New(Config{CatchupSliceDuration: 10 * time.Minute, Logger: logger}, client,
		events.NewProcessor(events.ProcessorConfig{Mode: "tenant"}), nil, sink, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	summary, err := p.Backfill(t.Context(), since, before, false)
	if err != nil {
		t.Fatalf("Backfill: %v", err)
	}
	if summary.Fetched != 4 || summary.Emitted != 4 || summary.DecodeErrors != 1 {
		t.Fatalf("summary = %+v, want Fetched=4 Emitted=4 DecodeErrors=1", summary)
	}
	var gotIDs []string
	for _, rec := range sink.records {
		gotIDs = append(gotIDs, rec.EventID)
	}
	wantIDs := []string{"BF_1", "BF_BAD_NESTED", "", ""}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("emitted IDs = %v, want %v", gotIDs, wantIDs)
	}

	var warnCount int
	for line := range strings.SplitSeq(strings.TrimSpace(logBuf.String()), "\n") {
		if line != "" {
			warnCount++
		}
	}
	if warnCount != 1 {
		t.Fatalf("warn count = %d (logs=%s), want 1", warnCount, logBuf.String())
	}
}
