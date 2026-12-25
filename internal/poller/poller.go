// Package poller implements the single-loop synchronous 1Password Events API v3
// poller with bounded time-sliced catch-up, quiet-period scan_watermark
// advancement, overlap deduplication, and bounded backfill replay.
package poller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/rknightion/1password2otel/internal/checkpoint"
	"github.com/rknightion/1password2otel/internal/events"
	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/otlp"
	"github.com/rknightion/1password2otel/internal/telemetry"
)

const (
	retentionLimit     = 120 * 24 * time.Hour
	retentionSafetyPad = time.Minute
	minSliceDuration   = time.Minute
	maxRateLimitWait   = 30 * time.Second
	rateLimitLowWater  = 30
	baseErrorBackoff   = 5 * time.Second
	maxErrorBackoff    = 5 * time.Minute
)

// EventsClient is the upstream Events API v3 list surface needed by Poller.
type EventsClient interface {
	ListAuditEvents(ctx context.Context, req onepassword.ListAuditEventsRequest) (onepassword.ListAuditEventsResponse, error)
}

// LogSink is the synchronous OTLP log export surface needed by Poller.
type LogSink interface {
	ExportBatch(ctx context.Context, records []*events.LogRecord) (otlp.ExportResult, error)
}

// Config configures the Poller.
type Config struct {
	Interval             time.Duration
	InitialLookback      time.Duration
	Overlap              time.Duration
	LateIndexMargin      time.Duration
	MaxPageSize          int
	MaxPagesPerSlice     int
	CatchupSliceDuration time.Duration
	Clock                func() time.Time
	Sleep                func(ctx context.Context, d time.Duration) error
	Logger               *slog.Logger
}

// Poller coordinates upstream polling, scope/privacy processing, synchronous
// OTLP export, and durable checkpoint updates.
type Poller struct {
	cfg           Config
	client        EventsClient
	processor     *events.Processor
	store         *checkpoint.Store
	sink          LogSink
	metrics       *telemetry.Metrics
	logger        *slog.Logger
	clock         func() time.Time
	sleep         func(ctx context.Context, d time.Duration) error
	sliceDuration time.Duration
}

// New constructs a Poller.
func New(
	cfg Config,
	client EventsClient,
	processor *events.Processor,
	store *checkpoint.Store,
	sink LogSink,
	metrics *telemetry.Metrics,
) (*Poller, error) {
	if client == nil {
		return nil, errors.New("poller: client is required")
	}
	if processor == nil {
		return nil, errors.New("poller: processor is required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 60 * time.Second
	}
	if cfg.InitialLookback <= 0 {
		cfg.InitialLookback = time.Hour
	}
	if cfg.MaxPageSize <= 0 {
		cfg.MaxPageSize = 1000
	}
	if cfg.MaxPagesPerSlice <= 0 {
		cfg.MaxPagesPerSlice = 50
	}
	if cfg.CatchupSliceDuration <= 0 {
		cfg.CatchupSliceDuration = time.Hour
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	slp := cfg.Sleep
	if slp == nil {
		slp = sleepContext
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	p := &Poller{
		cfg:           cfg,
		client:        client,
		processor:     processor,
		store:         store,
		sink:          sink,
		metrics:       metrics,
		logger:        logger,
		clock:         clk,
		sleep:         slp,
		sliceDuration: cfg.CatchupSliceDuration,
	}

	if store != nil && !store.LastEventInsertTime().IsZero() {
		metrics.SetCheckpointTimestamp(store.LastEventInsertTime())
	}
	return p, nil
}

// Run executes the continuous poll loop until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) error {
	if p.store == nil {
		return errors.New("poller: checkpoint store is required for continuous Run")
	}
	if p.sink == nil {
		return errors.New("poller: log sink is required")
	}
	p.logger.Info("starting 1Password Events API v3 poller",
		"interval", p.cfg.Interval.String(),
		"overlap", p.cfg.Overlap.String(),
		"max_page_size", p.cfg.MaxPageSize,
	)

	consecutiveErrors := 0
	for {
		err := p.PollOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}

		var wait time.Duration
		if err != nil {
			consecutiveErrors++
			wait = p.backoffDuration(err, consecutiveErrors)
			p.logger.Warn("poll cycle failed; backing off",
				"consecutive_errors", consecutiveErrors,
				"backoff", wait.Round(time.Millisecond).String(),
				"error", err.Error(),
			)
		} else {
			consecutiveErrors = 0
			wait = p.cfg.Interval
		}

		if sErr := p.sleep(ctx, wait); sErr != nil {
			return nil
		}
	}
}

// PollOnce performs one complete poll cycle (stepping through bounded catch-up
// slices if the checkpoint lags behind safe_head, or one live query when caught up).
func (p *Poller) PollOnce(ctx context.Context) error {
	if p.store == nil {
		return errors.New("poller: checkpoint store is required")
	}
	if p.sink == nil {
		return errors.New("poller: log sink is required")
	}

	startWall := p.clock()
	now := startWall.UTC()

	// Cold-start watermark initialisation.
	if p.store.ScanWatermark().IsZero() {
		lookback := min(p.cfg.InitialLookback, retentionLimit-retentionSafetyPad)
		p.store.ForceScanWatermark(now.Add(-lookback))
		if err := p.store.Save(); err != nil {
			p.recordCollection(ctx, startWall, err)
			return err
		}
	}

	// 120-day upstream retention gap check.
	oldestRetained := now.Add(-(retentionLimit - retentionSafetyPad))
	if p.store.ScanWatermark().Before(oldestRetained) {
		p.logger.Warn("scan_watermark predates 1Password 120-day retention window; clamping forward",
			"previous_watermark", p.store.ScanWatermark().Format(time.RFC3339),
			"clamped_watermark", oldestRetained.Format(time.RFC3339),
		)
		p.metrics.RecordRetentionGap(ctx)
		p.store.ForceScanWatermark(oldestRetained)
		if err := p.store.Save(); err != nil {
			p.recordCollection(ctx, startWall, err)
			return err
		}
	}

	// Step through bounded slices while lagging behind safe_head, then run a live poll.
	const maxSlicesPerTick = 24
	for slicesDone := 0; slicesDone < maxSlicesPerTick; slicesDone++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		now = p.clock().UTC()
		safeHead := now.Add(-p.cfg.LateIndexMargin)
		wm := p.store.ScanWatermark()
		lag := safeHead.Sub(wm)
		catchUp := lag > p.sliceDuration

		var sliceEnd *time.Time
		if catchUp {
			end := wm.Add(p.sliceDuration)
			if end.After(safeHead) {
				end = safeHead
			}
			sliceEnd = &end
			p.metrics.SetStreamCaughtUp(false)
		}

		err := p.pollSlice(ctx, wm, sliceEnd, catchUp)
		if err != nil {
			p.metrics.SetStreamCaughtUp(false)
			p.recordCollection(ctx, startWall, err)
			return err
		}

		// Gently restore slice duration toward configured default after clean slices.
		if p.sliceDuration < p.cfg.CatchupSliceDuration {
			p.sliceDuration = min(p.sliceDuration*2, p.cfg.CatchupSliceDuration)
		}

		if !catchUp {
			p.metrics.SetStreamCaughtUp(true)
			p.metrics.SetLastSuccess(telemetry.CollectorAuditEvents, p.clock().UTC())
			p.recordCollection(ctx, startWall, nil)
			return nil
		}
	}

	// Still catching up after maxSlicesPerTick; mark poll success so PollStale
	// does not fire while IngestionLagHigh / stream_caught_up=0 tracks catch-up.
	p.metrics.SetStreamCaughtUp(false)
	p.metrics.SetLastSuccess(telemetry.CollectorAuditEvents, p.clock().UTC())
	p.recordCollection(ctx, startWall, nil)
	return nil
}

func (p *Poller) recordCollection(ctx context.Context, start time.Time, err error) {
	p.metrics.RecordCollection(ctx, telemetry.CollectorAuditEvents, p.clock().Sub(start), errorType(err))
}

// errorType prefers the upstream HTTP status, which is bounded.
func errorType(err error) string {
	var apiErr *onepassword.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 {
		return strconv.Itoa(apiErr.StatusCode)
	}
	var oauthErr *onepassword.OAuthError
	if errors.As(err, &oauthErr) && oauthErr.StatusCode >= 400 {
		return strconv.Itoa(oauthErr.StatusCode)
	}
	return telemetry.ErrorType(err)
}

func (p *Poller) pollSlice(ctx context.Context, wm time.Time, sliceEnd *time.Time, catchUp bool) error {
	queryStart := wm.Add(-p.cfg.Overlap)
	// Subtract 1ns so events exactly at queryStart are included by strictly exclusive start_time.
	queryStartExclusive := queryStart.Add(-time.Nanosecond)
	var queryEndExclusive *time.Time
	if sliceEnd != nil {
		t := sliceEnd.Add(time.Nanosecond)
		queryEndExclusive = &t
	}

	var pageToken string
	var maxRawInsert time.Time
	var latestServerTime time.Time

	for page := 0; page < p.cfg.MaxPagesPerSlice; page++ {
		req := onepassword.ListAuditEventsRequest{
			MaxPageSize: p.cfg.MaxPageSize,
		}
		if pageToken != "" {
			req.PageToken = pageToken
		} else {
			req.StartTime = &queryStartExclusive
			req.EndTime = queryEndExclusive
		}

		resp, err := p.client.ListAuditEvents(ctx, req)
		if err != nil {
			var apiErr *onepassword.APIError
			if pageToken != "" && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
				p.metrics.RecordPaginationReset(ctx, "token_expired")
				p.halveSliceDuration()
				p.logger.Warn("page_token rejected mid-slice; halving slice duration for next attempt",
					"new_slice_duration", p.sliceDuration.String(),
				)
			}
			return err
		}

		if resp.RateLimit.Present {
			p.metrics.SetRateLimitRemaining("audit_events", resp.RateLimit.Remaining)
		}
		if !resp.ServerTime.IsZero() {
			latestServerTime = resp.ServerTime
		}

		observed := p.clock().UTC()
		pageMax, exported, err := p.processAndExportPage(ctx, resp.Results, observed)
		if pageMax.After(maxRawInsert) {
			maxRawInsert = pageMax
		}
		if err != nil {
			// Persist any dedup entries from batches already ACKed before the failure,
			// without advancing scan_watermark.
			if saveErr := p.store.Save(); saveErr != nil {
				p.logger.Warn("failed to persist dedup state after export failure; acknowledged records may replay on restart",
					"error", saveErr.Error(),
				)
				p.metrics.RecordCollectorError(ctx, telemetry.CollectorAuditEvents, telemetry.ErrorType(saveErr))
				return errors.Join(err, fmt.Errorf("poller: save checkpoint after export error: %w", saveErr))
			}
			return err
		}

		if resp.NextPageToken == "" {
			// Slice completed cleanly: advance scan_watermark across ALL raw events
			// (including 0-event quiet polls via safe_head).
			serverNow := latestServerTime
			if serverNow.IsZero() {
				serverNow = p.clock().UTC()
			}
			safeHead := serverNow.Add(-p.cfg.LateIndexMargin)

			nextWM := wm
			if maxRawInsert.After(nextWM) {
				nextWM = maxRawInsert
			}
			if catchUp && sliceEnd != nil {
				if sliceEnd.After(nextWM) {
					nextWM = *sliceEnd
				}
			} else if safeHead.After(nextWM) {
				nextWM = safeHead
			}

			p.store.SetScanWatermark(nextWM)
			if maxRawInsert.After(p.store.LastEventInsertTime()) {
				p.store.RecordEventInsertTime(maxRawInsert)
				p.metrics.SetCheckpointTimestamp(maxRawInsert)
			}
			if evicted := p.store.Prune(p.cfg.Overlap); evicted > 0 {
				p.logger.Warn("dedup map exceeded hard cap and evicted oldest entries",
					"evicted", evicted,
					"remaining", p.store.DedupSize(),
				)
			}
			return p.store.Save()
		}

		// Persist intermediate-page dedup progress before fetching the next page;
		// the last page relies on the single end-of-slice save above.
		if exported {
			if err := p.store.Save(); err != nil {
				return err
			}
		}

		pageToken = resp.NextPageToken

		// Proactively pace if upstream rate-limit headroom runs low before the next page.
		if page+1 < p.cfg.MaxPagesPerSlice {
			if sErr := p.paceRateLimit(ctx, resp.RateLimit); sErr != nil {
				return sErr
			}
		}
	}

	// Hit MaxPagesPerSlice with more pages remaining: halve slice duration and retry cleanly.
	p.metrics.RecordPaginationReset(ctx, "slice_halved")
	p.halveSliceDuration()
	p.logger.Warn("slice reached max_pages_per_slice; halving slice duration for next tick",
		"max_pages_per_slice", p.cfg.MaxPagesPerSlice,
		"new_slice_duration", p.sliceDuration.String(),
	)
	return fmt.Errorf("poller: slice exceeded max_pages_per_slice (%d)", p.cfg.MaxPagesPerSlice)
}

func (p *Poller) processAndExportPage(ctx context.Context, rawResults []json.RawMessage, observed time.Time) (time.Time, bool, error) {
	var maxInsert time.Time
	admitted := make([]*events.LogRecord, 0, len(rawResults))
	type dedupItem struct {
		id string
		ts time.Time
	}
	excludedItems := make([]dedupItem, 0)

	for _, raw := range rawResults {
		hdr, err := events.DecodeHeader(raw)
		if err != nil {
			p.logger.Warn("failed to decode upstream audit event; skipping malformed record", "error", err.Error())
			p.metrics.RecordCollectorError(ctx, telemetry.CollectorAuditEvents, telemetry.ErrorTypeDecode)
			continue
		}

		// Overlap deduplication applies to BOTH admitted and excluded events so
		// events.fetched and events.excluded count each raw event once.
		if hdr.EventID != "" && p.store.Has(hdr.EventID) {
			if hdr.InsertTime.After(maxInsert) {
				maxInsert = hdr.InsertTime
			}
			continue
		}

		dec, err := p.processor.Process(raw, observed)
		if err != nil {
			p.logger.Warn("failed to decode upstream audit event; skipping malformed record", "error", err.Error())
			p.metrics.RecordCollectorError(ctx, telemetry.CollectorAuditEvents, telemetry.ErrorTypeDecode)
			continue
		}
		if dec.InsertTime.After(maxInsert) {
			maxInsert = dec.InsertTime
		}

		p.metrics.RecordEventFetched(ctx, dec.MetricCat)
		if !dec.Admitted {
			p.metrics.RecordEventExcluded(ctx, dec.DropReason, dec.MetricCat)
			if dec.EventID != "" {
				ts := dec.InsertTime
				if ts.IsZero() {
					ts = observed
				}
				excludedItems = append(excludedItems, dedupItem{id: dec.EventID, ts: ts})
			}
			continue
		}
		admitted = append(admitted, dec.Record)
	}

	// Commit excluded dedup digests right away so excluded overlap events never recount.
	for _, ex := range excludedItems {
		p.store.Record(ex.id, ex.ts)
	}

	if len(admitted) == 0 {
		return maxInsert, false, nil
	}

	res, err := p.sink.ExportBatch(ctx, admitted)

	// Record per-record metrics for both fully and partially acknowledged batches:
	// OTLP PartialSuccess reports only a rejected count without record identities,
	// so every record in a partial batch is counted rather than guessing a prefix.
	for _, batch := range [][]*events.LogRecord{res.Accepted, res.PartialBatches} {
		for _, rec := range batch {
			p.metrics.RecordEventEmitted(ctx, rec.Category, rec.ActionGroup, rec.ActorType, rec.Outcome)
			if rec.IsAutomationUse {
				p.metrics.RecordAutomationUsage(ctx, rec.VaultAlias, rec.PrincipalAlias, rec.ActionGroup)
			}
			p.metrics.RecordEventLags(ctx, rec.ObservedTime, rec.InsertTime, rec.CreateTime, rec.HasInsertTime, rec.HasCreateTime)
		}
	}
	// A partial acknowledgement is terminal for that request only.
	for _, batch := range [][]*events.LogRecord{res.Accepted, res.PoisonDropped, res.PartialBatches} {
		for _, rec := range batch {
			if rec.EventID != "" {
				ts := rec.InsertTime
				if ts.IsZero() {
					ts = observed
				}
				p.store.Record(rec.EventID, ts)
			}
		}
	}

	if err != nil {
		return maxInsert, false, err
	}
	return maxInsert, true, nil
}

// BackfillSummary reports the outcome of a bounded historical backfill run.
type BackfillSummary struct {
	DryRun       bool
	Slices       int
	Fetched      int
	Emitted      int
	WouldEmit    int
	Excluded     int
	Dropped      int
	DecodeErrors int
}

// MarshalJSON omits DryRun and WouldEmit on live backfill runs for output
// compatibility, and always includes them when DryRun is true.
func (s BackfillSummary) MarshalJSON() ([]byte, error) {
	if !s.DryRun {
		return json.Marshal(struct {
			Slices       int
			Fetched      int
			Emitted      int
			Excluded     int
			Dropped      int
			DecodeErrors int
		}{
			Slices:       s.Slices,
			Fetched:      s.Fetched,
			Emitted:      s.Emitted,
			Excluded:     s.Excluded,
			Dropped:      s.Dropped,
			DecodeErrors: s.DecodeErrors,
		})
	}
	return json.Marshal(struct {
		DryRun       bool
		Slices       int
		Fetched      int
		Emitted      int
		WouldEmit    int
		Excluded     int
		Dropped      int
		DecodeErrors int
	}{
		DryRun:       true,
		Slices:       s.Slices,
		Fetched:      s.Fetched,
		Emitted:      0,
		WouldEmit:    s.WouldEmit,
		Excluded:     s.Excluded,
		Dropped:      0,
		DecodeErrors: s.DecodeErrors,
	})
}

// Backfill replays a bounded historical [since, before) window using an ephemeral
// in-memory deduplication set without reading or modifying checkpoint.json.
// When dryRun is true, records are fetched and processed without calling the log sink.
func (p *Poller) Backfill(ctx context.Context, since, before time.Time, dryRun bool) (BackfillSummary, error) {
	if !since.Before(before) {
		return BackfillSummary{}, errors.New("backfill: since must be earlier than before")
	}
	if !dryRun && p.sink == nil {
		return BackfillSummary{}, errors.New("poller: log sink is required")
	}

	seen := make(map[string]struct{})
	summary := BackfillSummary{DryRun: dryRun}
	cursor := since.UTC()
	limit := before.UTC()
	sliceDur := p.cfg.CatchupSliceDuration
	if sliceDur < minSliceDuration {
		sliceDur = minSliceDuration
	}

	for cursor.Before(limit) {
		if ctx.Err() != nil {
			return summary, ctx.Err()
		}
		end := cursor.Add(sliceDur)
		if end.After(limit) {
			end = limit
		}

		// The API excludes both bounds. Shift only the start to query [cursor, end).
		startExcl := cursor.Add(-time.Nanosecond)
		var pageToken string
		completed := false
		var lastRateLimit onepassword.RateLimit

		for page := 0; page < p.cfg.MaxPagesPerSlice; page++ {
			req := onepassword.ListAuditEventsRequest{MaxPageSize: p.cfg.MaxPageSize}
			if pageToken != "" {
				req.PageToken = pageToken
			} else {
				req.StartTime = &startExcl
				req.EndTime = &end
			}

			resp, err := p.client.ListAuditEvents(ctx, req)
			if err != nil {
				var apiErr *onepassword.APIError
				if pageToken != "" && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest && sliceDur > minSliceDuration {
					// Retry through the same duration reduction as a capped slice.
					break
				}
				return summary, err
			}

			observed := p.clock().UTC()
			admitted := make([]*events.LogRecord, 0, len(resp.Results))
			for _, raw := range resp.Results {
				hdr, hdrErr := events.DecodeHeader(raw)
				if hdrErr != nil {
					p.logger.Warn("failed to decode upstream audit event; skipping malformed record", "error", hdrErr.Error())
					summary.DecodeErrors++
					continue
				}
				if hdr.EventID != "" {
					if _, dup := seen[hdr.EventID]; dup {
						continue
					}
				}
				dec, decErr := p.processor.Process(raw, observed)
				if decErr != nil {
					p.logger.Warn("failed to decode upstream audit event; skipping malformed record", "error", decErr.Error())
					summary.DecodeErrors++
					continue
				}
				if dec.EventID != "" {
					seen[dec.EventID] = struct{}{}
				}
				summary.Fetched++
				if !dec.Admitted {
					summary.Excluded++
					continue
				}
				admitted = append(admitted, dec.Record)
			}

			if len(admitted) > 0 {
				if dryRun {
					summary.WouldEmit += len(admitted)
				} else {
					expRes, expErr := p.sink.ExportBatch(ctx, admitted)
					summary.Emitted += expRes.AcceptedCount()
					summary.Dropped += len(expRes.PoisonDropped) + int(expRes.PartialRejected)
					if expErr != nil {
						return summary, expErr
					}
				}
			}

			if resp.NextPageToken == "" {
				completed = true
				lastRateLimit = resp.RateLimit
				break
			}
			pageToken = resp.NextPageToken
			if page+1 < p.cfg.MaxPagesPerSlice || sliceDur > minSliceDuration {
				if pErr := p.paceRateLimit(ctx, resp.RateLimit); pErr != nil {
					return summary, pErr
				}
			}
		}

		if completed {
			summary.Slices++
			cursor = end
			if cursor.Before(limit) {
				if pErr := p.paceRateLimit(ctx, lastRateLimit); pErr != nil {
					return summary, pErr
				}
			}
		} else {
			if sliceDur <= minSliceDuration {
				return summary, fmt.Errorf("backfill: slice at %s exceeded max_pages_per_slice even at minimum %s", cursor.Format(time.RFC3339), minSliceDuration)
			}
			sliceDur = max(sliceDur/2, minSliceDuration)
		}
	}
	return summary, nil
}

func (p *Poller) paceRateLimit(ctx context.Context, rl onepassword.RateLimit) error {
	if !rl.Present || rl.Remaining >= rateLimitLowWater || rl.Reset.IsZero() {
		return nil
	}
	wait := rl.Reset.Sub(p.clock().UTC())
	if wait <= 0 {
		return nil
	}
	return p.sleep(ctx, min(wait, maxRateLimitWait))
}

func (p *Poller) halveSliceDuration() {
	next := p.sliceDuration / 2
	if next < minSliceDuration {
		next = minSliceDuration
	}
	p.sliceDuration = next
}

func (p *Poller) backoffDuration(err error, attempt int) time.Duration {
	var apiErr *onepassword.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
		jitter := time.Duration(rand.Int64N(int64(time.Second))) //nolint:gosec // Non-cryptographic retry jitter.
		return apiErr.RetryAfter + jitter
	}
	var oauthErr *onepassword.OAuthError
	if errors.As(err, &oauthErr) && oauthErr.RetryAfter > 0 {
		jitter := time.Duration(rand.Int64N(int64(time.Second))) //nolint:gosec // Non-cryptographic retry jitter.
		return oauthErr.RetryAfter + jitter
	}
	shift := min(max(attempt-1, 0), 6)
	base := min(baseErrorBackoff<<shift, maxErrorBackoff)
	// ±20% jitter.
	spread := int64(base / 5)
	if spread <= 0 {
		return base
	}
	offset := rand.Int64N(2*spread) - spread //nolint:gosec // Non-cryptographic retry jitter.
	return base + time.Duration(offset)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
