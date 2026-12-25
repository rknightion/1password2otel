// Package app composes 1password2otel's runtime lifecycle, preflight checks,
// and bounded backfill execution.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rknightion/1password2otel/internal/catalog"
	"github.com/rknightion/1password2otel/internal/checkpoint"
	"github.com/rknightion/1password2otel/internal/config"
	"github.com/rknightion/1password2otel/internal/events"
	"github.com/rknightion/1password2otel/internal/health"
	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/otlp"
	"github.com/rknightion/1password2otel/internal/poller"
	"github.com/rknightion/1password2otel/internal/telemetry"
)

// BuildInfo carries compile-time release metadata.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Run starts the continuous poller daemon using cfgPath until SIGINT/SIGTERM or ctx cancellation.
func Run(ctx context.Context, cfgPath string, build BuildInfo, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}

	resolved, err := config.LoadFile(cfgPath)
	if err != nil {
		return err
	}

	runCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fp := checkpoint.Fingerprint(resolved.Config.OnePassword.Region, resolved.Secrets.OAuthClientID)
	store, err := checkpoint.Open(resolved.Config.State.Directory, fp, resolved.Config.State.MaxDedupEntries)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := store.Close(); cErr != nil {
			logger.Warn("failed to close checkpoint lock", "error", cErr.Error())
		}
	}()

	metrics, err := telemetry.New(runCtx, telemetry.Config{
		Region:          resolved.Config.OnePassword.Region,
		Build:           telemetry.BuildMetadata{Version: build.Version, Commit: build.Commit, Date: build.Date},
		MetricsEndpoint: resolved.MetricsEndpoint,
		Compression:     resolved.Config.OTLP.Compression,
		Timeout:         resolved.Config.OTLP.Timeout.Std(),
		Interval:        resolved.Config.OTLP.MetricsInterval.Std(),
		Headers:         resolved.Headers,
		AuthHeader:      resolved.Secrets.OTLPAuthHeader,
		StartTime:       time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if sErr := metrics.Shutdown(shutCtx); sErr != nil {
			logger.Warn("metrics shutdown completed with error", "error", sErr.Error())
		}
	}()

	client, err := buildOnePasswordClient(resolved, build, metrics)
	if err != nil {
		return err
	}

	logExporter, err := otlp.NewLogExporter(otlp.LogExporterConfig{
		Endpoint:    resolved.LogsEndpoint,
		Compression: resolved.Config.OTLP.Compression,
		Timeout:     resolved.Config.OTLP.Timeout.Std(),
		BatchSize:   resolved.Config.OTLP.BatchSize,
		Headers:     resolved.Headers,
		AuthHeader:  resolved.Secrets.OTLPAuthHeader,
		Version:     build.Version,
		Metrics:     metrics,
		Logger:      logger,
	})
	if err != nil {
		return err
	}

	catLayers, err := initCatalog(runCtx, resolved, build, logger, metrics, true)
	if err != nil {
		return err
	}

	proc := buildProcessor(resolved, catLayers)
	p, err := poller.New(poller.Config{
		Interval:             resolved.Config.Polling.Interval.Std(),
		InitialLookback:      resolved.Config.Polling.InitialLookback.Std(),
		Overlap:              resolved.Config.Polling.Overlap.Std(),
		LateIndexMargin:      resolved.Config.Polling.LateIndexMargin.Std(),
		MaxPageSize:          resolved.Config.Polling.MaxPageSize,
		MaxPagesPerSlice:     resolved.Config.Polling.MaxPagesPerSlice,
		CatchupSliceDuration: resolved.Config.Polling.CatchupSliceDuration.Std(),
		Logger:               logger,
	}, client, proc, store, logExporter, metrics)
	if err != nil {
		return err
	}

	var healthSrv *health.Server
	if resolved.Config.Admin.Listen != "" {
		healthSrv, err = health.Start(resolved.Config.Admin.Listen, build.Version)
		if err != nil {
			return err
		}
		logger.Info("health endpoint listening", "addr", healthSrv.Addr(), "path", "/healthz")
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = healthSrv.Shutdown(shutCtx)
		}()
	}

	logger.Info("1password2otel ready",
		"version", build.Version,
		"region", resolved.Config.OnePassword.Region,
		"scope_mode", resolved.Config.Scope.Mode,
		"strip_pii", resolved.Config.Privacy.StripPII,
		"actor_id_mode", resolved.Config.Privacy.ActorIDMode,
		"emit_actor_hmac", resolved.Config.Privacy.EmitActorHMAC,
		"enrichment_mode", resolved.Config.Enrichment.Mode,
		"enrichment_include_personal_vaults", resolved.Config.Enrichment.IncludePersonalVaults,
	)

	return p.Run(runCtx)
}

// CheckReport is the redacted diagnostic output emitted by CheckConfig.
type CheckReport struct {
	ConfigValid      bool   `json:"config_valid"`
	Region           string `json:"region"`
	BaseURL          string `json:"base_url"`
	ScopeMode        string `json:"scope_mode"`
	StripPII         bool   `json:"strip_pii"`
	ActorIDMode      string `json:"actor_id_mode"`
	EnrichmentMode   string `json:"enrichment_mode"`
	EnrichmentVaults int    `json:"enrichment_vaults,omitempty"`
	EnrichmentItems  int    `json:"enrichment_items,omitempty"`
	// EnrichmentPersonalVaults reports whether Personal/Employee vault events
	// may be enriched (enrichment.include_personal_vaults).
	EnrichmentPersonalVaults bool                               `json:"enrichment_include_personal_vaults,omitempty"`
	LiveChecked              bool                               `json:"live_checked"`
	StateChecked             bool                               `json:"state_checked,omitempty"`
	OTLPChecked              bool                               `json:"otlp_checked,omitempty"`
	OAuthScope               string                             `json:"oauth_scope,omitempty"`
	HasNextPage              bool                               `json:"has_next_page,omitempty"`
	RateLimit                *onepassword.RateLimit             `json:"rate_limit,omitempty"`
	SchemaSummary            *onepassword.RedactedSchemaSummary `json:"schema_summary,omitempty"`
}

// CheckConfig validates cfgPath offline and optionally performs a read-only
// live connectivity, state directory, checkpoint, and OTLP preflight check
// (including metrics TLS configuration) without acquiring checkpoint.lock.
func CheckConfig(
	ctx context.Context,
	cfgPath string,
	build BuildInfo,
	live bool,
	lookback time.Duration,
	maxPageSize int,
	dumpRedactedSchema bool,
) (CheckReport, error) {
	resolved, err := config.LoadFile(cfgPath)
	if err != nil {
		return CheckReport{}, err
	}

	rep := CheckReport{
		ConfigValid:              true,
		Region:                   resolved.Config.OnePassword.Region,
		BaseURL:                  resolved.BaseURL,
		ScopeMode:                resolved.Config.Scope.Mode,
		StripPII:                 resolved.Config.Privacy.StripPII,
		ActorIDMode:              resolved.Config.Privacy.ActorIDMode,
		EnrichmentMode:           resolved.Config.Enrichment.Mode,
		EnrichmentPersonalVaults: resolved.Config.Enrichment.IncludePersonalVaults,
	}
	if resolved.Config.Enrichment.CatalogFile != "" {
		st := catalog.NewStore(resolved.Config.Enrichment.RetainDeletedEntries())
		fr := catalog.NewFileRefresher(resolved.Config.Enrichment.CatalogFile, st)
		if err := fr.Refresh(ctx); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return CheckReport{}, err
			}
		} else {
			stats := st.Stats()
			rep.EnrichmentVaults = stats.VaultCount
			rep.EnrichmentItems = stats.ItemCount
		}
	}
	if !live {
		return rep, nil
	}

	fp := checkpoint.Fingerprint(resolved.Config.OnePassword.Region, resolved.Secrets.OAuthClientID)
	if err := checkpoint.CheckDir(resolved.Config.State.Directory, fp); err != nil {
		return CheckReport{}, err
	}
	logExporter, err := otlp.NewLogExporter(otlp.LogExporterConfig{
		Endpoint:    resolved.LogsEndpoint,
		Compression: resolved.Config.OTLP.Compression,
		Timeout:     resolved.Config.OTLP.Timeout.Std(),
		BatchSize:   resolved.Config.OTLP.BatchSize,
		Headers:     resolved.Headers,
		AuthHeader:  resolved.Secrets.OTLPAuthHeader,
		Version:     build.Version,
	})
	if err != nil {
		return CheckReport{}, err
	}
	if _, err := telemetry.MetricsTransport(); err != nil {
		return CheckReport{}, err
	}

	if maxPageSize <= 0 {
		if dumpRedactedSchema {
			maxPageSize = 100
		} else {
			maxPageSize = 1
		}
	}
	if lookback <= 0 {
		lookback = resolved.Config.Polling.InitialLookback.Std()
	}

	probe, stage, err := ProbeEvents(ctx, ProbeOptions{
		BaseURL:       resolved.BaseURL,
		AccountID:     resolved.Config.OnePassword.AccountID,
		ClientID:      resolved.Secrets.OAuthClientID,
		ClientSecret:  resolved.Secrets.OAuthClientSecret,
		UserAgent:     userAgent(build.Version),
		OAuthTimeout:  15 * time.Second,
		EventsTimeout: resolved.Config.Polling.RequestTimeout.Std(),
		Lookback:      lookback,
		MaxPageSize:   maxPageSize,
		DumpSchema:    dumpRedactedSchema,
	})
	if err != nil {
		if stage == ProbeScope {
			err = fmt.Errorf("oauth %w", err)
		}
		return CheckReport{}, err
	}
	if err := logExporter.Check(ctx); err != nil {
		return CheckReport{}, err
	}
	rep.LiveChecked = true
	rep.StateChecked = true
	rep.OTLPChecked = true
	rep.OAuthScope = probe.Scope
	rep.HasNextPage = probe.HasNextPage
	rep.RateLimit = &probe.RateLimit
	rep.SchemaSummary = probe.SchemaSummary
	if resolved.Config.Enrichment.Mode == "sdk" {
		sdkClient, sErr := onepassword.NewSDKMetadataClient(ctx, resolved.Secrets.ServiceAccountToken, build.Version)
		if sErr != nil {
			return CheckReport{}, sErr
		}
		snap, sErr := sdkClient.FetchMetadata(ctx, resolved.Config.Enrichment.Vaults)
		if sErr != nil {
			return CheckReport{}, sErr
		}
		rep.EnrichmentVaults += len(snap.Vaults)
		rep.EnrichmentItems += len(snap.Items)
	}
	return rep, nil
}

// ProbeOptions carries the caller's resolved settings for a one-page check.
type ProbeOptions struct {
	BaseURL, AccountID, ClientID, ClientSecret, UserAgent string
	OAuthTimeout, EventsTimeout, Lookback                 time.Duration
	MaxPageSize                                           int
	DumpSchema                                            bool
}

// ProbeReport contains only the redacted observations from a live probe.
type ProbeReport struct {
	BaseURL       string                             `json:"base_url"`
	Scope         string                             `json:"scope"`
	HasNextPage   bool                               `json:"has_next_page"`
	RateLimit     onepassword.RateLimit              `json:"rate_limit"`
	SchemaSummary *onepassword.RedactedSchemaSummary `json:"schema_summary,omitempty"`
	EventCount    int                                `json:"-"`
}

// ProbeStage lets callers add their own diagnostic context on failure.
type ProbeStage int

const (
	probeNoStage ProbeStage = iota
	ProbeOAuth
	ProbeScope
	ProbePage
	ProbeSchema
)

// ProbeEvents exchanges a token, checks its scope and inspects one Events API page.
// The stage is only meaningful on error.
func ProbeEvents(ctx context.Context, opts ProbeOptions) (ProbeReport, ProbeStage, error) {
	tm, err := onepassword.NewTokenManager(onepassword.TokenManagerConfig{
		BaseURL:      opts.BaseURL,
		ClientID:     opts.ClientID,
		ClientSecret: opts.ClientSecret,
		UserAgent:    opts.UserAgent,
		HTTPClient:   &http.Client{Timeout: opts.OAuthTimeout},
	})
	if err != nil {
		return ProbeReport{}, probeNoStage, err
	}
	_, info, err := tm.Token(ctx)
	if err != nil {
		return ProbeReport{}, ProbeOAuth, err
	}
	if !info.HasScope(onepassword.RequiredScope) {
		return ProbeReport{}, ProbeScope, fmt.Errorf("token missing required scope %q (got %q)", onepassword.RequiredScope, info.Scope)
	}
	client, err := onepassword.NewClient(onepassword.ClientConfig{
		BaseURL:    opts.BaseURL,
		AccountID:  opts.AccountID,
		UserAgent:  opts.UserAgent,
		HTTPClient: &http.Client{Timeout: opts.EventsTimeout},
		Tokens:     tm,
	})
	if err != nil {
		return ProbeReport{}, probeNoStage, err
	}
	start := time.Now().UTC().Add(-opts.Lookback)
	resp, err := client.ListAuditEvents(ctx, onepassword.ListAuditEventsRequest{MaxPageSize: opts.MaxPageSize, StartTime: &start})
	if err != nil {
		return ProbeReport{}, ProbePage, err
	}
	report := ProbeReport{
		BaseURL:     opts.BaseURL,
		Scope:       info.Scope,
		HasNextPage: resp.NextPageToken != "",
		RateLimit:   resp.RateLimit,
		EventCount:  len(resp.Results),
	}
	if opts.DumpSchema {
		summary, err := onepassword.SummarizeRedactedSchema(resp.Results)
		if err != nil {
			return ProbeReport{}, ProbeSchema, err
		}
		report.SchemaSummary = &summary
	}
	return report, probeNoStage, nil
}

// Healthcheck probes the configured loopback admin.listen/healthz endpoint.
func Healthcheck(ctx context.Context, cfgPath string) error {
	resolved, err := config.LoadFile(cfgPath)
	if err != nil {
		return err
	}
	return health.Probe(ctx, resolved.Config.Admin.Listen)
}

// Backfill replays a bounded historical [since, before) window using an
// ephemeral in-memory dedup set without touching checkpoint.json. When dryRun is
// true, events are fetched and processed without instantiating or calling the
// OTLP log exporter.
func Backfill(ctx context.Context, cfgPath string, build BuildInfo, since, before time.Time, dryRun bool, logger *slog.Logger) (poller.BackfillSummary, error) {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	if !since.Before(before) {
		return poller.BackfillSummary{}, errors.New("backfill: --since must be earlier than --before")
	}
	resolved, err := config.LoadFile(cfgPath)
	if err != nil {
		return poller.BackfillSummary{}, err
	}

	client, err := buildOnePasswordClient(resolved, build, nil)
	if err != nil {
		return poller.BackfillSummary{}, err
	}
	var logExporter poller.LogSink
	if !dryRun {
		exp, expErr := otlp.NewLogExporter(otlp.LogExporterConfig{
			Endpoint:    resolved.LogsEndpoint,
			Compression: resolved.Config.OTLP.Compression,
			Timeout:     resolved.Config.OTLP.Timeout.Std(),
			BatchSize:   resolved.Config.OTLP.BatchSize,
			Headers:     resolved.Headers,
			AuthHeader:  resolved.Secrets.OTLPAuthHeader,
			Version:     build.Version,
			Logger:      logger,
		})
		if expErr != nil {
			return poller.BackfillSummary{}, expErr
		}
		logExporter = exp
	}
	catLayers, err := initCatalog(ctx, resolved, build, logger, nil, false)
	if err != nil {
		return poller.BackfillSummary{}, err
	}
	p, err := poller.New(poller.Config{
		MaxPageSize:          resolved.Config.Polling.MaxPageSize,
		MaxPagesPerSlice:     resolved.Config.Polling.MaxPagesPerSlice,
		CatchupSliceDuration: resolved.Config.Polling.CatchupSliceDuration.Std(),
		Logger:               logger,
	}, client, buildProcessor(resolved, catLayers), nil, logExporter, nil)
	if err != nil {
		return poller.BackfillSummary{}, err
	}
	return p.Backfill(ctx, since, before, dryRun)
}

func buildOnePasswordClient(resolved *config.Resolved, build BuildInfo, metrics *telemetry.Metrics) (*onepassword.Client, error) {
	tm, err := onepassword.NewTokenManager(onepassword.TokenManagerConfig{
		BaseURL:      resolved.BaseURL,
		ClientID:     resolved.Secrets.OAuthClientID,
		ClientSecret: resolved.Secrets.OAuthClientSecret,
		UserAgent:    userAgent(build.Version),
		HTTPClient:   &http.Client{Timeout: 15 * time.Second},
		OnRefresh: func(result, statusClass string) {
			if metrics != nil {
				ctx := context.Background()
				metrics.RecordOAuthRefresh(ctx, result)
				metrics.RecordPollRequest(ctx, "oauth_token", statusClass)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return onepassword.NewClient(onepassword.ClientConfig{
		BaseURL:    resolved.BaseURL,
		AccountID:  resolved.Config.OnePassword.AccountID,
		UserAgent:  userAgent(build.Version),
		HTTPClient: &http.Client{Timeout: resolved.Config.Polling.RequestTimeout.Std()},
		Tokens:     tm,
		OnRequest: func(statusClass string, rl onepassword.RateLimit) {
			if metrics != nil {
				ctx := context.Background()
				metrics.RecordPollRequest(ctx, "audit_events", statusClass)
				if rl.Present {
					metrics.SetRateLimitRemaining("audit_events", rl.Remaining)
				}
			}
		},
	})
}

type eventsCatalogAdapter struct {
	layers catalog.Layered
}

func (a eventsCatalogAdapter) LookupItem(itemID string) (events.ItemMeta, bool) {
	m, ok := a.layers.LookupItem(itemID)
	if !ok {
		return events.ItemMeta{}, false
	}
	return events.ItemMeta{
		Title:    m.Title,
		Category: m.Category,
		Tags:     m.Tags,
	}, true
}

func (a eventsCatalogAdapter) LookupVault(vaultID string) (events.VaultMeta, bool) {
	m, ok := a.layers.LookupVault(vaultID)
	if !ok {
		return events.VaultMeta{}, false
	}
	return events.VaultMeta{Name: m.Name}, true
}

// initCatalog builds one store per metadata source. In sdk mode an optional
// catalog_file is layered after the SDK store, so SDK data wins for items both
// sources know and the file supplies the rest (such as Personal vault items).
func initCatalog(
	ctx context.Context,
	resolved *config.Resolved,
	build BuildInfo,
	logger *slog.Logger,
	metrics *telemetry.Metrics,
	periodic bool,
) (catalog.Layered, error) {
	e := resolved.Config.Enrichment
	start := func(source, collector string, refresh func(context.Context) error, store *catalog.Store) {
		refresh = metrics.ObserveRefresh(collector, refresh)
		if periodic {
			catalog.StartPeriodicRefresh(ctx, e.RefreshInterval.Std(), refresh, store, source, logger)
		} else if err := refresh(ctx); err != nil {
			logger.Warn("metadata catalog initial refresh failed", "mode", source, "error", err.Error())
		}
	}

	var layers catalog.Layered
	switch e.Mode {
	case "", "none":
		return nil, nil
	case "catalog_file":
		// The file is added below.
	case "sdk":
		sdkClient, err := onepassword.NewSDKMetadataClient(ctx, resolved.Secrets.ServiceAccountToken, build.Version)
		if err != nil {
			return nil, err
		}
		store := catalog.NewStore(e.RetainDeletedEntries())
		start("sdk", telemetry.CollectorMetadataSDK, catalog.NewSDKRefresher(sdkClient, e.Vaults, store).Refresh, store)
		layers = append(layers, store)
	default:
		return nil, fmt.Errorf("app: unsupported enrichment mode %q", e.Mode)
	}
	if e.CatalogFile != "" {
		store := catalog.NewStore(e.RetainDeletedEntries())
		start("catalog_file", telemetry.CollectorMetadataCatalogFile, catalog.NewFileRefresher(e.CatalogFile, store).Refresh, store)
		layers = append(layers, store)
	}
	return layers, nil
}

func buildProcessor(resolved *config.Resolved, layers catalog.Layered) *events.Processor {
	var cat events.Catalog
	if len(layers) > 0 {
		cat = eventsCatalogAdapter{layers: layers}
	}
	return events.NewProcessor(events.ProcessorConfig{
		Mode:                   resolved.Config.Scope.Mode,
		AccountAlias:           resolved.Config.OnePassword.AccountAlias,
		ClientID:               resolved.Secrets.OAuthClientID,
		Vaults:                 resolved.Config.Scope.Vaults,
		ServiceAccounts:        resolved.Config.Scope.ServiceAccounts,
		IncludeSALifecycle:     resolved.Config.Scope.IncludeSALifecycle(),
		ControlPlaneCategories: resolved.Config.Scope.ControlPlaneCategories,
		IgnoreSelfOAuth:        resolved.Config.Scope.IgnoreSelfOAuth(),
		StripPII:               resolved.Config.Privacy.StripPII,
		ActorIDMode:            resolved.Config.Privacy.ActorIDMode,
		EmitActorHMAC:          resolved.Config.Privacy.EmitActorHMAC,
		HMACKey:                resolved.Secrets.HMACKey,
		Catalog:                cat,
		EnrichPersonalVaults:   resolved.Config.Enrichment.IncludePersonalVaults,
	})
}

func userAgent(v string) string {
	if v == "" {
		return "1password2otel/dev"
	}
	return "1password2otel/" + v
}

// MarshalIndentedJSON encodes v as pretty-printed JSON with a trailing newline.
func MarshalIndentedJSON(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
