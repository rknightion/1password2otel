// Command 1password2otel polls the 1Password Events API v3 and exports
// OpenTelemetry logs and operational metrics.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rknightion/1password2otel/internal/app"
	"github.com/rknightion/1password2otel/internal/health"
	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/safefile"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.LookupEnv))
}

func run(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	lookupEnv func(string) (string, bool),
) int {
	if len(args) > 0 {
		switch args[0] {
		case "check":
			return runCheck(ctx, args[1:], stdout, stderr, lookupEnv)
		case "healthcheck":
			return runHealthcheck(ctx, args[1:], stdout, stderr)
		case "backfill":
			return runBackfill(ctx, args[1:], stdout, stderr)
		}
	}

	fs := flag.NewFlagSet("1password2otel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "Print version information and exit")
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	fs.Usage = func() {
		printRootUsage(stdout)
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "1password2otel %s (commit %s, built %s)\n", version, commit, date)
		return 0
	}
	if strings.TrimSpace(*cfgPath) == "" {
		printRootUsage(stderr)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := app.Run(ctx, *cfgPath, buildInfo(), logger); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func buildInfo() app.BuildInfo {
	return app.BuildInfo{Version: version, Commit: commit, Date: date}
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  1password2otel --config <path>")
	_, _ = fmt.Fprintln(w, "  1password2otel check --config <path> [--live] [--dump-redacted-schema]")
	_, _ = fmt.Fprintln(w, "  1password2otel check --live --region <eu|us|ca|ent> [flags]")
	_, _ = fmt.Fprintln(w, "  1password2otel healthcheck --config <path>")
	_, _ = fmt.Fprintln(w, "  1password2otel backfill --config <path> --since <RFC3339> --before <RFC3339> [--dry-run]")
	_, _ = fmt.Fprintln(w, "  1password2otel --version")
}

func runHealthcheck(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	listen := fs.String("listen", "", "Direct loopback host:port override (for example 127.0.0.1:8080)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	var err error
	switch {
	case strings.TrimSpace(*listen) != "":
		err = health.Probe(ctx, *listen)
	case strings.TrimSpace(*cfgPath) != "":
		err = app.Healthcheck(ctx, *cfgPath)
	default:
		_, _ = fmt.Fprintln(stderr, "error: provide --config or --listen")
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "healthcheck ok")
	return 0
}

func runBackfill(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backfill", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to YAML configuration file (required)")
	sinceRaw := fs.String("since", "", "Inclusive start timestamp in RFC 3339 UTC (required)")
	beforeRaw := fs.String("before", "", "Exclusive end timestamp in RFC 3339 UTC (required)")
	dryRun := fs.Bool("dry-run", false, "Fetch and process the window without sending to OTLP or modifying checkpoint.json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*cfgPath) == "" || strings.TrimSpace(*sinceRaw) == "" || strings.TrimSpace(*beforeRaw) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --config, --since, and --before are required")
		return 2
	}
	since, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*sinceRaw))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: invalid --since: %v\n", err)
		return 2
	}
	before, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*beforeRaw))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: invalid --before: %v\n", err)
		return 2
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	summary, err := app.Backfill(ctx, *cfgPath, buildInfo(), since.UTC(), before.UTC(), *dryRun, logger)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: backfill failed: %v\n", err)
		return 1
	}
	out, err := app.MarshalIndentedJSON(summary)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: encode summary: %v\n", err)
		return 1
	}
	_, _ = stdout.Write(out)
	return 0
}

func runCheck(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	lookupEnv func(string) (string, bool),
) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	cfgPath := fs.String("config", "", "Path to YAML configuration file")
	live := fs.Bool("live", false, "Perform a read-only live OAuth and Events API v3 probe")
	regionStr := fs.String("region", "", "1Password region: eu, us, ca, or ent (flag-only probe mode)")
	baseURLOverride := fs.String("base-url", "", "Override API base URL (HTTPS required except loopback)")
	accountID := fs.String("account", "-", "1Password account ID or '-' for the token's account")
	clientIDFile := fs.String("client-id-file", "", "Path to file containing OAuth client ID (alternative to OP_OAUTH_CLIENT_ID)")
	clientSecretFile := fs.String("client-secret-file", "", "Path to file containing OAuth client secret (alternative to OP_OAUTH_CLIENT_SECRET)")
	maxPageSize := fs.Int("max-page-size", 0, "Maximum events to inspect in the read-only probe (1..1000)")
	lookback := fs.Duration("lookback", 0, "Lookback window for start_time when inspecting events")
	dumpSchema := fs.Bool("dump-redacted-schema", false, "Output a strictly redacted structural schema JSON summary")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP request timeout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if strings.TrimSpace(*cfgPath) != "" {
		report, err := app.CheckConfig(ctx, *cfgPath, buildInfo(), *live, *lookback, *maxPageSize, *dumpSchema)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out, err := app.MarshalIndentedJSON(report)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: encode report: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(out)
		return 0
	}

	baseURL, err := resolveBaseURL(*regionStr, *baseURLOverride)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	acct, err := onepassword.ValidateAccountID(*accountID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	pageSz := *maxPageSize
	if pageSz == 0 {
		pageSz = 10
	}
	if pageSz < 1 || pageSz > 1000 {
		_, _ = fmt.Fprintf(stderr, "error: --max-page-size must be in 1..1000\n")
		return 2
	}
	lb := *lookback
	if lb == 0 {
		lb = 24 * time.Hour
	}
	if lb <= 0 || lb > 120*24*time.Hour {
		_, _ = fmt.Fprintf(stderr, "error: --lookback must be between 1s and 2880h (120d)\n")
		return 2
	}
	if *timeout <= 0 {
		_, _ = fmt.Fprintf(stderr, "error: --timeout must be positive\n")
		return 2
	}

	clientID, err := resolveCredential(*clientIDFile, "OP_OAUTH_CLIENT_ID", lookupEnv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: client_id: %v\n", err)
		return 2
	}
	clientSecret, err := resolveCredential(*clientSecretFile, "OP_OAUTH_CLIENT_SECRET", lookupEnv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: client_secret: %v\n", err)
		return 2
	}

	if !*live {
		_, _ = fmt.Fprintf(stdout, "config check ok: base_url=%s account=%s (pass --live to query the API)\n", baseURL, acct)
		return 0
	}

	probe, stage, err := app.ProbeEvents(ctx, app.ProbeOptions{
		BaseURL:       baseURL,
		AccountID:     acct,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		UserAgent:     "1password2otel/" + version,
		OAuthTimeout:  *timeout,
		EventsTimeout: *timeout,
		Lookback:      lb,
		MaxPageSize:   pageSz,
		DumpSchema:    *dumpSchema,
	})
	if err != nil {
		switch stage {
		case app.ProbeOAuth:
			err = fmt.Errorf("oauth token exchange failed: %w", err)
		case app.ProbePage:
			err = fmt.Errorf("audit events probe failed: %w", err)
		case app.ProbeSchema:
			err = fmt.Errorf("summarize schema: %w", err)
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if *dumpSchema {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(probe); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: encode schema output: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(
		stdout,
		"live check ok: base_url=%s scope=%q events=%d has_next_page=%t ratelimit_remaining=%d/%d\n",
		probe.BaseURL,
		probe.Scope,
		probe.EventCount,
		probe.HasNextPage,
		probe.RateLimit.Remaining,
		probe.RateLimit.Limit,
	)
	return 0
}

func resolveBaseURL(regionStr, override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return onepassword.ValidateBaseURL(override)
	}
	return onepassword.Region(regionStr).BaseURL()
}

func resolveCredential(filePath, envName string, lookupEnv func(string) (string, bool)) (string, error) {
	filePath = strings.TrimSpace(filePath)
	envVal, envSet := lookupEnv(envName)
	envVal = strings.TrimSpace(envVal)

	if filePath != "" && envSet && envVal != "" {
		return "", fmt.Errorf("specify either file flag or %s, not both", envName)
	}
	if filePath != "" {
		return safefile.ReadSecret(filePath)
	}
	if envSet && envVal != "" {
		return envVal, nil
	}
	return "", fmt.Errorf("provide file flag or %s", envName)
}
