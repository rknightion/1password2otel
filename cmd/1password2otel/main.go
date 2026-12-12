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
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
	if len(args) > 0 && args[0] == "check" {
		return runCheck(ctx, args[1:], stdout, stderr, lookupEnv)
	}

	fs := flag.NewFlagSet("1password2otel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "Print version information and exit")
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

	printRootUsage(stderr)
	return 2
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintln(w, "  1password2otel --version")
	_, _ = fmt.Fprintln(w, "  1password2otel check --live --region <eu|us|ca|ent> [flags]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Phase 0 provides the read-only Events API v3 live connectivity and redacted")
	_, _ = fmt.Fprintln(w, "wire-schema probe. Run '1password2otel check --help' for probe flags.")
}

func runCheck(
	ctx context.Context,
	args []string,
	stdout, stderr io.Writer,
	lookupEnv func(string) (string, bool),
) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	live := fs.Bool("live", false, "Perform a read-only live OAuth and Events API v3 probe")
	regionStr := fs.String("region", "", "1Password region: eu, us, ca, or ent (required)")
	baseURLOverride := fs.String("base-url", "", "Override API base URL (HTTPS required except loopback)")
	accountID := fs.String("account", "-", "1Password account ID or '-' for the token's account")
	clientIDFile := fs.String("client-id-file", "", "Path to file containing OAuth client ID (alternative to OP_OAUTH_CLIENT_ID)")
	clientSecretFile := fs.String("client-secret-file", "", "Path to file containing OAuth client secret (alternative to OP_OAUTH_CLIENT_SECRET)")
	maxPageSize := fs.Int("max-page-size", 10, "Maximum events to inspect in the read-only probe (1..1000)")
	lookback := fs.Duration("lookback", 24*time.Hour, "Lookback window for start_time when inspecting events")
	dumpSchema := fs.Bool("dump-redacted-schema", false, "Output a strictly redacted structural schema JSON summary")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP request timeout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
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
	if *maxPageSize < 1 || *maxPageSize > 1000 {
		_, _ = fmt.Fprintf(stderr, "error: --max-page-size must be in 1..1000\n")
		return 2
	}
	if *lookback <= 0 || *lookback > 120*24*time.Hour {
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

	httpClient := &http.Client{Timeout: *timeout}
	tm, err := onepassword.NewTokenManager(onepassword.TokenManagerConfig{
		BaseURL:      baseURL,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		UserAgent:    "1password2otel/" + version,
		HTTPClient:   httpClient,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	_, info, err := tm.Token(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: oauth token exchange failed: %v\n", err)
		return 1
	}
	if !info.HasScope(onepassword.RequiredScope) {
		_, _ = fmt.Fprintf(stderr, "error: token missing required scope %q (got %q)\n", onepassword.RequiredScope, info.Scope)
		return 1
	}

	client, err := onepassword.NewClient(onepassword.ClientConfig{
		BaseURL:    baseURL,
		AccountID:  acct,
		UserAgent:  "1password2otel/" + version,
		HTTPClient: httpClient,
		Tokens:     tm,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	startTime := time.Now().UTC().Add(-*lookback)
	resp, err := client.ListAuditEvents(ctx, onepassword.ListAuditEventsRequest{
		MaxPageSize: *maxPageSize,
		StartTime:   &startTime,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: audit events probe failed: %v\n", err)
		return 1
	}

	if *dumpSchema {
		summary, err := onepassword.SummarizeRedactedSchema(resp.Results)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: summarize schema: %v\n", err)
			return 1
		}
		out := struct {
			BaseURL       string                            `json:"base_url"`
			Scope         string                            `json:"scope"`
			HasNextPage   bool                              `json:"has_next_page"`
			RateLimit     onepassword.RateLimit             `json:"rate_limit"`
			SchemaSummary onepassword.RedactedSchemaSummary `json:"schema_summary"`
		}{
			BaseURL:       baseURL,
			Scope:         info.Scope,
			HasNextPage:   resp.NextPageToken != "",
			RateLimit:     resp.RateLimit,
			SchemaSummary: summary,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: encode schema output: %v\n", err)
			return 1
		}
		return 0
	}

	_, _ = fmt.Fprintf(
		stdout,
		"live check ok: base_url=%s scope=%q events=%d has_next_page=%t ratelimit_remaining=%d/%d\n",
		baseURL,
		info.Scope,
		len(resp.Results),
		resp.NextPageToken != "",
		resp.RateLimit.Remaining,
		resp.RateLimit.Limit,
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
