// Package config loads, validates, and resolves operator YAML configuration
// and secret files for 1password2otel.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/safefile"
)

const (
	// MaxConfigBytes caps the YAML configuration file size.
	MaxConfigBytes = 256 * 1024

	// MaxRetentionLookback matches 1Password Events API v3 120-day retention.
	MaxRetentionLookback = 120 * 24 * time.Hour

	// MaxScopeAliases bounds configured vault and service-account aliases so
	// metric cardinality stays strictly bounded.
	MaxScopeAliases = 32

	// MinHMACKeyBytes enforces a minimum 256-bit secret key for HMAC-SHA256.
	MinHMACKeyBytes = 32
)

// Duration wraps time.Duration with YAML string marshaling/unmarshaling.
type Duration time.Duration

// UnmarshalYAML parses Go duration strings (for example "60s", "5m", "24h").
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML encodes the duration as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Std returns the standard library time.Duration value.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Config is the validated, non-secret operator configuration.
type Config struct {
	OnePassword OnePasswordConfig `yaml:"onepassword"`
	Polling     PollingConfig     `yaml:"polling"`
	Scope       ScopeConfig       `yaml:"scope"`
	Privacy     PrivacyConfig     `yaml:"privacy"`
	Enrichment  EnrichmentConfig  `yaml:"enrichment,omitempty"`
	State       StateConfig       `yaml:"state"`
	OTLP        OTLPConfig        `yaml:"otlp"`
	Admin       AdminConfig       `yaml:"admin"`
}

// OnePasswordConfig configures upstream 1Password Events API v3 connectivity.
type OnePasswordConfig struct {
	Region       string      `yaml:"region"`
	BaseURL      string      `yaml:"base_url,omitempty"`
	AccountID    string      `yaml:"account_id,omitempty"`
	AccountAlias string      `yaml:"account_alias,omitempty"`
	OAuth        OAuthConfig `yaml:"oauth"`
}

// OAuthConfig specifies OAuth 2.0 client credential sources via file XOR env.
type OAuthConfig struct {
	ClientIDFile     string `yaml:"client_id_file,omitempty"`
	ClientIDEnv      string `yaml:"client_id_env,omitempty"`
	ClientSecretFile string `yaml:"client_secret_file,omitempty"`
	ClientSecretEnv  string `yaml:"client_secret_env,omitempty"`
}

// PollingConfig configures poll cadence, overlap, and time-sliced catch-up.
type PollingConfig struct {
	Interval             Duration `yaml:"interval,omitempty"`
	InitialLookback      Duration `yaml:"initial_lookback,omitempty"`
	Overlap              Duration `yaml:"overlap,omitempty"`
	LateIndexMargin      Duration `yaml:"late_index_margin,omitempty"`
	MaxPageSize          int      `yaml:"max_page_size,omitempty"`
	MaxPagesPerSlice     int      `yaml:"max_pages_per_slice,omitempty"`
	CatchupSliceDuration Duration `yaml:"catchup_slice_duration,omitempty"`
	RequestTimeout       Duration `yaml:"request_timeout,omitempty"`
}

// ScopeConfig controls tenant-wide vs allowlist-scoped event filtering.
type ScopeConfig struct {
	Mode                           string            `yaml:"mode,omitempty"`
	Vaults                         map[string]string `yaml:"vaults,omitempty"`
	ServiceAccounts                map[string]string `yaml:"service_accounts,omitempty"`
	IncludeServiceAccountLifecycle *bool             `yaml:"include_service_account_lifecycle,omitempty"`
	ControlPlaneCategories         []string          `yaml:"control_plane_categories,omitempty"`
	IgnoreSelfOAuthTokens          *bool             `yaml:"ignore_self_oauth_tokens,omitempty"`
}

// IncludeSALifecycle reports the effective include_service_account_lifecycle setting.
func (s ScopeConfig) IncludeSALifecycle() bool {
	if s.IncludeServiceAccountLifecycle == nil {
		return true
	}
	return *s.IncludeServiceAccountLifecycle
}

// IgnoreSelfOAuth reports the effective ignore_self_oauth_tokens setting.
func (s ScopeConfig) IgnoreSelfOAuth() bool {
	if s.IgnoreSelfOAuthTokens == nil {
		return true
	}
	return *s.IgnoreSelfOAuthTokens
}

// PrivacyConfig controls PII stripping and Day-1 keyed HMAC-SHA256 correlation.
type PrivacyConfig struct {
	StripPII      bool   `yaml:"strip_pii,omitempty"`
	ActorIDMode   string `yaml:"actor_id_mode,omitempty"`
	EmitActorHMAC bool   `yaml:"emit_actor_hmac,omitempty"`
	HMACKeyFile   string `yaml:"hmac_key_file,omitempty"`
	HMACKeyEnv    string `yaml:"hmac_key_env,omitempty"`
}

// EnrichmentConfig controls optional non-secret vault and item title enrichment
// via either a decoupled read-only catalog file or the 1Password Go SDK.
type EnrichmentConfig struct {
	Mode                    string   `yaml:"mode,omitempty"` // "none" | "catalog_file" | "sdk"
	CatalogFile             string   `yaml:"catalog_file,omitempty"`
	ServiceAccountTokenFile string   `yaml:"service_account_token_file,omitempty"`
	ServiceAccountTokenEnv  string   `yaml:"service_account_token_env,omitempty"`
	Vaults                  []string `yaml:"vaults,omitempty"`
	RefreshInterval         Duration `yaml:"refresh_interval,omitempty"`
	RetainDeleted           *bool    `yaml:"retain_deleted,omitempty"`
	// IncludePersonalVaults lifts the default guard that never enriches events
	// in Personal/Employee vaults. 1Password Service Accounts cannot list those
	// vaults, so their titles can only come from catalog_file.
	IncludePersonalVaults bool `yaml:"include_personal_vaults,omitempty"`
}

// RetainDeletedEntries reports whether historical item/vault titles should be
// retained across catalog refreshes (defaults to true).
func (e EnrichmentConfig) RetainDeletedEntries() bool {
	if e.RetainDeleted == nil {
		return true
	}
	return *e.RetainDeleted
}

// StateConfig controls local checkpoint and lock placement.
type StateConfig struct {
	Directory       string `yaml:"directory,omitempty"`
	MaxDedupEntries int    `yaml:"max_dedup_entries,omitempty"`
}

// OTLPConfig configures OTLP/HTTP protobuf log and metric export.
type OTLPConfig struct {
	Endpoint        string            `yaml:"endpoint,omitempty"`
	LogsEndpoint    string            `yaml:"logs_endpoint,omitempty"`
	MetricsEndpoint string            `yaml:"metrics_endpoint,omitempty"`
	Compression     string            `yaml:"compression,omitempty"`
	Timeout         Duration          `yaml:"timeout,omitempty"`
	BatchSize       int               `yaml:"batch_size,omitempty"`
	MetricsInterval Duration          `yaml:"metrics_interval,omitempty"`
	Headers         map[string]string `yaml:"headers,omitempty"`
	Auth            OTLPAuthConfig    `yaml:"auth,omitempty"`
}

// OTLPAuthConfig holds file-or-env authentication references for OTLP endpoints.
type OTLPAuthConfig struct {
	BasicUsernameFile string `yaml:"basic_username_file,omitempty"`
	BasicUsernameEnv  string `yaml:"basic_username_env,omitempty"`
	BasicPasswordFile string `yaml:"basic_password_file,omitempty"`
	BasicPasswordEnv  string `yaml:"basic_password_env,omitempty"`
	BearerTokenFile   string `yaml:"bearer_token_file,omitempty"`
	BearerTokenEnv    string `yaml:"bearer_token_env,omitempty"`
}

// AdminConfig controls the loopback-only operational health endpoint.
type AdminConfig struct {
	Listen string `yaml:"listen,omitempty"`
}

// Secrets holds resolved sensitive material in memory only. Its String and
// GoString methods always return a redacted placeholder.
type Secrets struct {
	OAuthClientID       string
	OAuthClientSecret   string
	HMACKey             []byte
	OTLPAuthHeader      string
	ServiceAccountToken string
}

// String prevents accidental secret disclosure via fmt formatting.
func (Secrets) String() string { return "[REDACTED SECRETS]" }

// GoString prevents accidental secret disclosure via %#v formatting.
func (Secrets) GoString() string { return "[REDACTED SECRETS]" }

// Resolved combines validated configuration, resolved endpoints, and in-memory secrets.
type Resolved struct {
	Config          Config
	BaseURL         string
	LogsEndpoint    string
	MetricsEndpoint string
	Headers         map[string]string
	Secrets         Secrets
}

// KnownControlPlaneCategories enumerates valid Events API v3 control-plane
// categories accepted by scope.control_plane_categories.
var KnownControlPlaneCategories = []string{
	"access-token",
	"account",
	"billing",
	"custom-email-template",
	"developer-watchtower",
	"device",
	"file",
	"group",
	"integration",
	"invitation",
	"item-share-settings",
	"managed-account",
	"managed-credential",
	"mfa",
	"msp-integration",
	"oauth-app",
	"oauth-grant",
	"oidc-issuer",
	"policy",
	"policy-template",
	"receiver",
	"recovery-key",
	"report",
	"settings",
	"sign-in",
	"sso-settings",
	"user",
	"vault-item-template",
}

// LoadFile reads, parses, applies defaults/env precedence, validates, and
// resolves secret references from path.
func LoadFile(path string) (*Resolved, error) {
	return LoadFileWithEnv(path, os.LookupEnv)
}

// LoadFileWithEnv behaves like LoadFile using a custom environment lookup
// function (intended for deterministic tests).
func LoadFileWithEnv(path string, lookupEnv func(string) (string, bool)) (*Resolved, error) {
	data, err := safefile.ReadRegular(path, MaxConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", filepath.Clean(path), err)
	}
	return LoadBytes(data, lookupEnv)
}

// LoadBytes parses YAML configuration bytes using strict field and duplicate-key checks.
func LoadBytes(data []byte, lookupEnv func(string) (string, bool)) (*Resolved, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	var cfg Config
	if err := yaml.Load(data, &cfg, yaml.WithKnownFields(), yaml.WithUniqueKeys()); err != nil {
		return nil, fmt.Errorf("config: parse yaml: %w", err)
	}

	applyDefaults(&cfg)
	return validateAndResolve(cfg, lookupEnv)
}

func applyDefaults(cfg *Config) {
	if strings.TrimSpace(cfg.OnePassword.AccountID) == "" {
		cfg.OnePassword.AccountID = "-"
	}
	if cfg.Polling.Interval == 0 {
		cfg.Polling.Interval = Duration(60 * time.Second)
	}
	if cfg.Polling.InitialLookback == 0 {
		cfg.Polling.InitialLookback = Duration(time.Hour)
	}
	if cfg.Polling.Overlap == 0 {
		cfg.Polling.Overlap = Duration(5 * time.Minute)
	}
	if cfg.Polling.LateIndexMargin == 0 {
		cfg.Polling.LateIndexMargin = Duration(2 * time.Minute)
	}
	if cfg.Polling.MaxPageSize == 0 {
		cfg.Polling.MaxPageSize = 1000
	}
	if cfg.Polling.MaxPagesPerSlice == 0 {
		cfg.Polling.MaxPagesPerSlice = 50
	}
	if cfg.Polling.CatchupSliceDuration == 0 {
		cfg.Polling.CatchupSliceDuration = Duration(time.Hour)
	}
	if cfg.Polling.RequestTimeout == 0 {
		cfg.Polling.RequestTimeout = Duration(30 * time.Second)
	}
	if strings.TrimSpace(cfg.Scope.Mode) == "" {
		cfg.Scope.Mode = "tenant"
	}
	if strings.TrimSpace(cfg.Privacy.ActorIDMode) == "" {
		if cfg.Privacy.StripPII {
			cfg.Privacy.ActorIDMode = "omit"
		} else {
			cfg.Privacy.ActorIDMode = "raw"
		}
	}
	if strings.TrimSpace(cfg.State.Directory) == "" {
		cfg.State.Directory = "/var/lib/1password2otel"
	}
	if cfg.State.MaxDedupEntries == 0 {
		cfg.State.MaxDedupEntries = 250000
	}
	if strings.TrimSpace(cfg.OTLP.Compression) == "" {
		cfg.OTLP.Compression = "gzip"
	}
	if cfg.OTLP.Timeout == 0 {
		cfg.OTLP.Timeout = Duration(15 * time.Second)
	}
	if cfg.OTLP.BatchSize == 0 {
		cfg.OTLP.BatchSize = 128
	}
	if cfg.OTLP.MetricsInterval == 0 {
		cfg.OTLP.MetricsInterval = Duration(30 * time.Second)
	}
	if cfg.Admin.Listen == "" {
		cfg.Admin.Listen = "127.0.0.1:8080"
	}
	if strings.TrimSpace(cfg.Enrichment.Mode) == "" {
		cfg.Enrichment.Mode = "none"
	}
}

func validateAndResolve(cfg Config, lookupEnv func(string) (string, bool)) (*Resolved, error) {
	// 1. 1Password region, base URL, account, and OAuth secrets.
	region := onepassword.Region(strings.ToLower(strings.TrimSpace(cfg.OnePassword.Region)))
	defaultBaseURL, err := region.BaseURL()
	if err != nil {
		return nil, fmt.Errorf("config: onepassword.region: %w", err)
	}
	cfg.OnePassword.Region = string(region)

	baseURL := defaultBaseURL
	if strings.TrimSpace(cfg.OnePassword.BaseURL) != "" {
		baseURL, err = onepassword.ValidateBaseURL(cfg.OnePassword.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("config: onepassword.base_url: %w", err)
		}
	}

	accountID, err := onepassword.ValidateAccountID(cfg.OnePassword.AccountID)
	if err != nil {
		return nil, fmt.Errorf("config: onepassword.account_id: %w", err)
	}
	cfg.OnePassword.AccountID = accountID

	if alias := strings.TrimSpace(cfg.OnePassword.AccountAlias); alias != "" {
		if err := validateAlias("onepassword.account_alias", alias); err != nil {
			return nil, err
		}
		cfg.OnePassword.AccountAlias = alias
	}

	clientID, err := resolveRequiredSecret("onepassword.oauth.client_id", cfg.OnePassword.OAuth.ClientIDFile, cfg.OnePassword.OAuth.ClientIDEnv, lookupEnv)
	if err != nil {
		return nil, err
	}
	clientSecret, err := resolveRequiredSecret("onepassword.oauth.client_secret", cfg.OnePassword.OAuth.ClientSecretFile, cfg.OnePassword.OAuth.ClientSecretEnv, lookupEnv)
	if err != nil {
		return nil, err
	}

	// 2. Polling bounds.
	if err := validatePolling(cfg.Polling); err != nil {
		return nil, err
	}

	// 3. Scope mode and alias caps.
	if err := validateScope(&cfg.Scope); err != nil {
		return nil, err
	}

	// 4. Privacy & Day-1 HMAC-SHA256 key.
	hmacKey, err := validatePrivacy(&cfg.Privacy, lookupEnv)
	if err != nil {
		return nil, err
	}

	// 4b. Optional item/vault metadata enrichment (none | catalog_file | sdk).
	saToken, err := validateEnrichment(&cfg.Enrichment, lookupEnv)
	if err != nil {
		return nil, err
	}

	// 5. State directory & dedup bounds.
	stateDir := strings.TrimSpace(cfg.State.Directory)
	if stateDir == "" {
		return nil, errors.New("config: state.directory must not be empty")
	}
	cfg.State.Directory = filepath.Clean(stateDir)
	if cfg.State.MaxDedupEntries < 1000 || cfg.State.MaxDedupEntries > 1000000 {
		return nil, fmt.Errorf("config: state.max_dedup_entries must be in 1000..1000000, got %d", cfg.State.MaxDedupEntries)
	}

	// 6. OTLP endpoints, headers, and auth (YAML overrides OTEL_EXPORTER_OTLP_* env).
	logsEP, metricsEP, headers, otlpAuth, err := validateOTLP(&cfg.OTLP, lookupEnv)
	if err != nil {
		return nil, err
	}

	// 7. Loopback-only admin health listen address.
	if err := validateAdmin(&cfg.Admin); err != nil {
		return nil, err
	}

	return &Resolved{
		Config:          cfg,
		BaseURL:         baseURL,
		LogsEndpoint:    logsEP,
		MetricsEndpoint: metricsEP,
		Headers:         headers,
		Secrets: Secrets{
			OAuthClientID:       clientID,
			OAuthClientSecret:   clientSecret,
			HMACKey:             hmacKey,
			OTLPAuthHeader:      otlpAuth,
			ServiceAccountToken: saToken,
		},
	}, nil
}

func validatePolling(p PollingConfig) error {
	if p.Interval.Std() < 5*time.Second || p.Interval.Std() > 24*time.Hour {
		return fmt.Errorf("config: polling.interval must be between 5s and 24h, got %s", p.Interval.Std())
	}
	if p.InitialLookback.Std() < time.Minute || p.InitialLookback.Std() > MaxRetentionLookback {
		return fmt.Errorf("config: polling.initial_lookback must be between 1m and 120d, got %s", p.InitialLookback.Std())
	}
	if p.Overlap.Std() < 0 || p.Overlap.Std() > time.Hour {
		return fmt.Errorf("config: polling.overlap must be between 0s and 1h, got %s", p.Overlap.Std())
	}
	if p.LateIndexMargin.Std() < 0 || p.LateIndexMargin.Std() > 30*time.Minute {
		return fmt.Errorf("config: polling.late_index_margin must be between 0s and 30m, got %s", p.LateIndexMargin.Std())
	}
	if p.MaxPageSize < 1 || p.MaxPageSize > 1000 {
		return fmt.Errorf("config: polling.max_page_size must be in 1..1000, got %d", p.MaxPageSize)
	}
	if p.MaxPagesPerSlice < 1 || p.MaxPagesPerSlice > 500 {
		return fmt.Errorf("config: polling.max_pages_per_slice must be in 1..500, got %d", p.MaxPagesPerSlice)
	}
	if p.CatchupSliceDuration.Std() < time.Minute || p.CatchupSliceDuration.Std() > 24*time.Hour {
		return fmt.Errorf("config: polling.catchup_slice_duration must be between 1m and 24h, got %s", p.CatchupSliceDuration.Std())
	}
	if p.RequestTimeout.Std() < 2*time.Second || p.RequestTimeout.Std() > 5*time.Minute {
		return fmt.Errorf("config: polling.request_timeout must be between 2s and 5m, got %s", p.RequestTimeout.Std())
	}
	return nil
}

func validateScope(s *ScopeConfig) error {
	mode := strings.ToLower(strings.TrimSpace(s.Mode))
	switch mode {
	case "tenant", "scoped":
		s.Mode = mode
	default:
		return fmt.Errorf("config: scope.mode must be 'tenant' or 'scoped', got %q", s.Mode)
	}

	if len(s.Vaults) > MaxScopeAliases {
		return fmt.Errorf("config: scope.vaults exceeds maximum of %d entries (%d)", MaxScopeAliases, len(s.Vaults))
	}
	for id, alias := range s.Vaults {
		if strings.TrimSpace(id) == "" {
			return errors.New("config: scope.vaults contains an empty vault ID")
		}
		if err := validateAlias("scope.vaults["+id+"]", alias); err != nil {
			return err
		}
	}

	if len(s.ServiceAccounts) > MaxScopeAliases {
		return fmt.Errorf("config: scope.service_accounts exceeds maximum of %d entries (%d)", MaxScopeAliases, len(s.ServiceAccounts))
	}
	for id, alias := range s.ServiceAccounts {
		if strings.TrimSpace(id) == "" {
			return errors.New("config: scope.service_accounts contains an empty service-account ID")
		}
		if err := validateAlias("scope.service_accounts["+id+"]", alias); err != nil {
			return err
		}
	}

	if s.Mode == "scoped" && len(s.Vaults) == 0 && len(s.ServiceAccounts) == 0 {
		return errors.New("config: scope.mode 'scoped' requires at least one entry in scope.vaults or scope.service_accounts")
	}

	for i, cat := range s.ControlPlaneCategories {
		norm := strings.ToLower(strings.TrimSpace(cat))
		if !slices.Contains(KnownControlPlaneCategories, norm) {
			return fmt.Errorf("config: scope.control_plane_categories[%d]: unknown category %q", i, cat)
		}
		s.ControlPlaneCategories[i] = norm
	}

	return nil
}

func validatePrivacy(p *PrivacyConfig, lookupEnv func(string) (string, bool)) ([]byte, error) {
	mode := strings.ToLower(strings.TrimSpace(p.ActorIDMode))
	switch mode {
	case "raw", "hmac", "omit":
		p.ActorIDMode = mode
	default:
		return nil, fmt.Errorf("config: privacy.actor_id_mode must be 'raw', 'hmac', or 'omit', got %q", p.ActorIDMode)
	}

	needsKey := p.ActorIDMode == "hmac" || p.EmitActorHMAC
	hasFile := strings.TrimSpace(p.HMACKeyFile) != ""
	hasEnv := strings.TrimSpace(p.HMACKeyEnv) != ""
	if hasFile && hasEnv {
		return nil, errors.New("config: privacy.hmac_key_file and privacy.hmac_key_env are mutually exclusive")
	}
	if !needsKey && !hasFile && !hasEnv {
		return nil, nil
	}
	if needsKey && !hasFile && !hasEnv {
		return nil, errors.New("config: privacy.hmac_key_file or privacy.hmac_key_env is required when actor_id_mode is 'hmac' or emit_actor_hmac is true")
	}

	var raw []byte
	if hasFile {
		data, err := safefile.ReadRegular(p.HMACKeyFile, safefile.MaxSecretBytes)
		if err != nil {
			return nil, fmt.Errorf("config: privacy.hmac_key_file: %w", err)
		}
		raw = normalizeHMACKeyBytes(data)
	} else {
		val, ok := lookupEnv(strings.TrimSpace(p.HMACKeyEnv))
		if !ok || strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("config: privacy.hmac_key_env %q is not set or empty", p.HMACKeyEnv)
		}
		raw = normalizeHMACKeyBytes([]byte(val))
	}

	if len(raw) < MinHMACKeyBytes {
		return nil, fmt.Errorf("config: privacy HMAC key must be at least %d bytes, got %d", MinHMACKeyBytes, len(raw))
	}
	return raw, nil
}

func validateEnrichment(e *EnrichmentConfig, lookupEnv func(string) (string, bool)) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(e.Mode))
	if mode == "" {
		mode = "none"
	}
	e.Mode = mode

	catFile := strings.TrimSpace(e.CatalogFile)
	e.CatalogFile = catFile
	saFile := strings.TrimSpace(e.ServiceAccountTokenFile)
	saEnv := strings.TrimSpace(e.ServiceAccountTokenEnv)

	switch mode {
	case "none":
		if catFile != "" || saFile != "" || saEnv != "" || len(e.Vaults) > 0 || e.IncludePersonalVaults {
			return "", errors.New("config: enrichment.mode 'none' must not set catalog_file, service_account_token_*, vaults, or include_personal_vaults")
		}
		return "", nil

	case "catalog_file":
		if catFile == "" {
			return "", errors.New("config: enrichment.catalog_file is required when enrichment.mode is 'catalog_file'")
		}
		if saFile != "" || saEnv != "" || len(e.Vaults) > 0 {
			return "", errors.New("config: enrichment.mode 'catalog_file' must not set service_account_token_* or vaults")
		}
		e.CatalogFile = filepath.Clean(catFile)
		if e.RefreshInterval == 0 {
			e.RefreshInterval = Duration(5 * time.Minute)
		}
		if e.RefreshInterval.Std() < 10*time.Second || e.RefreshInterval.Std() > 24*time.Hour {
			return "", fmt.Errorf("config: enrichment.refresh_interval for catalog_file must be between 10s and 24h, got %s", e.RefreshInterval.Std())
		}
		return "", nil

	case "sdk":
		// catalog_file is optional in sdk mode: it layers extra entries (such as
		// Personal vault items the Service Account cannot list) under the SDK data.
		if catFile != "" {
			e.CatalogFile = filepath.Clean(catFile)
		} else if e.IncludePersonalVaults {
			return "", errors.New("config: enrichment.include_personal_vaults requires enrichment.catalog_file in sdk mode (1Password Service Accounts cannot list Personal vaults)")
		}
		token, err := resolveRequiredSecret("enrichment.service_account_token", saFile, saEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		if e.RefreshInterval == 0 {
			e.RefreshInterval = Duration(15 * time.Minute)
		}
		if e.RefreshInterval.Std() < time.Minute || e.RefreshInterval.Std() > 24*time.Hour {
			return "", fmt.Errorf("config: enrichment.refresh_interval for sdk must be between 1m and 24h, got %s", e.RefreshInterval.Std())
		}
		cleanedVaults := make([]string, 0, len(e.Vaults))
		for i, v := range e.Vaults {
			trimmed := strings.TrimSpace(v)
			if trimmed == "" {
				return "", fmt.Errorf("config: enrichment.vaults[%d] must not be empty", i)
			}
			cleanedVaults = append(cleanedVaults, trimmed)
		}
		e.Vaults = cleanedVaults
		return token, nil

	default:
		return "", fmt.Errorf("config: enrichment.mode must be 'none', 'catalog_file', or 'sdk', got %q", e.Mode)
	}
}

// normalizeHMACKeyBytes preserves raw binary 32-byte keys (such as `openssl rand 32`)
// while stripping trailing CR/LF from printable ASCII keys (such as hex/base64 files).
func normalizeHMACKeyBytes(in []byte) []byte {
	if len(in) == MinHMACKeyBytes {
		cp := make([]byte, len(in))
		copy(cp, in)
		return cp
	}
	trimmed := bytes.TrimRight(in, "\r\n")
	if isPrintableASCII(trimmed) && len(trimmed) >= MinHMACKeyBytes {
		cp := make([]byte, len(trimmed))
		copy(cp, trimmed)
		return cp
	}
	cp := make([]byte, len(in))
	copy(cp, in)
	return cp
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func validateOTLP(o *OTLPConfig, lookupEnv func(string) (string, bool)) (logsEP, metricsEP string, headers map[string]string, authHeader string, err error) {
	comp := strings.ToLower(strings.TrimSpace(o.Compression))
	switch comp {
	case "gzip", "none":
		o.Compression = comp
	default:
		return "", "", nil, "", fmt.Errorf("config: otlp.compression must be 'gzip' or 'none', got %q", o.Compression)
	}
	if o.Timeout.Std() < time.Second || o.Timeout.Std() > 5*time.Minute {
		return "", "", nil, "", fmt.Errorf("config: otlp.timeout must be between 1s and 5m, got %s", o.Timeout.Std())
	}
	if o.BatchSize < 1 || o.BatchSize > 512 {
		return "", "", nil, "", fmt.Errorf("config: otlp.batch_size must be in 1..512, got %d", o.BatchSize)
	}
	if o.MetricsInterval.Std() < 5*time.Second || o.MetricsInterval.Std() > 15*time.Minute {
		return "", "", nil, "", fmt.Errorf("config: otlp.metrics_interval must be between 5s and 15m, got %s", o.MetricsInterval.Std())
	}

	// Resolve base endpoint with standard OTel precedence: YAML > OTEL_EXPORTER_OTLP_ENDPOINT.
	baseEP := strings.TrimSpace(o.Endpoint)
	if baseEP == "" {
		if envBase, ok := lookupEnv("OTEL_EXPORTER_OTLP_ENDPOINT"); ok {
			baseEP = strings.TrimSpace(envBase)
		}
	}

	// Logs endpoint: YAML logs_endpoint > YAML endpoint+/v1/logs > OTEL_EXPORTER_OTLP_LOGS_ENDPOINT > env base+/v1/logs.
	logsRaw := strings.TrimSpace(o.LogsEndpoint)
	switch {
	case logsRaw != "":
		logsEP, err = validateOTLPURL("otlp.logs_endpoint", logsRaw)
	case strings.TrimSpace(o.Endpoint) != "":
		logsEP, err = joinOTLPPath("otlp.endpoint", o.Endpoint, "/v1/logs")
	default:
		if envLogs, ok := lookupEnv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"); ok && strings.TrimSpace(envLogs) != "" {
			logsEP, err = validateOTLPURL("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", envLogs)
		} else if baseEP != "" {
			logsEP, err = joinOTLPPath("OTEL_EXPORTER_OTLP_ENDPOINT", baseEP, "/v1/logs")
		} else {
			return "", "", nil, "", errors.New("config: otlp.endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is required")
		}
	}
	if err != nil {
		return "", "", nil, "", err
	}

	// Metrics endpoint: YAML metrics_endpoint > YAML endpoint+/v1/metrics > OTEL_EXPORTER_OTLP_METRICS_ENDPOINT > env base+/v1/metrics.
	metricsRaw := strings.TrimSpace(o.MetricsEndpoint)
	switch {
	case metricsRaw != "":
		metricsEP, err = validateOTLPURL("otlp.metrics_endpoint", metricsRaw)
	case strings.TrimSpace(o.Endpoint) != "":
		metricsEP, err = joinOTLPPath("otlp.endpoint", o.Endpoint, "/v1/metrics")
	default:
		if envMetrics, ok := lookupEnv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"); ok && strings.TrimSpace(envMetrics) != "" {
			metricsEP, err = validateOTLPURL("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", envMetrics)
		} else if baseEP != "" {
			metricsEP, err = joinOTLPPath("OTEL_EXPORTER_OTLP_ENDPOINT", baseEP, "/v1/metrics")
		} else {
			return "", "", nil, "", errors.New("config: otlp.endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is required")
		}
	}
	if err != nil {
		return "", "", nil, "", err
	}

	// Merge headers: OTEL_EXPORTER_OTLP_HEADERS < explicit YAML otlp.headers.
	headers = make(map[string]string)
	if rawEnvHeaders, ok := lookupEnv("OTEL_EXPORTER_OTLP_HEADERS"); ok && strings.TrimSpace(rawEnvHeaders) != "" {
		parsedHeaders, hErr := parseOTLPHeadersEnv(rawEnvHeaders)
		if hErr != nil {
			return "", "", nil, "", fmt.Errorf("config: OTEL_EXPORTER_OTLP_HEADERS: %w", hErr)
		}
		for k, v := range parsedHeaders {
			headers[k] = v
		}
	}
	for k, v := range o.Headers {
		key := strings.TrimSpace(k)
		if key == "" {
			return "", "", nil, "", errors.New("config: otlp.headers contains an empty header name")
		}
		if strings.EqualFold(key, "authorization") {
			return "", "", nil, "", errors.New("config: do not put Authorization in otlp.headers; use otlp.auth secret references")
		}
		headers[key] = strings.TrimSpace(v)
	}

	// Resolve OTLP authentication (Basic XOR Bearer).
	authHeader, err = resolveOTLPAuth(o.Auth, lookupEnv)
	if err != nil {
		return "", "", nil, "", err
	}

	// Authorization needs TLS off the local host. It comes from otlp.auth or, as
	// otlp.headers rejects it, from a headers environment variable. Other
	// headers, such as a tenant ID, may go over http.
	hasAuth := authHeader != ""
	for name := range headers {
		hasAuth = hasAuth || strings.EqualFold(name, "authorization")
	}
	// With no other headers, the metrics exporter reads this variable itself.
	metricsAuth := hasAuth
	if len(headers) == 0 {
		raw, _ := lookupEnv("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
		for entry := range strings.SplitSeq(raw, ",") {
			name, _, ok := strings.Cut(entry, "=")
			metricsAuth = metricsAuth || (ok && strings.EqualFold(strings.TrimSpace(name), "authorization"))
		}
	}
	if hasAuth && isRemotePlaintext(logsEP) {
		return "", "", nil, "", errors.New("config: the OTLP logs endpoint must use https when it takes authentication (http is allowed only on loopback)")
	}
	if metricsAuth && isRemotePlaintext(metricsEP) {
		return "", "", nil, "", errors.New("config: the OTLP metrics endpoint must use https when it takes authentication (http is allowed only on loopback)")
	}

	return logsEP, metricsEP, headers, authHeader, nil
}

// isRemotePlaintext reports whether a validated OTLP URL uses http to a host
// other than localhost or a loopback address.
func isRemotePlaintext(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback())
}

func resolveOTLPAuth(a OTLPAuthConfig, lookupEnv func(string) (string, bool)) (string, error) {
	hasBasicUser := strings.TrimSpace(a.BasicUsernameFile) != "" || strings.TrimSpace(a.BasicUsernameEnv) != ""
	hasBasicPass := strings.TrimSpace(a.BasicPasswordFile) != "" || strings.TrimSpace(a.BasicPasswordEnv) != ""
	hasBearer := strings.TrimSpace(a.BearerTokenFile) != "" || strings.TrimSpace(a.BearerTokenEnv) != ""

	if (hasBasicUser || hasBasicPass) && hasBearer {
		return "", errors.New("config: otlp.auth basic and bearer credentials are mutually exclusive")
	}
	if hasBasicUser != hasBasicPass {
		return "", errors.New("config: otlp.auth basic authentication requires both username and password")
	}
	if hasBasicUser {
		user, err := resolveRequiredSecret("otlp.auth.basic_username", a.BasicUsernameFile, a.BasicUsernameEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		pass, err := resolveRequiredSecret("otlp.auth.basic_password", a.BasicPasswordFile, a.BasicPasswordEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)), nil
	}
	if hasBearer {
		tok, err := resolveRequiredSecret("otlp.auth.bearer_token", a.BearerTokenFile, a.BearerTokenEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		return "Bearer " + tok, nil
	}
	return "", nil
}

func validateOTLPURL(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("config: %s: %w", field, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("config: %s: scheme must be http or https, got %q", field, parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("config: %s: host must not be empty", field)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("config: %s: embedded URL credentials are not allowed; use otlp.auth", field)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("config: %s: query and fragment are not allowed", field)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func joinOTLPPath(field, baseRaw, suffix string) (string, error) {
	cleanBase, err := validateOTLPURL(field, baseRaw)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(cleanBase, suffix) {
		return cleanBase, nil
	}
	return cleanBase + suffix, nil
}

func parseOTLPHeadersEnv(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("malformed header pair %q", entry)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			return nil, errors.New("empty header name")
		}
		if unescaped, err := url.QueryUnescape(v); err == nil {
			v = unescaped
		}
		out[k] = v
	}
	return out, nil
}

func validateAdmin(a *AdminConfig) error {
	addr := strings.TrimSpace(a.Listen)
	if addr == "" || strings.EqualFold(addr, "disabled") {
		a.Listen = ""
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: admin.listen %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("config: admin.listen %q: port must not be empty", addr)
	}
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("config: admin.listen %q must bind to a loopback address (127.0.0.1, ::1, or localhost)", addr)
		}
	}
	a.Listen = addr
	return nil
}

func resolveRequiredSecret(field, filePath, envName string, lookupEnv func(string) (string, bool)) (string, error) {
	f := strings.TrimSpace(filePath)
	e := strings.TrimSpace(envName)
	if f != "" && e != "" {
		return "", fmt.Errorf("config: %s_file and %s_env are mutually exclusive", field, field)
	}
	if f == "" && e == "" {
		return "", fmt.Errorf("config: one of %s_file or %s_env is required", field, field)
	}
	if f != "" {
		val, err := safefile.ReadSecret(f)
		if err != nil {
			return "", fmt.Errorf("config: %s_file: %w", field, err)
		}
		return val, nil
	}
	val, ok := lookupEnv(e)
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("config: %s_env %q is not set or empty", field, e)
	}
	return strings.TrimSpace(val), nil
}

func validateAlias(field, alias string) error {
	if alias == "" {
		return fmt.Errorf("config: %s must not be empty", field)
	}
	if len(alias) > 64 {
		return fmt.Errorf("config: %s exceeds 64 characters", field)
	}
	for _, r := range alias {
		if r <= 0x20 || r >= 0x7f {
			return fmt.Errorf("config: %s must contain printable non-whitespace ASCII characters", field)
		}
	}
	return nil
}
