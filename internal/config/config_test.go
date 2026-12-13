package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSecretFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatalf("write secret %s: %v", name, err)
	}
	return p
}

func TestLoadBytesDefaultsAndSecretsRedaction(t *testing.T) {
	dir := t.TempDir()
	cidFile := writeSecretFile(t, dir, "cid", []byte("CLIENT_ID_SYNTHETIC\n"))
	csecFile := writeSecretFile(t, dir, "csec", []byte("CLIENT_SECRET_SYNTHETIC\n"))
	userFile := writeSecretFile(t, dir, "otlp_user", []byte("100001\n"))
	passFile := writeSecretFile(t, dir, "otlp_pass", []byte("OTLP_PASS_SYNTHETIC\n"))

	// 32-byte raw binary key ending with 0x0a to ensure binary keys are preserved intact.
	rawKey := bytes.Repeat([]byte{0xab}, 31)
	rawKey = append(rawKey, '\n')
	hmacFile := writeSecretFile(t, dir, "hmac_key", rawKey)

	yamlCfg := fmt.Sprintf(`
onepassword:
  region: eu
  oauth:
    client_id_file: %s
    client_secret_file: %s
privacy:
  emit_actor_hmac: true
  hmac_key_file: %s
otlp:
  endpoint: https://otlp.example.com/otlp
  auth:
    basic_username_file: %s
    basic_password_file: %s
`, cidFile, csecFile, hmacFile, userFile, passFile)

	res, err := LoadBytes([]byte(yamlCfg), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}

	if res.BaseURL != "https://api.1password.eu" {
		t.Fatalf("BaseURL = %q", res.BaseURL)
	}
	if res.Config.OnePassword.AccountID != "-" {
		t.Fatalf("AccountID = %q, want '-'", res.Config.OnePassword.AccountID)
	}
	if res.Config.Scope.Mode != "tenant" {
		t.Fatalf("Scope.Mode = %q, want tenant", res.Config.Scope.Mode)
	}
	if res.Config.Privacy.StripPII {
		t.Fatalf("StripPII = true, want false by default")
	}
	if res.Config.Privacy.ActorIDMode != "raw" {
		t.Fatalf("ActorIDMode = %q, want raw", res.Config.Privacy.ActorIDMode)
	}
	if !res.Config.Scope.IgnoreSelfOAuth() {
		t.Fatalf("IgnoreSelfOAuth = false, want true by default")
	}
	if res.LogsEndpoint != "https://otlp.example.com/otlp/v1/logs" {
		t.Fatalf("LogsEndpoint = %q", res.LogsEndpoint)
	}
	if res.MetricsEndpoint != "https://otlp.example.com/otlp/v1/metrics" {
		t.Fatalf("MetricsEndpoint = %q", res.MetricsEndpoint)
	}
	if !strings.HasPrefix(res.Secrets.OTLPAuthHeader, "Basic ") {
		t.Fatalf("OTLPAuthHeader missing Basic prefix")
	}
	if len(res.Secrets.HMACKey) != 32 || res.Secrets.HMACKey[31] != '\n' {
		t.Fatalf("raw 32-byte HMAC key altered: len=%d", len(res.Secrets.HMACKey))
	}
	if res.Config.Polling.Interval.Std() != 60*time.Second {
		t.Fatalf("Interval = %s, want 60s", res.Config.Polling.Interval.Std())
	}

	// Ensure Secrets formatting never leaks credential material.
	for _, formatted := range []string{fmt.Sprint(res.Secrets), fmt.Sprintf("%#v", res.Secrets)} {
		for _, leak := range []string{"CLIENT_ID_SYNTHETIC", "CLIENT_SECRET_SYNTHETIC", "OTLP_PASS_SYNTHETIC"} {
			if strings.Contains(formatted, leak) {
				t.Errorf("Secrets formatting leaked %q: %s", leak, formatted)
			}
		}
	}
}

func TestLoadBytesRejectsStrictYAMLErrorsAndInvalidConfig(t *testing.T) {
	env := map[string]string{
		"CID":  "cid-val",
		"CSEC": "csec-val",
		"HMAC": strings.Repeat("a", 16), // too short
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "unknown field rejected",
			yaml: `
onepassword:
  region: eu
  unknown_key: true
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "unknown_key",
		},
		{
			name: "duplicate key rejected",
			yaml: `
onepassword:
  region: eu
  region: us
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "already defined",
		},
		{
			name: "scoped mode without vaults or SAs rejected",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
scope:
  mode: scoped
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "requires at least one entry",
		},
		{
			name: "hmac mode with short key rejected",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
privacy:
  actor_id_mode: hmac
  hmac_key_env: HMAC
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "at least 32 bytes",
		},
		{
			name: "non-loopback admin listen rejected",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
otlp:
  endpoint: http://127.0.0.1:4318
admin:
  listen: 0.0.0.0:8080
`,
			wantErr: "loopback",
		},
		{
			name: "authorization header in otlp.headers rejected",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
otlp:
  endpoint: http://127.0.0.1:4318
  headers:
    Authorization: Bearer bad
`,
			wantErr: "otlp.auth",
		},
		{
			name: "secret file and env mutually exclusive",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_file: /tmp/a
    client_id_env: CID
    client_secret_env: CSEC
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "mutually exclusive",
		},
		{
			name: "enrichment none rejects catalog_file",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: none
  catalog_file: /etc/1password2otel/catalog.json
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "must not set catalog_file",
		},
		{
			name: "enrichment catalog_file requires path",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: catalog_file
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "catalog_file is required",
		},
		{
			name: "enrichment sdk rejects catalog_file and requires token",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: sdk
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "enrichment.service_account_token_file or enrichment.service_account_token_env is required",
		},
		{
			name: "enrichment sdk rejects refresh below 1m",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: sdk
  service_account_token_env: CID
  refresh_interval: 30s
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "between 1m and 24h",
		},
		{
			name: "enrichment none rejects include_personal_vaults",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: none
  include_personal_vaults: true
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "include_personal_vaults",
		},
		{
			name: "enrichment sdk include_personal_vaults requires catalog_file",
			yaml: `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: sdk
  service_account_token_env: CID
  include_personal_vaults: true
otlp:
  endpoint: http://127.0.0.1:4318
`,
			wantErr: "include_personal_vaults requires enrichment.catalog_file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.yaml), lookup)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestLoadBytesSDKWithCatalogFileOverlayAndPersonalVaults(t *testing.T) {
	env := map[string]string{"CID": "cid-val", "CSEC": "csec-val", "SA": "ops_synthetic_token"}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
	yamlCfg := `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
enrichment:
  mode: sdk
  service_account_token_env: SA
  catalog_file: /etc/1password2otel/catalog/personal.json
  include_personal_vaults: true
otlp:
  endpoint: http://127.0.0.1:4318
`
	res, err := LoadBytes([]byte(yamlCfg), lookup)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	e := res.Config.Enrichment
	if e.CatalogFile != "/etc/1password2otel/catalog/personal.json" {
		t.Fatalf("CatalogFile = %q", e.CatalogFile)
	}
	if !e.IncludePersonalVaults {
		t.Fatal("IncludePersonalVaults = false, want true")
	}
	if res.Secrets.ServiceAccountToken != "ops_synthetic_token" {
		t.Fatal("service account token not resolved")
	}
}

func TestLoadBytesOTLPEnvPrecedenceAndStripPIIDefaultActorMode(t *testing.T) {
	env := map[string]string{
		"CID":                              "cid-val",
		"CSEC":                             "csec-val",
		"OTEL_EXPORTER_OTLP_ENDPOINT":      "http://127.0.0.1:4318",
		"OTEL_EXPORTER_OTLP_HEADERS":       "X-Env=1,X-Override=from-env",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "http://127.0.0.1:4318/custom/logs",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	yamlCfg := `
onepassword:
  region: us
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
privacy:
  strip_pii: true
otlp:
  headers:
    X-Override: from-yaml
`
	res, err := LoadBytes([]byte(yamlCfg), lookup)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if res.Config.Privacy.ActorIDMode != "omit" {
		t.Fatalf("ActorIDMode with strip_pii=true = %q, want omit", res.Config.Privacy.ActorIDMode)
	}
	if res.LogsEndpoint != "http://127.0.0.1:4318/custom/logs" {
		t.Fatalf("LogsEndpoint = %q", res.LogsEndpoint)
	}
	if res.MetricsEndpoint != "http://127.0.0.1:4318/v1/metrics" {
		t.Fatalf("MetricsEndpoint = %q", res.MetricsEndpoint)
	}
	if res.Headers["X-Env"] != "1" || res.Headers["X-Override"] != "from-yaml" {
		t.Fatalf("Headers = %#v", res.Headers)
	}
}
