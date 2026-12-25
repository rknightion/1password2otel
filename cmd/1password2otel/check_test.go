package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestRunCheckLiveModes(t *testing.T) {
	originalVersion := version
	version = ""
	t.Cleanup(func() { version = originalVersion })

	for _, mode := range []struct {
		name, userAgent, scopeKey string
		lookback                  time.Duration
		pageSize, schemaPageSize  string
	}{
		{"flags", "1password2otel/", "scope", 24 * time.Hour, "10", "10"},
		{"config", "1password2otel/dev", "oauth_scope", 5 * time.Minute, "1", "100"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tc := range []struct {
				name                 string
				schema               bool
				flagError, yamlError string
			}{
				{name: "plain"},
				{name: "schema", schema: true},
				{name: "oauth error", flagError: "oauth token exchange failed: onepassword oauth:", yamlError: "onepassword oauth:"},
				{name: "wrong scope", flagError: "token missing required scope", yamlError: "oauth token missing required scope"},
				{name: "events error", flagError: "audit events probe failed: onepassword events api:", yamlError: "onepassword events api:"},
				{name: "schema error", schema: true, flagError: "summarize schema: onepassword schema:", yamlError: "onepassword schema:"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					pageSize := mode.pageSize
					if tc.schema {
						pageSize = mode.schemaPageSize
					}
					var tokens, pages, otlpChecks atomic.Int32
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						switch r.Method + " " + r.URL.Path {
						case "POST /v1/oauth/token":
							if got := r.UserAgent(); got != mode.userAgent {
								t.Errorf("%s user agent = %q, want %q", r.URL.Path, got, mode.userAgent)
							}
							tokens.Add(1)
							if tc.name == "oauth error" {
								w.WriteHeader(http.StatusBadRequest)
								return
							}
							scope := "audit-events.view"
							if tc.name == "wrong scope" {
								scope = "unrelated.view"
							}
							fmt.Fprintf(w, `{"access_token":"synthetic-token","expires_in":900,"scope":%q}`, scope)
						case "GET /v3/accounts/-/audit-events":
							if got := r.UserAgent(); got != mode.userAgent {
								t.Errorf("%s user agent = %q, want %q", r.URL.Path, got, mode.userAgent)
							}
							pages.Add(1)
							q := r.URL.Query()
							if q.Get("max_page_size") != pageSize || q.Has("page_token") || q.Has("end_time") {
								t.Errorf("query = %v, want a first page of size %s", q, pageSize)
							}
							start, err := time.Parse(time.RFC3339Nano, q.Get("start_time"))
							if age := time.Since(start); err != nil || age < mode.lookback || age > mode.lookback+10*time.Second {
								t.Errorf("start_time = %q, want lookback %s", q.Get("start_time"), mode.lookback)
							}
							if tc.name == "events error" {
								w.WriteHeader(http.StatusServiceUnavailable)
								return
							}
							w.Header().Set("RateLimit-Limit", "600")
							w.Header().Set("RateLimit-Remaining", "599")
							if tc.name == "schema error" {
								fmt.Fprint(w, `{"results":[17]}`)
								return
							}
							fmt.Fprint(w, `{"results":[{"id":"EVENT_CANARY","category":"vault-item-usage"}],"next_page_token":"synthetic-next"}`)
						case "POST /v1/logs":
							var rd io.Reader = r.Body
							if r.Header.Get("Content-Encoding") == "gzip" {
								gz, err := gzip.NewReader(r.Body)
								if err != nil {
									t.Errorf("gzip reader: %v", err)
									w.WriteHeader(http.StatusBadRequest)
									return
								}
								defer func() { _ = gz.Close() }()
								rd = gz
							}
							raw, err := io.ReadAll(rd)
							if err != nil {
								t.Errorf("read OTLP body: %v", err)
								w.WriteHeader(http.StatusBadRequest)
								return
							}
							var req collectorlogspb.ExportLogsServiceRequest
							if err := proto.Unmarshal(raw, &req); err != nil {
								t.Errorf("proto.Unmarshal: %v", err)
								w.WriteHeader(http.StatusBadRequest)
								return
							}
							if len(req.ResourceLogs) != 0 {
								t.Errorf("preflight OTLP ResourceLogs = %d, want 0", len(req.ResourceLogs))
							}
							otlpChecks.Add(1)
							w.WriteHeader(http.StatusOK)
						default:
							t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
							http.NotFound(w, r)
						}
					}))
					defer srv.Close()

					var args []string
					wantError := tc.flagError
					if mode.name == "config" {
						cfgPath := liveCheckConfig(t, srv.URL)
						// Flag-only timeout must not override YAML's probe clients.
						args = []string{"check", "--live", "--config", cfgPath, "--timeout", "1ns"}
						wantError = tc.yamlError
					} else {
						args = []string{"check", "--live", "--base-url", srv.URL}
					}
					if tc.schema {
						args = append(args, "--dump-redacted-schema")
					}
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					var stdout, stderr bytes.Buffer
					code := run(ctx, args, &stdout, &stderr, func(string) (string, bool) { return "synthetic-input", true })
					wantPages := int32(1)
					if tc.name == "oauth error" || tc.name == "wrong scope" {
						wantPages = 0
					}
					wantOTLP := int32(0)
					if mode.name == "config" && wantError == "" {
						wantOTLP = 1
					}
					if tokens.Load() != 1 || pages.Load() != wantPages || otlpChecks.Load() != wantOTLP {
						t.Errorf("token requests = %d, page requests = %d, otlp checks = %d; want 1, %d, and %d", tokens.Load(), pages.Load(), otlpChecks.Load(), wantPages, wantOTLP)
					}
					if wantError != "" {
						if code != 1 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "error: "+wantError) {
							t.Fatalf("exit = %d, stdout = %q, stderr = %q; want %q", code, &stdout, &stderr, wantError)
						}
						return
					}
					if code != 0 || stderr.Len() != 0 || strings.Contains(stdout.String(), "EVENT_CANARY") {
						t.Fatalf("exit = %d, stdout = %q, stderr = %q", code, &stdout, &stderr)
					}
					assertLiveCheckOutput(t, stdout.Bytes(), srv.URL, mode.scopeKey, tc.schema)
				})
			}
		})
	}
}

func TestRunCheckSchemaInsertTimeOrder(t *testing.T) {
	const (
		whole    = `{"insert_time":"2026-01-02T00:00:00Z"}`
		fraction = `{"insert_time":"2026-01-02T00:00:00.000000001Z"}`
		tie      = `{"insert_time":"2026-01-02T01:00:00.000+01:00"}`
		earlier  = `{"insert_time":"2026-01-02T02:00:00+03:00"}`
		later    = `{"insert_time":"2026-01-02T02:00:00+01:00"}`
	)
	for _, tc := range []struct {
		name   string
		events []string
		order  string
	}{
		{"fraction", []string{whole, fraction}, "ascending"},
		{"offset", []string{whole, earlier}, "descending"},
		{"tie", []string{whole, tie}, "equal"},
		{"tie_in_sequence", []string{whole, tie, fraction}, "ascending"},
		{"mixed", []string{fraction, whole, later}, "mixed"},
		{"missing", []string{whole, `{}`, `{"insert_time":""}`, `{"insert_time":null}`, `{"insert_time":17}`}, "insufficient_events"},
		{"malformed", []string{whole, `{"insert_time":"INSERT_TIME_CANARY"}`}, "ascending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/oauth/token":
					fmt.Fprint(w, `{"access_token":"synthetic-token","expires_in":900,"scope":"audit-events.view"}`)
				case "GET /v3/accounts/-/audit-events":
					fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(tc.events, ","))
				case "POST /v1/logs":
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			for _, mode := range []string{"flags", "config"} {
				t.Run(mode, func(t *testing.T) {
					args := []string{"check", "--live", "--dump-redacted-schema"}
					if mode == "config" {
						args = append(args, "--config", liveCheckConfig(t, srv.URL))
					} else {
						args = append(args, "--base-url", srv.URL)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					var stdout, stderr bytes.Buffer
					if code := run(ctx, args, &stdout, &stderr, func(string) (string, bool) { return "synthetic-input", true }); code != 0 || stderr.Len() != 0 {
						t.Fatalf("exit = %d, stderr = %s", code, &stderr)
					}
					var report struct {
						Summary struct {
							EventCount int    `json:"event_count"`
							Order      string `json:"insert_time_order"`
						} `json:"schema_summary"`
					}
					if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
						t.Fatal(err)
					}
					if got := report.Summary.Order; got != tc.order {
						t.Errorf("insert_time_order = %q, want %q", got, tc.order)
					}
					if got := report.Summary.EventCount; got != len(tc.events) {
						t.Errorf("event_count = %d, want %d", got, len(tc.events))
					}
					if out := stdout.String(); strings.Contains(out, "2026-01-02T") || strings.Contains(out, "INSERT_TIME_CANARY") {
						t.Error("redacted report leaked an insert_time value")
					}
				})
			}
		})
	}
}

func liveCheckConfig(t *testing.T, baseURL string) string {
	t.Helper()
	dir := t.TempDir()
	idPath := filepath.Join(dir, "client_id")
	secretPath := filepath.Join(dir, "client_secret")
	catalogPath := filepath.Join(dir, "catalog.json")
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, "config.yaml")
	for path, data := range map[string]string{
		idPath:      "synthetic-client",
		secretPath:  "synthetic-secret",
		catalogPath: `[{"id":"ITEM_CANARY","title":"Synthetic item","vault":{"id":"VAULT_CANARY"}}]`,
		cfgPath: fmt.Sprintf(`onepassword:
  region: eu
  base_url: %q
  oauth:
    client_id_file: %q
    client_secret_file: %q
polling:
  initial_lookback: 5m
  request_timeout: 2s
state:
  directory: %q
enrichment:
  mode: catalog_file
  catalog_file: %q
otlp:
  endpoint: %q
`, baseURL, idPath, secretPath, stateDir, catalogPath, baseURL),
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfgPath
}

func assertLiveCheckOutput(t *testing.T, out []byte, baseURL, scopeKey string, schema bool) {
	t.Helper()
	if scopeKey == "scope" && !schema {
		want := fmt.Sprintf("live check ok: base_url=%s scope=\"audit-events.view\" events=1 has_next_page=true ratelimit_remaining=599/600\n", baseURL)
		if string(out) != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
		return
	}
	var report map[string]json.RawMessage
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("invalid report: %v\n%s", err, out)
	}
	if string(report[scopeKey]) != `"audit-events.view"` || string(report["has_next_page"]) != "true" ||
		!bytes.Contains(report["rate_limit"], []byte(`"Remaining": 599`)) {
		t.Errorf("missing scope or page metadata in %s", out)
	}
	if scopeKey == "oauth_scope" {
		if report["scope"] != nil || string(report["live_checked"]) != "true" ||
			string(report["state_checked"]) != "true" || string(report["otlp_checked"]) != "true" ||
			string(report["enrichment_items"]) != "1" {
			t.Errorf("incorrect live config fields in %s", out)
		}
	} else if report["oauth_scope"] != nil || report["live_checked"] != nil ||
		report["state_checked"] != nil || report["otlp_checked"] != nil {
		t.Errorf("config-only fields in flag report: %s", out)
	}
	if schema {
		if !bytes.Contains(report["schema_summary"], []byte(`"event_count": 1`)) ||
			!bytes.Contains(report["schema_summary"], []byte(`"vault-item-usage"`)) {
			t.Errorf("missing redacted event summary in %s", out)
		}
	} else if report["schema_summary"] != nil {
		t.Errorf("unrequested schema summary: %s", out)
	}
}

func TestRunCheckOfflineIgnoresUnreachableOTLPAndState(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "client_id")
	secretPath := filepath.Join(dir, "client_secret")
	notADir := filepath.Join(dir, "not_a_dir")
	cfgPath := filepath.Join(dir, "config.yaml")
	for path, data := range map[string]string{
		idPath:     "synthetic-client",
		secretPath: "synthetic-secret",
		notADir:    "file",
		cfgPath: fmt.Sprintf(`onepassword:
  region: eu
  oauth:
    client_id_file: %q
    client_secret_file: %q
state:
  directory: %q
otlp:
  endpoint: http://127.0.0.1:1
`, idPath, secretPath, notADir),
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"check", "--config", cfgPath}, &stdout, &stderr, func(string) (string, bool) { return "", false })
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("offline check exit = %d, stderr = %s", code, stderr.String())
	}
	var report map[string]json.RawMessage
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if string(report["config_valid"]) != "true" || report["state_checked"] != nil || report["otlp_checked"] != nil {
		t.Fatalf("unexpected offline report: %s", stdout.String())
	}
}

func clearCheckTLSEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
	} {
		t.Setenv(key, "")
	}
}

func writeSyntheticKeyPair(t *testing.T, dir, prefix string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "synthetic-" + prefix},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestLiveCheckMetricsTLSValidation(t *testing.T) {
	dir := t.TempDir()
	certA, keyA := writeSyntheticKeyPair(t, dir, "a")
	_, keyB := writeSyntheticKeyPair(t, dir, "b")
	invalidPEM := filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(invalidPEM, []byte("not pem data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.pem")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"synthetic-token","expires_in":900,"scope":"audit-events.view"}`))
		case "GET /v3/accounts/-/audit-events":
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "599")
			_, _ = w.Write([]byte(`{"results":[],"next_page_token":""}`))
		case "POST /v1/logs":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgPath := liveCheckConfig(t, srv.URL)

	for _, tc := range []struct {
		name     string
		envs     map[string]string
		wantText string
	}{
		{
			name:     "missing_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": missing},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		},
		{
			name:     "invalid_ca_pem",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": invalidPEM},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		},
		{
			name:     "half_set_metrics_cert_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
		{
			name: "half_set_metrics_key_over_generic",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         keyA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY": keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
		},
		{
			name: "mismatched_client_keypair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         keyB,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearCheckTLSEnv(t)
			for k, v := range tc.envs {
				t.Setenv(k, v)
			}
			hits.Store(0)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var stdout, stderr bytes.Buffer
			code := run(ctx, []string{"check", "--live", "--config", cfgPath}, &stdout, &stderr, func(string) (string, bool) { return "synthetic-input", true })
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.wantText) {
				t.Fatalf("exit = %d, stdout = %q, stderr = %q; want exit 1 and %q", code, stdout.String(), stderr.String(), tc.wantText)
			}
			if hits.Load() != 0 {
				t.Fatalf("live check made %d HTTP requests before failing metrics TLS validation", hits.Load())
			}
		})
	}

	t.Run("offline_ignores_invalid_metrics_tls", func(t *testing.T) {
		clearCheckTLSEnv(t)
		t.Setenv("OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE", missing)

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"check", "--config", cfgPath}, &stdout, &stderr, func(string) (string, bool) { return "", false })
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("offline check exit = %d, stderr = %s", code, stderr.String())
		}
	})
}
