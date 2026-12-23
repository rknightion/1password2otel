package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
					var tokens, pages atomic.Int32
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if got := r.UserAgent(); got != mode.userAgent {
							t.Errorf("%s user agent = %q, want %q", r.URL.Path, got, mode.userAgent)
						}
						switch r.Method + " " + r.URL.Path {
						case "POST /v1/oauth/token":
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
					if tokens.Load() != 1 || pages.Load() != wantPages {
						t.Errorf("token requests = %d, page requests = %d; want 1 and %d", tokens.Load(), pages.Load(), wantPages)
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

func liveCheckConfig(t *testing.T, baseURL string) string {
	t.Helper()
	dir := t.TempDir()
	idPath := filepath.Join(dir, "client_id")
	secretPath := filepath.Join(dir, "client_secret")
	catalogPath := filepath.Join(dir, "catalog.json")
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
enrichment:
  mode: catalog_file
  catalog_file: %q
otlp:
  endpoint: %q
`, baseURL, idPath, secretPath, catalogPath, baseURL),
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
		if report["scope"] != nil || string(report["live_checked"]) != "true" || string(report["enrichment_items"]) != "1" {
			t.Errorf("incorrect live config fields in %s", out)
		}
	} else if report["oauth_scope"] != nil || report["live_checked"] != nil {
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
