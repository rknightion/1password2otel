package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emptyEnv(string) (string, bool) { return "", false }

func TestRunVersionAndHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &stdout, &stderr, emptyEnv); code != 0 {
		t.Fatalf("--version exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "1password2otel ") {
		t.Fatalf("unexpected --version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--help"}, &stdout, &stderr, emptyEnv); code != 0 {
		t.Fatalf("--help exit = %d", code)
	}
	if !strings.Contains(stdout.String(), "check --live") {
		t.Fatalf("unexpected --help output: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "backfill --config <path> --since <RFC3339> --before <RFC3339> [--dry-run]") {
		t.Fatalf("unexpected backfill usage in --help output: %q", stdout.String())
	}
}

func TestRunCheckOfflineAndLiveSchemaProbe(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "client_id")
	secPath := filepath.Join(dir, "client_secret")
	if err := os.WriteFile(idPath, []byte("test-client-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secPath, []byte("test-client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("offline check validates region and files", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"check",
			"--region", "eu",
			"--client-id-file", idPath,
			"--client-secret-file", secPath,
		}, &stdout, &stderr, emptyEnv)
		if code != 0 {
			t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "https://api.1password.eu") {
			t.Fatalf("unexpected stdout: %s", stdout.String())
		}
	})

	t.Run("rejects file and env both set", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		env := func(k string) (string, bool) {
			if k == "OP_OAUTH_CLIENT_ID" {
				return "env-id", true
			}
			return "", false
		}
		code := run(context.Background(), []string{
			"check",
			"--region", "eu",
			"--client-id-file", idPath,
			"--client-secret-file", secPath,
		}, &stdout, &stderr, env)
		if code != 2 {
			t.Fatalf("exit = %d, want 2", code)
		}
	})

	t.Run("live probe with --dump-redacted-schema omits PII", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/oauth/token":
				_, _ = w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
			case "/v3/accounts/-/audit-events":
				w.Header().Set("RateLimit-Limit", "600")
				w.Header().Set("RateLimit-Remaining", "599")
				_, _ = w.Write([]byte(`{"results":[{"id":"EVT_CANARY","insert_time":"2026-12-12T19:00:00Z","category":"vault-item-usage","action":"vault-item.fetch","actor":{"type":"service-account","id":"SA_CANARY","email":"person@example.com"},"outcome":{"result":"success"}}],"next_page_token":""}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"check",
			"--live",
			"--base-url", srv.URL,
			"--client-id-file", idPath,
			"--client-secret-file", secPath,
			"--dump-redacted-schema",
		}, &stdout, &stderr, emptyEnv)
		if code != 0 {
			t.Fatalf("exit = %d, stderr = %s", code, stderr.String())
		}
		out := stdout.String()
		for _, leak := range []string{"EVT_CANARY", "SA_CANARY", "person@example.com"} {
			if strings.Contains(out, leak) {
				t.Errorf("probe output leaked %q: %s", leak, out)
			}
		}
		var parsed map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
			t.Fatalf("output is not valid JSON: %v\n%s", err, out)
		}
	})
}

func TestRunCheckWithConfigFile(t *testing.T) {
	dir := t.TempDir()
	idPath := filepath.Join(dir, "client_id")
	secPath := filepath.Join(dir, "client_secret")
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(idPath, []byte("cid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secPath, []byte("csec\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML := "onepassword:\n  region: eu\n  oauth:\n    client_id_file: " + idPath + "\n    client_secret_file: " + secPath + "\notlp:\n  endpoint: http://127.0.0.1:4318\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"check", "--config", cfgPath}, &stdout, &stderr, emptyEnv)
	if code != 0 {
		t.Fatalf("check --config exit = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"config_valid": true`) {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}
}
