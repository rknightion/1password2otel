// Package proof runs compiled-binary end-to-end behavioural, fault-injection,
// and privacy-canary tests against synthetic local 1Password and OTLP servers.
package proof

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	collectormetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

var (
	sharedBinOnce sync.Once
	sharedBinPath string
	sharedBinErr  error
	sharedBinDir  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedBinDir != "" {
		_ = os.RemoveAll(sharedBinDir)
	}
	os.Exit(code)
}

func buildBinary(t *testing.T) string {
	t.Helper()
	sharedBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "1password2otel-proof-bin-*")
		if err != nil {
			sharedBinErr = fmt.Errorf("mkdirtemp: %w", err)
			return
		}
		sharedBinDir = dir
		bin := filepath.Join(dir, "1password2otel")
		cmd := exec.Command("go", "build", "-ldflags", "-X main.version=v0.1.0-proof -X main.commit=deadbeef", "-o", bin, "../../cmd/1password2otel")
		out, err := cmd.CombinedOutput()
		if err != nil {
			sharedBinErr = fmt.Errorf("build binary: %w\n%s", err, string(out))
			return
		}
		sharedBinPath = bin
	})
	if sharedBinErr != nil {
		t.Fatal(sharedBinErr)
	}
	return sharedBinPath
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func readMaybeGzip(t *testing.T, r *http.Request) []byte {
	t.Helper()
	var rd io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		defer func() { _ = gz.Close() }()
		rd = gz
	}
	b, err := io.ReadAll(rd)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestCompiledBinaryScopedPrivacyCanaryAndMetricsResource(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	cidPath := filepath.Join(dir, "client_id")
	csecPath := filepath.Join(dir, "client_secret")
	hmacPath := filepath.Join(dir, "hmac_key")
	writeFile(t, cidPath, []byte("OAUTH_SELF_CLIENT_26CHARS1\n"))
	writeFile(t, csecPath, []byte("OAUTH_SECRET_CANARY_VALUE\n"))
	writeFile(t, hmacPath, bytes.Repeat([]byte{0x42}, 32))

	canaries := []string{
		"CANARY_PERSON_NAME",
		"canary.alice@example.com",
		"203.0.113.77",
		"2001:db8::42",
		"CANARY_HOME_CITY",
		"CANARY_IPHONE_NAME",
		"CANARY_BROWSER_UA",
		"CANARY_SESSION_ID",
		"CANARY_DIFF_OLD_SECRET",
		"CANARY_DIFF_NEW_SECRET",
		"op_o_c_CANARY_ACCESS_TOKEN",
		"OAUTH_SECRET_CANARY_VALUE",
		"HUMAN_UUID_CANARY_999",
		"VLT_PERSONAL_CANARY",
	}

	now := time.Now().UTC()
	ts := now.Add(-30 * time.Second).Format(time.RFC3339Nano)

	// Synthetic 1Password Events API v3 server serving mixed allowed, personal, self-OAuth, and unknown events.
	opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"op_o_c_CANARY_ACCESS_TOKEN","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
		case "/v3/accounts/-/audit-events":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Date", now.Format(http.TimeFormat))
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "598")
			payload := fmt.Sprintf(`{"results":[
				{
					"id":"EVT_SELF_OAUTH",
					"create_time":%q,"insert_time":%q,
					"category":"access-token","action":"api-access-token.api.create",
					"actor":{"type":"oauth-app","id":"OAUTH_SELF_CLIENT_26CHARS1"},
					"context":{"origin":"API Token Service"},
					"targets":[{"type":"api-access-token","id":"T1","api_access_token":{"subject_type":"client","subject_id":"OAUTH_SELF_CLIENT_26CHARS1"}}],
					"outcome":{"result":"success"}
				},
				{
					"id":"EVT_PERSONAL",
					"create_time":%q,"insert_time":%q,
					"category":"vault-item-usage","action":"vault-item.fetch",
					"actor":{"type":"user","id":"HUMAN_UUID_CANARY_999","name":"CANARY_PERSON_NAME","email":"canary.alice@example.com"},
					"targets":[{"type":"vault","id":"VLT_PERSONAL_CANARY","vault":{"id":"VLT_PERSONAL_CANARY","type":"P","type_description":"personal/employee"}}],
					"outcome":{"result":"success"}
				},
				{
					"id":"EVT_ALLOWED_SHARED",
					"create_time":%q,"insert_time":%q,
					"category":"vault-item-usage","action":"vault-item.fetch",
					"actor":{"type":"user","id":"HUMAN_UUID_CANARY_999","name":"CANARY_PERSON_NAME","email":"canary.alice@example.com"},
					"context":{
						"origin":"1Password CLI",
						"client":{"name":"op","version":"2.30.0"},
						"os":{"name":"Linux","version":"6.12"},
						"device":{"id":"DEV1","name":"CANARY_IPHONE_NAME"},
						"location":{"ip_address":"203.0.113.77","city":"CANARY_HOME_CITY"},
						"session":{"id":"CANARY_SESSION_ID"},
						"user_agent":"CANARY_BROWSER_UA 2001:db8::42"
					},
					"targets":[
						{"type":"vault","id":"VLT_AUTOMATION_1","vault":{"id":"VLT_AUTOMATION_1","type":"U","type_description":"user-created"}},
						{"type":"vault-item","id":"ITEM_AUTO_1","vault_item":{"id":"ITEM_AUTO_1","version":2}}
					],
					"diff":{"type":"item-read","old_value":{"secret":"CANARY_DIFF_OLD_SECRET"},"new_value":{"secret":"CANARY_DIFF_NEW_SECRET"}},
					"outcome":{"result":"success"}
				},
				{
					"id":"EVT_UNKNOWN_CAT",
					"create_time":%q,"insert_time":%q,
					"category":"future-unknown-category","action":"future.op",
					"actor":{"type":"user","id":"HUMAN_UUID_CANARY_999"},
					"outcome":{"result":"success"}
				}
			],"next_page_token":""}`, ts, ts, ts, ts, ts, ts, ts, ts)
			_, _ = w.Write([]byte(payload))
		default:
			http.NotFound(w, r)
		}
	}))
	defer opSrv.Close()

	var mu sync.Mutex
	var rawLogPayloads [][]byte
	var rawMetricPayloads [][]byte
	var receivedLogs []*logspb.LogRecord
	var logsResourceVersion string
	var metricsHasServiceVersion bool
	var metricsHasBuildInfo bool
	logReady := make(chan struct{}, 1)
	metricReady := make(chan struct{}, 1)

	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := readMaybeGzip(t, r)
		switch r.URL.Path {
		case "/v1/logs":
			var req collectorlogspb.ExportLogsServiceRequest
			if err := proto.Unmarshal(raw, &req); err != nil {
				t.Errorf("unmarshal logs: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			rawLogPayloads = append(rawLogPayloads, raw)
			for _, rl := range req.ResourceLogs {
				for _, kv := range rl.GetResource().GetAttributes() {
					if kv.GetKey() == "service.version" {
						logsResourceVersion = kv.GetValue().GetStringValue()
					}
				}
				for _, sl := range rl.ScopeLogs {
					receivedLogs = append(receivedLogs, sl.LogRecords...)
				}
			}
			mu.Unlock()
			select {
			case logReady <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/metrics":
			var req collectormetricspb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(raw, &req); err != nil {
				t.Errorf("unmarshal metrics: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			rawMetricPayloads = append(rawMetricPayloads, raw)
			for _, rm := range req.ResourceMetrics {
				for _, kv := range rm.GetResource().GetAttributes() {
					if kv.GetKey() == "service.version" {
						metricsHasServiceVersion = true
					}
				}
				for _, sm := range rm.ScopeMetrics {
					for _, m := range sm.Metrics {
						if m.GetName() == "onepassword2otel.build_info" {
							metricsHasBuildInfo = true
						}
					}
				}
			}
			mu.Unlock()
			select {
			case metricReady <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer otlpSrv.Close()

	healthAddr := freeLoopbackAddr(t)
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
onepassword:
  region: eu
  base_url: %s
  oauth:
    client_id_file: %s
    client_secret_file: %s
polling:
  interval: 5s
  initial_lookback: 5m
  overlap: 1m
scope:
  mode: scoped
  vaults:
    VLT_AUTOMATION_1: automation
privacy:
  strip_pii: true
  actor_id_mode: hmac
  hmac_key_file: %s
state:
  directory: %s
otlp:
  endpoint: %s
  metrics_interval: 5s
admin:
  listen: %s
`, opSrv.URL, cidPath, csecPath, hmacPath, stateDir, otlpSrv.URL, healthAddr)
	writeFile(t, cfgPath, []byte(cfgYAML))

	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
	proc.Env = append(os.Environ(), "OTEL_RESOURCE_ATTRIBUTES=deployment.environment.name=proof,service.version=SMUGGLED_VERSION")
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}

	// Wait for first log export.
	select {
	case <-logReady:
	case <-ctx.Done():
		_ = proc.Process.Kill()
		t.Fatalf("timed out waiting for OTLP logs; stderr:\n%s", stderr.String())
	}

	// Verify healthcheck subcommand passes against running binary.
	hcOut, err := exec.CommandContext(ctx, bin, "healthcheck", "--config", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("healthcheck failed: %v\n%s", err, string(hcOut))
	}

	// Verify second concurrent instance fails fast due to flock.
	dupCmd := exec.CommandContext(ctx, bin, "--config", cfgPath)
	dupOut, dupErr := dupCmd.CombinedOutput()
	if dupErr == nil {
		t.Fatalf("expected second concurrent instance to fail flock, but it exited 0")
	}
	if !strings.Contains(string(dupOut), "already locked") {
		t.Fatalf("second instance error = %q, want 'already locked'", string(dupOut))
	}

	// Graceful SIGTERM flushes OTLP metrics and exits cleanly.
	if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatalf("binary exited non-zero on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
	}

	// Ensure metrics flushed on shutdown.
	select {
	case <-metricReady:
	case <-time.After(2 * time.Second):
		t.Fatalf("did not receive OTLP metrics export on shutdown")
	}

	mu.Lock()
	defer mu.Unlock()

	if len(receivedLogs) != 1 {
		t.Fatalf("receivedLogs = %d, want exactly 1 (EVT_ALLOWED_SHARED)", len(receivedLogs))
	}
	recAttrs := make(map[string]string, len(receivedLogs[0].Attributes))
	for _, kv := range receivedLogs[0].Attributes {
		recAttrs[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	if !strings.HasPrefix(recAttrs["user.hash"], "h1:") || len(recAttrs["user.hash"]) != 35 {
		t.Fatalf("strip_pii + actor_id_mode=hmac should emit anonymized user.hash, got %q", recAttrs["user.hash"])
	}
	if recAttrs["os.name"] != "Linux" {
		t.Fatalf("strip_pii should retain non-PII os.name, got %q", recAttrs["os.name"])
	}
	for _, forbidden := range []string{
		"user.id", "user.full_name", "user.email",
		"client.address", "user_agent.original", "os.version", "session.id",
		"geo.location.lat", "geo.location.lon",
	} {
		if val, exists := recAttrs[forbidden]; exists {
			t.Errorf("strip_pii emitted forbidden standard attribute %s=%q", forbidden, val)
		}
	}
	if logsResourceVersion != "v0.1.0-proof" {
		t.Fatalf("Logs Resource service.version = %q, want v0.1.0-proof", logsResourceVersion)
	}
	if metricsHasServiceVersion {
		t.Fatalf("Metrics Resource leaked service.version even with smuggled OTEL_RESOURCE_ATTRIBUTES")
	}
	if !metricsHasBuildInfo {
		t.Fatalf("Metrics export missing onepassword2otel.build_info")
	}

	// Check ZERO canary bytes across OTLP logs, OTLP metrics, checkpoint.json, healthcheck output, and stderr.
	ckptBytes, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
	if err != nil {
		t.Fatalf("read checkpoint.json: %v", err)
	}

	surfaces := map[string]string{
		"checkpoint.json": string(ckptBytes),
		"healthcheck":     string(hcOut),
		"stderr":          stderr.String(),
	}
	for i, p := range rawLogPayloads {
		surfaces[fmt.Sprintf("otlp-logs-%d", i)] = string(p)
	}
	for i, p := range rawMetricPayloads {
		surfaces[fmt.Sprintf("otlp-metrics-%d", i)] = string(p)
	}

	for surface, content := range surfaces {
		for _, canary := range canaries {
			if strings.Contains(content, canary) {
				t.Errorf("PRIVACY LEAK: canary %q found in %s", canary, surface)
			}
		}
	}
}

func TestCompiledBinaryFullDataFaultRecoveryEmpty403AndBinarySplit(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	cidPath := filepath.Join(dir, "client_id")
	csecPath := filepath.Join(dir, "client_secret")
	hmacPath := filepath.Join(dir, "hmac_key")
	writeFile(t, cidPath, []byte("OAUTH_CLIENT_FULL_26CHAR01\n"))
	writeFile(t, csecPath, []byte("OAUTH_SECRET_FULL\n"))
	writeFile(t, hmacPath, bytes.Repeat([]byte{0x77}, 32))

	now := time.Now().UTC()
	ts := now.Add(-15 * time.Second).Format(time.RFC3339Nano)
	var eventReqs atomic.Int32

	opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-fresh","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
		case "/v3/accounts/-/audit-events":
			if eventReqs.Add(1) == 1 {
				// Empty-body 403 -> triggers single refresh + retry.
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Date", now.Format(http.TimeFormat))
			payload := fmt.Sprintf(`{"results":[
				{"id":"EVT_OK_1","create_time":%q,"insert_time":%q,"category":"vault-item-usage","action":"vault-item.fetch","actor":{"type":"service-account","id":"SA_1","name":"Host SA","email":"sa@example.com"},"outcome":{"result":"success"}},
				{"id":"EVT_POISON","create_time":%q,"insert_time":%q,"category":"vault-item-usage","action":"vault-item.fetch","actor":{"type":"user","id":"USR_1","name":"Bob","email":"bob@example.com"},"outcome":{"result":"success"}}
			],"next_page_token":""}`, ts, ts, ts, ts)
			_, _ = w.Write([]byte(payload))
		}
	}))
	defer opSrv.Close()

	var mu sync.Mutex
	var delivered []*logspb.LogRecord
	done := make(chan struct{}, 1)

	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := readMaybeGzip(t, r)
		if r.URL.Path == "/v1/metrics" {
			w.WriteHeader(http.StatusOK)
			return
		}
		var req collectorlogspb.ExportLogsServiceRequest
		_ = proto.Unmarshal(raw, &req)
		recs := req.ResourceLogs[0].ScopeLogs[0].LogRecords
		for _, rec := range recs {
			if strings.Contains(rec.GetBody().GetStringValue(), "EVT_POISON") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("poison payload"))
				return
			}
		}
		mu.Lock()
		delivered = append(delivered, recs...)
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
onepassword:
  region: eu
  base_url: %s
  oauth:
    client_id_file: %s
    client_secret_file: %s
polling:
  interval: 5s
  initial_lookback: 5m
scope:
  mode: tenant
privacy:
  strip_pii: false
  actor_id_mode: raw
  emit_actor_hmac: true
  hmac_key_file: %s
state:
  directory: %s
otlp:
  endpoint: %s
  metrics_interval: 5s
admin:
  listen: %s
`, opSrv.URL, cidPath, csecPath, hmacPath, stateDir, otlpSrv.URL, freeLoopbackAddr(t))
	writeFile(t, cfgPath, []byte(cfgYAML))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
	var stderr bytes.Buffer
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}

	select {
	case <-done:
	case <-ctx.Done():
		_ = proc.Process.Kill()
		t.Fatalf("timed out waiting for split delivery; stderr:\n%s", stderr.String())
	}

	// Give binary a brief moment to save checkpoint after binary split finishes.
	time.Sleep(250 * time.Millisecond)
	_ = proc.Process.Signal(syscall.SIGTERM)
	if err := proc.Wait(); err != nil {
		t.Fatalf("binary exit on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 1 {
		t.Fatalf("delivered = %d, want 1 healthy record after binary split", len(delivered))
	}
	var gotHMAC, gotEmail string
	for _, kv := range delivered[0].Attributes {
		switch kv.GetKey() {
		case "onepassword.actor.hmac":
			gotHMAC = kv.GetValue().GetStringValue()
		case "onepassword.actor.email":
			gotEmail = kv.GetValue().GetStringValue()
		}
	}
	if !strings.HasPrefix(gotHMAC, "h1:") || len(gotHMAC) != 35 {
		t.Fatalf("expected Day-1 onepassword.actor.hmac h1:<32-hex>, got %q", gotHMAC)
	}
	if gotEmail != "sa@example.com" {
		t.Fatalf("full-data default should retain actor.email, got %q", gotEmail)
	}
	// Verify checkpoint.json is valid JSON.
	ckptRaw, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
	if err != nil {
		t.Fatalf("read checkpoint.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(ckptRaw, &parsed); err != nil {
		t.Fatalf("invalid checkpoint.json: %v", err)
	}
}

func TestCompiledBinaryCatalogEnrichmentAndTargetDiff(t *testing.T) {
	t.Run("personal vaults skipped by default", func(t *testing.T) { runCatalogEnrichmentProof(t, false) })
	t.Run("personal vaults enriched when opted in", func(t *testing.T) { runCatalogEnrichmentProof(t, true) })
}

func runCatalogEnrichmentProof(t *testing.T, includePersonal bool) {
	bin := buildBinary(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	cidPath := filepath.Join(dir, "cid")
	csecPath := filepath.Join(dir, "csec")
	catalogPath := filepath.Join(dir, "catalog.json")
	writeFile(t, cidPath, []byte("CID_PROOF_CAT_123456789012"))
	writeFile(t, csecPath, []byte("CSEC_PROOF_CAT"))
	writeFile(t, catalogPath, []byte(`[
		{
			"id": "ITEM_AUTO_99",
			"title": "Synthetic Deploy Token",
			"category": "API_CREDENTIAL",
			"tags": ["prod", "camden"],
			"vault": {"id": "VLT_AUTO_99", "name": "Agents Vault"}
		},
		{
			"id": "ITEM_PERS_99",
			"title": "CANARY_PERSONAL_TITLE",
			"category": "LOGIN",
			"tags": ["CANARY_PERSONAL_TAG"],
			"vault": {"id": "VLT_PERS_99", "name": "CANARY_PERSONAL_VAULT"}
		}
	]`))

	now := time.Now().UTC().Add(-15 * time.Second).Format(time.RFC3339)
	opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"op_o_c_tok","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
		case "/v3/accounts/-/audit-events":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "599")
			_, _ = fmt.Fprintf(w, `{"results":[
				{
					"id":"EVT_CAT_1",
					"create_time":%q,
					"insert_time":%q,
					"category":"vault-item-usage",
					"action":"vault-item.concealed-field.reveal",
					"actor":{"type":"service-account","id":"SA_99","name":"agents-host"},
					"context":{"device":{"id":"D1","name":"host-alpha"},"client":{"name":"1Password CLI"}},
					"targets":[
						{"type":"vault","id":"VLT_AUTO_99","vault":{"id":"VLT_AUTO_99","type":"U","type_description":"user-created"}},
						{"type":"vault-item","id":"ITEM_AUTO_99","vault_item":{"id":"ITEM_AUTO_99","version":2}}
					],
					"outcome":{"result":"success"}
				},
				{
					"id":"EVT_CAT_PERS",
					"create_time":%q,
					"insert_time":%q,
					"category":"vault-item-usage",
					"action":"vault-item.fill",
					"actor":{"type":"user","id":"U_99","name":"Alice Example"},
					"targets":[
						{"type":"vault","id":"VLT_PERS_99","vault":{"id":"VLT_PERS_99","type":"P","type_description":"personal/employee"}},
						{"type":"vault-item","id":"ITEM_PERS_99","vault_item":{"id":"ITEM_PERS_99","version":1}}
					],
					"outcome":{"result":"success"}
				},
				{
					"id":"EVT_CAT_GRANT",
					"create_time":%q,
					"insert_time":%q,
					"category":"vault",
					"action":"vault.access.grant",
					"actor":{"type":"user","id":"U_99","name":"Alice Example"},
					"targets":[
						{"type":"vault","id":"VLT_AUTO_99","vault":{"id":"VLT_AUTO_99","type":"U","type_description":"user-created"}},
						{"type":"service-account","id":"SA_99","service_account":{"id":"SA_99","name":"agents-host"}}
					],
					"diff":{"type":"service-account-vault-access-change","old_value":{"read":false},"new_value":{"read":true}},
					"outcome":{"result":"success"}
				}
			],"next_page_token":""}`, now, now, now, now, now, now)
		default:
			http.NotFound(w, r)
		}
	}))
	defer opSrv.Close()

	var (
		mu          sync.Mutex
		delivered   []*logspb.LogRecord
		metricBytes []byte
		done        = make(chan struct{}, 1)
	)
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := readMaybeGzip(t, r)
		switch r.URL.Path {
		case "/v1/logs":
			var req collectorlogspb.ExportLogsServiceRequest
			if err := proto.Unmarshal(raw, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			for _, rl := range req.ResourceLogs {
				for _, sl := range rl.ScopeLogs {
					delivered = append(delivered, sl.LogRecords...)
				}
			}
			if len(delivered) >= 3 {
				select {
				case done <- struct{}{}:
				default:
				}
			}
			mu.Unlock()
		case "/v1/metrics":
			mu.Lock()
			metricBytes = append(metricBytes, raw...)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := fmt.Sprintf(`
onepassword:
  region: eu
  base_url: %s
  oauth:
    client_id_file: %s
    client_secret_file: %s
polling:
  interval: 5s
  initial_lookback: 5m
scope:
  mode: tenant
privacy:
  strip_pii: false
  actor_id_mode: raw
enrichment:
  mode: catalog_file
  catalog_file: %s
  refresh_interval: 10s
  include_personal_vaults: %t
state:
  directory: %s
otlp:
  endpoint: %s
  metrics_interval: 5s
admin:
  listen: %s
`, opSrv.URL, cidPath, csecPath, catalogPath, includePersonal, stateDir, otlpSrv.URL, freeLoopbackAddr(t))
	writeFile(t, cfgPath, []byte(cfgYAML))

	// Offline `check` must report enrichment_mode and loaded counts.
	checkOut, err := exec.Command(bin, "check", "--config", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("check --config failed: %v\n%s", err, string(checkOut))
	}
	if !strings.Contains(string(checkOut), `"enrichment_mode": "catalog_file"`) || !strings.Contains(string(checkOut), `"enrichment_items": 2`) {
		t.Fatalf("unexpected check output:\n%s", string(checkOut))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
	var stderr bytes.Buffer
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}

	select {
	case <-done:
	case <-ctx.Done():
		_ = proc.Process.Kill()
		t.Fatalf("timed out waiting for enriched OTLP logs; stderr:\n%s", stderr.String())
	}

	_ = proc.Process.Signal(syscall.SIGTERM)
	if err := proc.Wait(); err != nil {
		t.Fatalf("binary exit on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	byID := make(map[string]map[string]string, len(delivered))
	for _, rec := range delivered {
		m := make(map[string]string, len(rec.Attributes))
		for _, kv := range rec.Attributes {
			m[kv.GetKey()] = kv.GetValue().GetStringValue()
		}
		byID[m["onepassword.event.id"]] = m
	}

	autoAttrs := byID["EVT_CAT_1"]
	if autoAttrs["onepassword.item.title"] != "Synthetic Deploy Token" ||
		autoAttrs["onepassword.item.category"] != "API_CREDENTIAL" ||
		autoAttrs["onepassword.item.tags"] != "camden,prod" ||
		autoAttrs["onepassword.vault.name"] != "Agents Vault" {
		t.Fatalf("unexpected enriched attrs for EVT_CAT_1: %+v", autoAttrs)
	}

	persAttrs := byID["EVT_CAT_PERS"]
	if includePersonal {
		if persAttrs["onepassword.item.title"] != "CANARY_PERSONAL_TITLE" || persAttrs["onepassword.item.category"] != "LOGIN" ||
			persAttrs["onepassword.item.tags"] != "CANARY_PERSONAL_TAG" || persAttrs["onepassword.vault.name"] != "" {
			t.Fatalf("opted-in personal vault event not enriched: %+v", persAttrs)
		}
	} else if persAttrs["onepassword.item.title"] != "" || persAttrs["onepassword.vault.name"] != "" {
		t.Fatalf("personal vault event leaked enriched metadata: %+v", persAttrs)
	}

	grantAttrs := byID["EVT_CAT_GRANT"]
	if grantAttrs["onepassword.target.name"] != "agents-host" ||
		grantAttrs["onepassword.target.id"] != "SA_99" ||
		grantAttrs["onepassword.diff.old"] != `{"read":false}` ||
		grantAttrs["onepassword.diff.new"] != `{"read":true}` {
		t.Fatalf("unexpected target/diff attrs for EVT_CAT_GRANT: %+v", grantAttrs)
	}

	// Catalog strings must never appear in OTLP metrics payloads.
	for _, s := range []string{"Synthetic Deploy Token", "Agents Vault", "CANARY_PERSONAL_TITLE", "CANARY_PERSONAL_VAULT", "CANARY_PERSONAL_TAG"} {
		if bytes.Contains(metricBytes, []byte(s)) {
			t.Fatalf("catalog enrichment string %q leaked into OTLP metrics payload", s)
		}
	}
}

func TestCompiledBinaryStandardOTelSIEMAttributesAndPrivacyCanaries(t *testing.T) {
	bin := buildBinary(t)

	runScenario := func(t *testing.T, stripPII bool, actorIDMode string, useHMACKey bool) (map[string]map[string]string, [][]byte, [][]byte, []byte, string) {
		t.Helper()
		dir := t.TempDir()
		stateDir := filepath.Join(dir, "state")

		cidPath := filepath.Join(dir, "cid")
		csecPath := filepath.Join(dir, "csec")
		hmacPath := filepath.Join(dir, "hmac")
		writeFile(t, cidPath, []byte("CID_SIEM_PROOF_12345678901"))
		writeFile(t, csecPath, []byte("CSEC_SIEM_PROOF"))
		if useHMACKey {
			writeFile(t, hmacPath, bytes.Repeat([]byte{0x61}, 32))
		}

		now := time.Now().UTC()
		ts := now.Add(-15 * time.Second).Format(time.RFC3339Nano)
		opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/oauth/token":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"op_o_c_SIEM_TOK","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
			case "/v3/accounts/-/audit-events":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Date", now.Format(http.TimeFormat))
				w.Header().Set("RateLimit-Limit", "600")
				w.Header().Set("RateLimit-Remaining", "599")
				_, _ = fmt.Fprintf(w, `{"results":[
					{
						"id":"EVT_SIEM_HUMAN",
						"create_time":%q,"insert_time":%q,
						"category":"vault-item-usage","action":"vault-item.fill",
						"actor":{"type":"user","id":"HUMAN_ID_CANARY_SIEM","name":"CANARY_SIEM_FULLNAME","email":"canary.siem@example.com"},
						"context":{
							"origin":"1Password Browser",
							"client":{"name":"1Password Extension","version":"8.10.0"},
							"os":{"name":"macOS","version":"15.2"},
							"device":{"id":"DEV_SIEM_1","name":"CANARY_SIEM_DEVICE"},
							"location":{"ip_address":"198.51.100.88","city":"CANARY_SIEM_CITY","region_code":"ENG","latitude":51.5,"longitude":-0.1},
							"session":{"id":"CANARY_SIEM_SESS"},
							"user_agent":"CANARY_SIEM_UA/1.0"
						},
						"targets":[
							{"type":"vault","id":"VLT_SIEM_1","vault":{"id":"VLT_SIEM_1","type":"U","type_description":"user-created"}},
							{"type":"vault-item","id":"ITEM_SIEM_1","vault_item":{"id":"ITEM_SIEM_1","version":1}}
						],
						"outcome":{"result":"success"}
					},
					{
						"id":"EVT_SIEM_SA",
						"create_time":%q,"insert_time":%q,
						"category":"vault-item-usage","action":"vault-item.fetch",
						"actor":{"type":"service-account","id":"SA_ID_SIEM_1","name":"Host Automation SA","email":"sa.siem@example.com"},
						"context":{
							"origin":"1Password CLI",
							"os":{"name":"Linux","version":"6.12"},
							"location":{"ip_address":"203.0.113.55"},
							"session":{"id":"SESS_SA_SIEM"},
							"user_agent":"op/2.30.0"
						},
						"targets":[{"type":"vault","id":"VLT_SIEM_1","vault":{"id":"VLT_SIEM_1","type":"U"}}],
						"outcome":{"result":"success"}
					},
					{
						"id":"EVT_SIEM_APP",
						"create_time":%q,"insert_time":%q,
						"category":"oauth-app","action":"oauth-app.update",
						"actor":{"type":"oauth-app","id":"OTHER_OAUTH_APP_1"},
						"context":{
							"origin":"API",
							"location":{"ip_address":"192.0.2.99"}
						},
						"outcome":{"result":"success"}
					}
				],"next_page_token":""}`, ts, ts, ts, ts, ts, ts)
			default:
				http.NotFound(w, r)
			}
		}))
		defer opSrv.Close()

		var (
			mu         sync.Mutex
			delivered  []*logspb.LogRecord
			rawLogs    [][]byte
			rawMetrics [][]byte
			logReady   = make(chan struct{}, 1)
			metricDone = make(chan struct{}, 1)
		)
		otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := readMaybeGzip(t, r)
			switch r.URL.Path {
			case "/v1/logs":
				var req collectorlogspb.ExportLogsServiceRequest
				if err := proto.Unmarshal(raw, &req); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				rawLogs = append(rawLogs, raw)
				for _, rl := range req.ResourceLogs {
					for _, sl := range rl.ScopeLogs {
						delivered = append(delivered, sl.LogRecords...)
					}
				}
				if len(delivered) >= 3 {
					select {
					case logReady <- struct{}{}:
					default:
					}
				}
				mu.Unlock()
			case "/v1/metrics":
				mu.Lock()
				rawMetrics = append(rawMetrics, raw)
				mu.Unlock()
				select {
				case metricDone <- struct{}{}:
				default:
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer otlpSrv.Close()

		var hmacLine string
		if useHMACKey {
			hmacLine = fmt.Sprintf("  hmac_key_file: %s\n", hmacPath)
		}
		cfgPath := filepath.Join(dir, "config.yaml")
		cfgYAML := fmt.Sprintf(`
onepassword:
  region: eu
  base_url: %s
  oauth:
    client_id_file: %s
    client_secret_file: %s
polling:
  interval: 5s
  initial_lookback: 5m
scope:
  mode: tenant
privacy:
  strip_pii: %t
  actor_id_mode: %s
%sstate:
  directory: %s
otlp:
  endpoint: %s
  metrics_interval: 5s
admin:
  listen: %s
`, opSrv.URL, cidPath, csecPath, stripPII, actorIDMode, hmacLine, stateDir, otlpSrv.URL, freeLoopbackAddr(t))
		writeFile(t, cfgPath, []byte(cfgYAML))

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
		var stderr bytes.Buffer
		proc.Stderr = &stderr
		if err := proc.Start(); err != nil {
			t.Fatalf("start binary: %v", err)
		}

		select {
		case <-logReady:
		case <-ctx.Done():
			_ = proc.Process.Kill()
			t.Fatalf("timed out waiting for logs; stderr:\n%s", stderr.String())
		}

		_ = proc.Process.Signal(syscall.SIGTERM)
		if err := proc.Wait(); err != nil {
			t.Fatalf("binary exit on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
		}

		select {
		case <-metricDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("did not receive metrics flush on shutdown")
		}

		ckptBytes, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
		if err != nil {
			t.Fatalf("read checkpoint.json: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		byID := make(map[string]map[string]string, len(delivered))
		for _, rec := range delivered {
			m := make(map[string]string, len(rec.Attributes))
			for _, kv := range rec.Attributes {
				m[kv.GetKey()] = kv.GetValue().GetStringValue()
			}
			byID[m["onepassword.event.id"]] = m
		}
		return byID, rawLogs, rawMetrics, ckptBytes, stderr.String()
	}

	t.Run("default full mode emits OTel SIEM attributes beside onepassword.*", func(t *testing.T) {
		byID, _, rawMetrics, _, _ := runScenario(t, false, "raw", false)

		human := byID["EVT_SIEM_HUMAN"]
		wantHuman := map[string]string{
			"onepassword.actor.id": "HUMAN_ID_CANARY_SIEM",
			"user.id":              "HUMAN_ID_CANARY_SIEM",
			"user.full_name":       "CANARY_SIEM_FULLNAME",
			"user.email":           "canary.siem@example.com",
			"client.address":       "198.51.100.88",
			"user_agent.original":  "CANARY_SIEM_UA/1.0",
			"os.name":              "macOS",
			"os.version":           "15.2",
			"session.id":           "CANARY_SIEM_SESS",
		}
		for k, want := range wantHuman {
			if got := human[k]; got != want {
				t.Errorf("EVT_SIEM_HUMAN[%s] = %q, want %q", k, got, want)
			}
		}
		for _, forbidden := range []string{"user.hash", "user.name", "geo.location.lat", "geo.location.lon", "device.id"} {
			if got, ok := human[forbidden]; ok {
				t.Errorf("EVT_SIEM_HUMAN emitted forbidden %s=%q", forbidden, got)
			}
		}

		// Service account and OAuth app must NEVER carry any user.* attribute.
		for _, id := range []string{"EVT_SIEM_SA", "EVT_SIEM_APP"} {
			for k, v := range byID[id] {
				if strings.HasPrefix(k, "user.") {
					t.Errorf("%s emitted forbidden human user attribute %s=%q", id, k, v)
				}
			}
		}
		if byID["EVT_SIEM_SA"]["client.address"] != "203.0.113.55" || byID["EVT_SIEM_SA"]["user_agent.original"] != "op/2.30.0" {
			t.Errorf("EVT_SIEM_SA missing client.address or user_agent.original: %+v", byID["EVT_SIEM_SA"])
		}
		if byID["EVT_SIEM_APP"]["client.address"] != "192.0.2.99" {
			t.Errorf("EVT_SIEM_APP client.address = %q, want 192.0.2.99", byID["EVT_SIEM_APP"]["client.address"])
		}

		// No SIEM/PII strings in metrics payloads.
		for _, mp := range rawMetrics {
			for _, s := range []string{"HUMAN_ID_CANARY_SIEM", "CANARY_SIEM_FULLNAME", "canary.siem@example.com", "198.51.100.88", "CANARY_SIEM_UA"} {
				if bytes.Contains(mp, []byte(s)) {
					t.Errorf("SIEM value %q leaked into OTLP metrics payload", s)
				}
			}
		}
	})

	t.Run("actor_id_mode hmac keeps raw ID out of user.*", func(t *testing.T) {
		byID, _, _, _, _ := runScenario(t, false, "hmac", true)
		human := byID["EVT_SIEM_HUMAN"]
		if val, ok := human["user.id"]; ok {
			t.Errorf("actor_id_mode=hmac must omit user.id, got %q", val)
		}
		if !strings.HasPrefix(human["user.hash"], "h1:") || len(human["user.hash"]) != 35 {
			t.Errorf("actor_id_mode=hmac user.hash = %q, want h1:<32-hex>", human["user.hash"])
		}
		for k, v := range human {
			if strings.HasPrefix(k, "user.") && strings.Contains(v, "HUMAN_ID_CANARY_SIEM") {
				t.Errorf("raw actor ID leaked into %s=%q", k, v)
			}
		}
		for k, v := range byID["EVT_SIEM_SA"] {
			if strings.HasPrefix(k, "user.") {
				t.Errorf("service-account emitted %s=%q in hmac mode", k, v)
			}
		}
	})

	t.Run("actor_id_mode omit keeps raw ID out of user.*", func(t *testing.T) {
		byID, _, _, _, _ := runScenario(t, false, "omit", false)
		human := byID["EVT_SIEM_HUMAN"]
		for _, k := range []string{"user.id", "user.hash"} {
			if val, ok := human[k]; ok {
				t.Errorf("actor_id_mode=omit must omit %s, got %q", k, val)
			}
		}
		for k, v := range human {
			if strings.HasPrefix(k, "user.") && strings.Contains(v, "HUMAN_ID_CANARY_SIEM") {
				t.Errorf("raw actor ID leaked into %s=%q", k, v)
			}
		}
	})

	t.Run("strip_pii true with actor_id_mode omit leaks zero PII canaries", func(t *testing.T) {
		byID, rawLogs, rawMetrics, ckptBytes, stderrStr := runScenario(t, true, "omit", false)
		human := byID["EVT_SIEM_HUMAN"]
		for _, forbidden := range []string{
			"user.id", "user.hash", "user.full_name", "user.email",
			"client.address", "user_agent.original", "os.version", "session.id",
			"geo.location.lat", "geo.location.lon",
		} {
			if val, ok := human[forbidden]; ok {
				t.Errorf("strip_pii=true emitted forbidden standard attribute %s=%q", forbidden, val)
			}
		}
		if human["os.name"] != "macOS" {
			t.Errorf("strip_pii=true os.name = %q, want macOS", human["os.name"])
		}

		canaries := []string{
			"HUMAN_ID_CANARY_SIEM",
			"CANARY_SIEM_FULLNAME",
			"canary.siem@example.com",
			"198.51.100.88",
			"203.0.113.55",
			"192.0.2.99",
			"CANARY_SIEM_CITY",
			"CANARY_SIEM_DEVICE",
			"CANARY_SIEM_SESS",
			"CANARY_SIEM_UA",
			"SESS_SA_SIEM",
			"sa.siem@example.com",
		}
		surfaces := map[string]string{
			"checkpoint.json": string(ckptBytes),
			"stderr":          stderrStr,
		}
		for i, p := range rawLogs {
			surfaces[fmt.Sprintf("otlp-logs-%d", i)] = string(p)
		}
		for i, p := range rawMetrics {
			surfaces[fmt.Sprintf("otlp-metrics-%d", i)] = string(p)
		}
		for surface, content := range surfaces {
			for _, c := range canaries {
				if strings.Contains(content, c) {
					t.Errorf("PRIVACY LEAK: canary %q found in %s", c, surface)
				}
			}
		}
	})
}
