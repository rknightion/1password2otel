package proof

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/1password2otel/internal/checkpoint"
)

func writeMTLSClientKeyPair(t *testing.T, dir string) (certPath, keyPath string, cert *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "synthetic-otlp-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "client.crt")
	keyPath = filepath.Join(dir, "client.key")
	writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPath, keyPath, cert
}

func startSynthetic1PasswordServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/oauth/token":
			_, _ = io.WriteString(w, `{"access_token":"synthetic-token","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`)
		case "GET /v3/accounts/-/audit-events":
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "599")
			_, _ = io.WriteString(w, `{"results":[],"next_page_token":""}`)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestCompiledBinaryPreflightLiveSuccessWithLockAndMTLS(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	const clientID = "SYNTHETIC_CLIENT_ID"

	// Hold checkpoint.lock as a live daemon would, with a persisted checkpoint.
	store, err := checkpoint.Open(stateDir, checkpoint.Fingerprint("eu", clientID), 1000)
	if err != nil {
		t.Fatalf("checkpoint.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.SetScanWatermark(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	if err := store.Save(); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	checkpointPath := filepath.Join(stateDir, "checkpoint.json")
	originalCheckpoint, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	beforeNames := make([]string, 0, len(beforeEntries))
	for _, entry := range beforeEntries {
		beforeNames = append(beforeNames, entry.Name())
	}

	upstream := startSynthetic1PasswordServer(t)
	defer upstream.Close()

	certPath, keyPath, clientCert := writeMTLSClientKeyPair(t, dir)
	var otlpHits atomic.Int64
	otlpServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/logs" {
			http.NotFound(w, r)
			return
		}
		raw := readMaybeGzip(t, r)
		var req collectorlogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(raw, &req); err != nil {
			t.Errorf("proto.Unmarshal: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(req.ResourceLogs) != 0 {
			t.Errorf("expected 0 ResourceLogs in preflight request, got %d", len(req.ResourceLogs))
		}
		otlpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(clientCert)
	otlpServer.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
		MinVersion: tls.VersionTLS12,
	}
	otlpServer.StartTLS()
	defer otlpServer.Close()

	caPath := filepath.Join(dir, "ca.crt")
	writeFile(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otlpServer.Certificate().Raw}))

	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, fmt.Appendf(nil, `
onepassword:
  region: eu
  base_url: %q
  oauth:
    client_id_env: PREFLIGHT_CLIENT_ID
    client_secret_env: PREFLIGHT_CLIENT_SECRET
state:
  directory: %q
otlp:
  endpoint: %q
`, upstream.URL, stateDir, otlpServer.URL))

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "check", "--config", cfgPath, "--live")
	cmd.Env = []string{
		"HOME=" + dir,
		"PREFLIGHT_CLIENT_ID=" + clientID,
		"PREFLIGHT_CLIENT_SECRET=synthetic-secret",
		"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE=" + caPath,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE=" + certPath,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY=" + keyPath,
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("check --config --live failed: %v\n%s", err, stderr.String())
	}

	var report struct {
		ConfigValid  bool   `json:"config_valid"`
		LiveChecked  bool   `json:"live_checked"`
		StateChecked bool   `json:"state_checked"`
		OTLPChecked  bool   `json:"otlp_checked"`
		OAuthScope   string `json:"oauth_scope"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if !report.ConfigValid || !report.LiveChecked || !report.StateChecked || !report.OTLPChecked || report.OAuthScope != "audit-events.view" {
		t.Fatalf("unexpected preflight report: %+v", report)
	}
	if otlpHits.Load() != 1 {
		t.Fatalf("otlpHits = %d, want 1", otlpHits.Load())
	}

	afterEntries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	afterNames := make([]string, 0, len(afterEntries))
	for _, entry := range afterEntries {
		afterNames = append(afterNames, entry.Name())
	}
	if !slices.Equal(beforeNames, afterNames) {
		t.Fatalf("stateDir entries changed: before=%v after=%v", beforeNames, afterNames)
	}
	if currentCheckpoint, err := os.ReadFile(checkpointPath); err != nil || !bytes.Equal(currentCheckpoint, originalCheckpoint) {
		t.Fatalf("checkpoint.json changed during preflight: read err=%v", err)
	}

	// Verify an uncreated state directory passes without creating anything on disk.
	uncreatedParent := filepath.Join(dir, "uncreated-parent")
	if err := os.Mkdir(uncreatedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	uncreatedState := filepath.Join(uncreatedParent, "nested", "state")
	freshCfg := filepath.Join(dir, "fresh-config.yaml")
	writeFile(t, freshCfg, fmt.Appendf(nil, `
onepassword:
  region: eu
  base_url: %q
  oauth:
    client_id_env: PREFLIGHT_CLIENT_ID
    client_secret_env: PREFLIGHT_CLIENT_SECRET
state:
  directory: %q
otlp:
  endpoint: %q
`, upstream.URL, uncreatedState, otlpServer.URL))

	freshCmd := exec.CommandContext(ctx, bin, "check", "--config", freshCfg, "--live")
	freshCmd.Env = cmd.Env
	if freshOut, err := freshCmd.CombinedOutput(); err != nil {
		t.Fatalf("fresh state preflight failed: %v\n%s", err, freshOut)
	}
	if _, err := os.Stat(filepath.Join(uncreatedParent, "nested")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight created state directory: stat err = %v", err)
	}
	if leftover, err := os.ReadDir(uncreatedParent); err != nil || len(leftover) != 0 {
		t.Fatalf("preflight left files in uncreatedParent: entries=%v err=%v", leftover, err)
	}
}

func TestCompiledBinaryPreflightFailures(t *testing.T) {
	bin := buildBinary(t)
	upstream := startSynthetic1PasswordServer(t)
	defer upstream.Close()

	runCheck := func(t *testing.T, dir, stateDir, otlpURL string) (int, string) {
		t.Helper()
		cfgPath := filepath.Join(dir, "config.yaml")
		writeFile(t, cfgPath, fmt.Appendf(nil, `
onepassword:
  region: eu
  base_url: %q
  oauth:
    client_id_env: PREFLIGHT_CLIENT_ID
    client_secret_env: PREFLIGHT_CLIENT_SECRET
state:
  directory: %q
otlp:
  endpoint: %q
`, upstream.URL, stateDir, otlpURL))

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "check", "--config", cfgPath, "--live")
		cmd.Env = []string{
			"HOME=" + dir,
			"PREFLIGHT_CLIENT_ID=SYNTHETIC_CLIENT_ID",
			"PREFLIGHT_CLIENT_SECRET=synthetic-secret",
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if err == nil {
			t.Fatalf("expected non-zero exit, stdout=%s", stdout.String())
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run command: %v", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout on failure, got %s", stdout.String())
		}
		return exitErr.ExitCode(), stderr.String()
	}

	okOTLP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okOTLP.Close()

	t.Run("unusable state directory (regular file)", func(t *testing.T) {
		dir := t.TempDir()
		notADir := filepath.Join(dir, "state-file")
		writeFile(t, notADir, []byte("not-a-dir"))
		code, errOut := runCheck(t, dir, notADir, okOTLP.URL)
		if code != 1 || !strings.Contains(errOut, "not a directory") {
			t.Fatalf("code=%d stderr=%q", code, errOut)
		}
	})

	if os.Geteuid() != 0 {
		t.Run("unusable state directory (read-only)", func(t *testing.T) {
			dir := t.TempDir()
			roDir := filepath.Join(dir, "ro-state")
			if err := os.Mkdir(roDir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
			code, errOut := runCheck(t, dir, roDir, okOTLP.URL)
			if code != 1 || !strings.Contains(errOut, "not writable") {
				t.Fatalf("code=%d stderr=%q", code, errOut)
			}
		})
	}

	checkpointCases := []struct {
		name     string
		content  string
		wantSub  string
		wantHint string
	}{
		{
			name:     "corrupt checkpoint",
			content:  "{corrupt",
			wantSub:  "state file is corrupt",
			wantHint: "backfill --since --before",
		},
		{
			name:     "mismatched checkpoint fingerprint",
			content:  `{"schema_version":1,"client_fingerprint":"` + checkpoint.Fingerprint("us", "OTHER_CLIENT") + `","salt":"0011223344556677"}`,
			wantSub:  "client_fingerprint mismatch",
			wantHint: "onepassword.region",
		},
		{
			name:     "unsupported checkpoint schema",
			content:  `{"schema_version":99,"client_fingerprint":"` + checkpoint.Fingerprint("eu", "SYNTHETIC_CLIENT_ID") + `","salt":"0011223344556677"}`,
			wantSub:  "unsupported schema_version",
			wantHint: "upgrade or downgrade",
		},
	}
	for _, tc := range checkpointCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")
			if err := os.Mkdir(stateDir, 0o700); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(stateDir, "checkpoint.json"), []byte(tc.content))
			code, errOut := runCheck(t, dir, stateDir, okOTLP.URL)
			if code != 1 || !strings.Contains(errOut, tc.wantSub) || !strings.Contains(errOut, tc.wantHint) {
				t.Fatalf("code=%d stderr=%q, want %q and %q", code, errOut, tc.wantSub, tc.wantHint)
			}
		})
	}

	for _, status := range []int{http.StatusUnauthorized, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("rejecting OTLP endpoint HTTP %d", status), func(t *testing.T) {
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")
			badOTLP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "rejected")
			}))
			defer badOTLP.Close()

			code, errOut := runCheck(t, dir, stateDir, badOTLP.URL)
			if code != 1 || !strings.Contains(errOut, fmt.Sprintf("HTTP %d", status)) {
				t.Fatalf("code=%d stderr=%q, want HTTP %d", code, errOut, status)
			}
		})
	}
}
