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
	"math/big"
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
	"google.golang.org/protobuf/proto"
)

func writeSyntheticClientKeyPair(t *testing.T, dir, prefix string) (certPath, keyPath string, cert *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "synthetic-" + prefix},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writeFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPath, keyPath, cert
}

type mtlsLogReceiver struct {
	srv      *httptest.Server
	caFile   string
	logHits  atomic.Int64
	ready    chan struct{}
	mu       sync.Mutex
	eventIDs []string
}

func newMTLSLogReceiver(t *testing.T, dir string, trustedClients ...*x509.Certificate) *mtlsLogReceiver {
	t.Helper()
	r := &mtlsLogReceiver{ready: make(chan struct{}, 1)}

	pool := x509.NewCertPool()
	for _, c := range trustedClients {
		pool.AddCert(c)
	}

	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw := readMaybeGzip(t, req)
		switch req.URL.Path {
		case "/v1/logs":
			var pb collectorlogspb.ExportLogsServiceRequest
			if err := proto.Unmarshal(raw, &pb); err != nil {
				t.Errorf("unmarshal logs: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			r.mu.Lock()
			for _, rl := range pb.ResourceLogs {
				for _, sl := range rl.ScopeLogs {
					for _, lr := range sl.LogRecords {
						for _, kv := range lr.Attributes {
							if kv.GetKey() == "onepassword.event.id" {
								r.eventIDs = append(r.eventIDs, kv.GetValue().GetStringValue())
							}
						}
					}
				}
			}
			r.mu.Unlock()
			r.logHits.Add(1)
			select {
			case r.ready <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/metrics":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, req)
		}
	}))
	r.srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
		MinVersion: tls.VersionTLS12,
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)

	r.caFile = filepath.Join(dir, "server-ca.crt")
	writeFile(t, r.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.srv.Certificate().Raw}))
	return r
}

func newSyntheticEventsAPI(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	now := time.Now().UTC()
	ts := now.Add(-30 * time.Second).Format(time.RFC3339Nano)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"op_o_c_synthetic_tok","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
		case "/v3/accounts/-/audit-events":
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Date", now.Format(http.TimeFormat))
			w.Header().Set("RateLimit-Limit", "600")
			w.Header().Set("RateLimit-Remaining", "599")
			_, _ = fmt.Fprintf(w, `{"results":[
				{
					"id":"EVT_TLS_1",
					"create_time":%q,
					"insert_time":%q,
					"category":"vault-item-usage",
					"action":"vault-item.fetch",
					"actor":{"type":"service-account","id":"SA_TLS_1","name":"synthetic-sa"},
					"targets":[{"type":"vault","id":"VLT_TLS_1","vault":{"id":"VLT_TLS_1","type":"U","type_description":"user-created"}}],
					"outcome":{"result":"success"}
				}
			],"next_page_token":""}`, ts, ts)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func writeTLSProofConfig(t *testing.T, dir, opURL, logsEP, metricsEP, stateDir string) string {
	t.Helper()
	cidPath := filepath.Join(dir, "client_id")
	csecPath := filepath.Join(dir, "client_secret")
	writeFile(t, cidPath, []byte("CID_PROOF_TLS_123456789012\n"))
	writeFile(t, csecPath, []byte("CSEC_PROOF_TLS\n"))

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
state:
  directory: %s
otlp:
  logs_endpoint: %s
  metrics_endpoint: %s
  timeout: 3s
  metrics_interval: 5s
admin:
  listen: %s
`, opURL, cidPath, csecPath, stateDir, logsEP, metricsEP, freeLoopbackAddr(t))
	writeFile(t, cfgPath, []byte(cfgYAML))
	return cfgPath
}

func envWithOverrides(overrides map[string]string) []string {
	strip := map[string]bool{
		"OTEL_EXPORTER_OTLP_CERTIFICATE":                true,
		"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":         true,
		"OTEL_EXPORTER_OTLP_CLIENT_KEY":                 true,
		"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE":           true,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE":    true,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":            true,
		"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE":        true,
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": true,
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         true,
	}
	var env []string
	for _, entry := range os.Environ() {
		k, _, _ := strings.Cut(entry, "=")
		if strip[k] {
			continue
		}
		env = append(env, entry)
	}
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	return env
}

func TestOTLPLogsTLSPoller(t *testing.T) {
	bin := buildBinary(t)

	for _, tc := range []struct {
		name string
		envs func(caFile, clientCert, clientKey, badCA, badCert, badKey string) map[string]string
	}{
		{
			name: "generic_env",
			envs: func(caFile, clientCert, clientKey, _, _, _ string) map[string]string {
				return map[string]string{
					"OTEL_EXPORTER_OTLP_CERTIFICATE":        caFile,
					"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": clientCert,
					"OTEL_EXPORTER_OTLP_CLIENT_KEY":         clientKey,
				}
			},
		},
		{
			name: "logs_override_wins",
			envs: func(caFile, clientCert, clientKey, badCA, badCert, badKey string) map[string]string {
				return map[string]string{
					"OTEL_EXPORTER_OTLP_CERTIFICATE":                badCA,
					"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":         badCert,
					"OTEL_EXPORTER_OTLP_CLIENT_KEY":                 badKey,
					"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE":           caFile,
					"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE":    clientCert,
					"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":            clientKey,
					"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE":        caFile,
					"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": clientCert,
					"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         clientKey,
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")

			clientCert, clientKey, parsedClientCert := writeSyntheticClientKeyPair(t, dir, "good-client")
			badCert, badKey, _ := writeSyntheticClientKeyPair(t, dir, "untrusted-client")
			badCA, _, _ := writeSyntheticClientKeyPair(t, dir, "untrusted-ca")

			recv := newMTLSLogReceiver(t, dir, parsedClientCert)
			opSrv, _ := newSyntheticEventsAPI(t)

			cfgPath := writeTLSProofConfig(t, dir, opSrv.URL, recv.srv.URL+"/v1/logs", recv.srv.URL+"/v1/metrics", stateDir)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
			proc.Env = envWithOverrides(tc.envs(recv.caFile, clientCert, clientKey, badCA, badCert, badKey))
			var stderr bytes.Buffer
			proc.Stderr = &stderr
			if err := proc.Start(); err != nil {
				t.Fatalf("start binary: %v", err)
			}

			waitCh := make(chan error, 1)
			go func() {
				waitCh <- proc.Wait()
			}()

			select {
			case <-recv.ready:
				if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatalf("SIGTERM: %v", err)
				}
				if err := <-waitCh; err != nil {
					t.Fatalf("binary exited non-zero on SIGTERM: %v\nstderr:\n%s", err, stderr.String())
				}
			case err := <-waitCh:
				t.Fatalf("binary exited before mTLS OTLP log export (%v); stderr:\n%s", err, stderr.String())
			case <-ctx.Done():
				_ = proc.Process.Kill()
				<-waitCh
				t.Fatalf("timed out waiting for mTLS OTLP log export; stderr:\n%s", stderr.String())
			}

			if recv.logHits.Load() == 0 {
				t.Fatalf("mTLS receiver recorded 0 log requests; stderr:\n%s", stderr.String())
			}
			recv.mu.Lock()
			gotIDs := append([]string(nil), recv.eventIDs...)
			recv.mu.Unlock()
			if len(gotIDs) == 0 || gotIDs[0] != "EVT_TLS_1" {
				t.Fatalf("delivered event IDs = %v, want EVT_TLS_1", gotIDs)
			}
		})
	}
}

func TestOTLPLogsTLSBackfill(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")

	clientCert, clientKey, parsedClientCert := writeSyntheticClientKeyPair(t, dir, "backfill-client")
	recv := newMTLSLogReceiver(t, dir, parsedClientCert)
	opSrv, _ := newSyntheticEventsAPI(t)

	cfgPath := writeTLSProofConfig(t, dir, opSrv.URL, recv.srv.URL+"/v1/logs", recv.srv.URL+"/v1/metrics", stateDir)

	now := time.Now().UTC()
	since := now.Add(-5 * time.Minute).Format(time.RFC3339)
	before := now.Add(time.Minute).Format(time.RFC3339)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "backfill", "--config", cfgPath, "--since", since, "--before", before)
	cmd.Env = envWithOverrides(map[string]string{
		"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE":        recv.caFile,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": clientCert,
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":         clientKey,
	})
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("backfill failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	var summary struct {
		Emitted int
	}
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode backfill summary %q: %v", stdout.String(), err)
	}
	if summary.Emitted != 1 {
		t.Fatalf("backfill emitted = %d, want 1", summary.Emitted)
	}
	if recv.logHits.Load() == 0 {
		t.Fatalf("mTLS receiver recorded 0 backfill log requests")
	}
	recv.mu.Lock()
	gotIDs := append([]string(nil), recv.eventIDs...)
	recv.mu.Unlock()
	if len(gotIDs) == 0 || gotIDs[0] != "EVT_TLS_1" {
		t.Fatalf("backfill delivered event IDs = %v, want EVT_TLS_1", gotIDs)
	}
}

func TestOTLPLogsTLSStartupValidation(t *testing.T) {
	bin := buildBinary(t)
	dir := t.TempDir()

	certA, keyA, _ := writeSyntheticClientKeyPair(t, dir, "pair-a")
	_, keyB, _ := writeSyntheticClientKeyPair(t, dir, "pair-b")
	invalidPEM := filepath.Join(dir, "invalid.pem")
	writeFile(t, invalidPEM, []byte("not a valid certificate\n"))
	missingPath := filepath.Join(dir, "does-not-exist.pem")

	cases := []struct {
		name    string
		envs    map[string]string
		wantErr string
	}{
		{
			name: "half_set_generic_cert_only",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA,
			},
			wantErr: "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		},
		{
			name: "half_set_generic_key_only",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_KEY": keyA,
			},
			wantErr: "OTEL_EXPORTER_OTLP_CLIENT_KEY",
		},
		{
			name: "half_set_logs_cert_only",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
			},
			wantErr: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
		{
			name: "half_set_logs_cert_over_valid_generic",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":      certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":              keyA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
			},
			wantErr: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
		{
			name: "missing_ca_file",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": missingPath,
			},
			wantErr: "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
		},
		{
			name: "invalid_ca_pem",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": invalidPEM,
			},
			wantErr: "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
		},
		{
			name: "mismatched_client_keypair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":         keyB,
			},
			wantErr: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
	}

	now := time.Now().UTC()
	since := now.Add(-5 * time.Minute).Format(time.RFC3339)
	before := now.Add(time.Minute).Format(time.RFC3339)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opSrv, opHits := newSyntheticEventsAPI(t)
			otlpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			defer otlpSrv.Close()

			stateDir := filepath.Join(t.TempDir(), "state")
			cfgPath := writeTLSProofConfig(t, dir, opSrv.URL, otlpSrv.URL+"/v1/logs", otlpSrv.URL+"/v1/metrics", stateDir)

			for _, subcmd := range []struct {
				name string
				args []string
			}{
				{name: "run", args: []string{"--config", cfgPath}},
				{name: "backfill", args: []string{"backfill", "--config", cfgPath, "--since", since, "--before", before}},
			} {
				t.Run(subcmd.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()

					cmd := exec.CommandContext(ctx, bin, subcmd.args...)
					cmd.Env = envWithOverrides(tc.envs)
					var stderr bytes.Buffer
					cmd.Stderr = &stderr
					err := cmd.Run()
					if err == nil {
						t.Fatalf("%s exited 0 with invalid TLS env, want startup failure", subcmd.name)
					}
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						t.Fatalf("%s hung until timeout instead of failing startup; stderr:\n%s", subcmd.name, stderr.String())
					}
					if !strings.Contains(stderr.String(), tc.wantErr) {
						t.Fatalf("%s stderr = %q, want substring %q", subcmd.name, stderr.String(), tc.wantErr)
					}
					if opHits.Load() != 0 {
						t.Fatalf("%s polled 1Password API (%d hits) before failing TLS validation", subcmd.name, opHits.Load())
					}
				})
			}
		})
	}
}
