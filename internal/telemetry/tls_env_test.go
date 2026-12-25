package telemetry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rknightion/1password2otel/internal/safefile"
)

// clientKeyPair writes a self-signed client certificate and key to dir.
func clientKeyPair(t *testing.T, dir string) (certFile, keyFile string, cert *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "synthetic-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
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
	return writePEM(t, dir, "client.crt", "CERTIFICATE", der), writePEM(t, dir, "client.key", "EC PRIVATE KEY", keyDER), cert
}

func writePEM(t *testing.T, dir, name, kind string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMetricsExporterUsesTLSEnvironment(t *testing.T) {
	for name, prefix := range map[string]string{
		"generic": "OTEL_EXPORTER_OTLP_",
		"metrics": "OTEL_EXPORTER_OTLP_METRICS_",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile, clientCert := clientKeyPair(t, dir)

			var hits atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			pool := x509.NewCertPool()
			pool.AddCert(clientCert)
			srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
			srv.StartTLS()
			defer srv.Close()

			caFile := writePEM(t, dir, "ca.crt", "CERTIFICATE", srv.Certificate().Raw)
			if name == "metrics" {
				// The per-signal CA wins over the generic one.
				t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", certFile)
			}
			t.Setenv(prefix+"CERTIFICATE", caFile)
			t.Setenv(prefix+"CLIENT_CERTIFICATE", certFile)
			t.Setenv(prefix+"CLIENT_KEY", keyFile)

			ctx := context.Background()
			m, err := New(ctx, Config{Region: "eu", MetricsEndpoint: srv.URL + "/v1/metrics", Timeout: 5 * time.Second, Interval: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = m.Shutdown(ctx) }()

			if err := m.ForceFlush(ctx); err != nil {
				t.Fatalf("ForceFlush: %v", err)
			}
			if hits.Load() == 0 {
				t.Error("server received no export")
			}
		})
	}
}

func clearTLSEnv(t *testing.T) {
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

func TestLogsTransportTLSEnvironment(t *testing.T) {
	runSignalTransportTLSEnvTests(t, "LOGS", "/v1/logs", LogsTransport)
}

func TestMetricsTransportTLSEnvironment(t *testing.T) {
	runSignalTransportTLSEnvTests(t, "METRICS", "/v1/metrics", MetricsTransport)
}

func runSignalTransportTLSEnvTests(t *testing.T, signal, path string, buildTransport func() (http.RoundTripper, error)) {
	t.Helper()
	prefix := "OTEL_EXPORTER_OTLP_" + signal + "_"

	t.Run("unset_returns_nil", func(t *testing.T) {
		clearTLSEnv(t)
		tr, err := buildTransport()
		if err != nil {
			t.Fatalf("transport: %v", err)
		}
		if tr != nil {
			t.Fatalf("transport = %T, want nil", tr)
		}
	})

	t.Run("whitespace_returns_nil", func(t *testing.T) {
		clearTLSEnv(t)
		t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", "   \t ")
		t.Setenv(prefix+"CLIENT_CERTIFICATE", " \n ")
		tr, err := buildTransport()
		if err != nil {
			t.Fatalf("transport: %v", err)
		}
		if tr != nil {
			t.Fatalf("transport = %T, want nil", tr)
		}
	})

	newServer := func(t *testing.T, clientCert *x509.Certificate) (*httptest.Server, *atomic.Int64) {
		t.Helper()
		var hits atomic.Int64
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		pool := x509.NewCertPool()
		pool.AddCert(clientCert)
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv, &hits
	}

	dir := t.TempDir()
	goodDir := filepath.Join(dir, "good")
	badDir := filepath.Join(dir, "bad")
	if err := os.MkdirAll(goodDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}

	goodCert, goodKey, parsedGood := clientKeyPair(t, goodDir)
	badCert, badKey, _ := clientKeyPair(t, badDir)

	srv, hits := newServer(t, parsedGood)
	goodCA := writePEM(t, goodDir, "ca.crt", "CERTIFICATE", srv.Certificate().Raw)
	badCA := badCert // valid cert PEM that does not sign srv

	// Symlinked files mimic Kubernetes projected secret mounts.
	symDir := filepath.Join(dir, "symlinked")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symCA := filepath.Join(symDir, "ca.crt")
	symCert := filepath.Join(symDir, "client.crt")
	symKey := filepath.Join(symDir, "client.key")
	for _, pair := range [][2]string{{goodCA, symCA}, {goodCert, symCert}, {goodKey, symKey}} {
		if err := os.Symlink(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name string
		envs map[string]string
	}{
		{
			name: "generic",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CERTIFICATE":        goodCA,
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": goodCert,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         goodKey,
			},
		},
		{
			name: "signal_overrides_generic",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CERTIFICATE":        badCA,
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": badCert,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         badKey,
				prefix + "CERTIFICATE":                  " " + goodCA + " ",
				prefix + "CLIENT_CERTIFICATE":           goodCert,
				prefix + "CLIENT_KEY":                   goodKey,
			},
		},
		{
			name: "signal_ca_with_generic_client_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CERTIFICATE":        badCA,
				prefix + "CERTIFICATE":                  goodCA,
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": goodCert,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         goodKey,
			},
		},
		{
			name: "generic_ca_with_signal_client_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CERTIFICATE":        goodCA,
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": badCert,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         badKey,
				prefix + "CLIENT_CERTIFICATE":           goodCert,
				prefix + "CLIENT_KEY":                   goodKey,
			},
		},
		{
			name: "symlinked_secret_mount",
			envs: map[string]string{
				prefix + "CERTIFICATE":        symCA,
				prefix + "CLIENT_CERTIFICATE": symCert,
				prefix + "CLIENT_KEY":         symKey,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearTLSEnv(t)
			for k, v := range tc.envs {
				t.Setenv(k, v)
			}
			before := hits.Load()
			tr, err := buildTransport()
			if err != nil {
				t.Fatalf("transport: %v", err)
			}
			if tr == nil {
				t.Fatal("transport returned nil")
			}
			hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			resp, err := hc.Post(srv.URL+path, "application/x-protobuf", nil)
			if err != nil {
				t.Fatalf("Post: %v", err)
			}
			_ = resp.Body.Close()
			if hits.Load() <= before {
				t.Fatal("server did not receive mTLS request")
			}
		})
	}

	t.Run("server_verification_remains_enforced", func(t *testing.T) {
		clearTLSEnv(t)
		t.Setenv(prefix+"CERTIFICATE", badCA)
		t.Setenv(prefix+"CLIENT_CERTIFICATE", goodCert)
		t.Setenv(prefix+"CLIENT_KEY", goodKey)

		tr, err := buildTransport()
		if err != nil {
			t.Fatalf("transport: %v", err)
		}
		hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, err := hc.Post(srv.URL+path, "application/x-protobuf", nil)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("request succeeded against untrusted server cert")
		}
	})
}

func TestLogsTransportValidationErrors(t *testing.T) {
	dir := t.TempDir()
	dirA := filepath.Join(dir, "a")
	dirB := filepath.Join(dir, "b")
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o700); err != nil {
		t.Fatal(err)
	}
	certA, keyA, _ := clientKeyPair(t, dirA)
	_, keyB, _ := clientKeyPair(t, dirB)

	invalidPEM := filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(invalidPEM, []byte("not pem data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.pem")

	cases := []struct {
		name     string
		envs     map[string]string
		wantText string
		wantIs   error
	}{
		{
			name:     "generic_cert_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA},
			wantText: "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		},
		{
			name:     "generic_key_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_CLIENT_KEY": keyA},
			wantText: "OTEL_EXPORTER_OTLP_CLIENT_KEY",
		},
		{
			name:     "logs_cert_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
		{
			name:     "logs_key_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY": keyA},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
		},
		{
			name: "logs_cert_only_over_generic_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":      certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":              keyA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
			},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
		{
			name: "logs_key_only_over_generic_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         keyA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":    keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
		},
		{
			name:     "missing_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": missing},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
		},
		{
			name:     "directory_as_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": dirA},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
			wantIs:   safefile.ErrNotRegular,
		},
		{
			name:     "invalid_ca_pem",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": invalidPEM},
			wantText: "no valid PEM certificates",
		},
		{
			name:     "key_pem_in_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE": keyA},
			wantText: "no valid PEM certificates",
		},
		{
			name: "missing_client_cert",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": missing,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":         keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		},
		{
			name: "directory_as_client_key",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":         dirA,
			},
			wantText: "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
			wantIs:   safefile.ErrNotRegular,
		},
		{
			name: "mismatched_client_keypair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY":         keyB,
			},
			wantText: "load client keypair",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearTLSEnv(t)
			for k, v := range tc.envs {
				t.Setenv(k, v)
			}
			_, err := LogsTransport()
			if err == nil {
				t.Fatalf("LogsTransport succeeded, want error containing %q", tc.wantText)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantText)
			}
			if tc.wantIs != nil && !strings.Contains(err.Error(), tc.wantIs.Error()) {
				t.Fatalf("error = %q, want %v", err.Error(), tc.wantIs)
			}
		})
	}
}

func TestMetricsTLSValidationErrors(t *testing.T) {
	dir := t.TempDir()
	dirA := filepath.Join(dir, "a")
	dirB := filepath.Join(dir, "b")
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o700); err != nil {
		t.Fatal(err)
	}
	certA, keyA, _ := clientKeyPair(t, dirA)
	_, keyB, _ := clientKeyPair(t, dirB)

	invalidPEM := filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(invalidPEM, []byte("not pem data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.pem")

	cases := []struct {
		name     string
		envs     map[string]string
		wantText string
		wantIs   error
	}{
		{
			name:     "generic_cert_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA},
			wantText: "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		},
		{
			name:     "generic_key_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_CLIENT_KEY": keyA},
			wantText: "OTEL_EXPORTER_OTLP_CLIENT_KEY",
		},
		{
			name:     "metrics_cert_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
		{
			name:     "metrics_key_only",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY": keyA},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
		},
		{
			name: "metrics_cert_only_over_generic_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE":         certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":                 keyA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
		{
			name: "metrics_key_only_over_generic_pair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_CLIENT_KEY":         keyA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY": keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
		},
		{
			name:     "missing_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": missing},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		},
		{
			name:     "directory_as_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": dirA},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
			wantIs:   safefile.ErrNotRegular,
		},
		{
			name:     "invalid_ca_pem",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": invalidPEM},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		},
		{
			name:     "key_pem_in_ca_file",
			envs:     map[string]string{"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE": keyA},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		},
		{
			name: "missing_client_cert",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": missing,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
		{
			name: "directory_as_client_key",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         dirA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
			wantIs:   safefile.ErrNotRegular,
		},
		{
			name: "invalid_client_cert_pem",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": invalidPEM,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         keyA,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
		{
			name: "mismatched_client_keypair",
			envs: map[string]string{
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE": certA,
				"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY":         keyB,
			},
			wantText: "OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearTLSEnv(t)
			for k, v := range tc.envs {
				t.Setenv(k, v)
			}
			ctx := context.Background()
			m, err := New(ctx, Config{
				Region:          "eu",
				MetricsEndpoint: "https://127.0.0.1:1/v1/metrics",
				Timeout:         100 * time.Millisecond,
				Interval:        time.Hour,
			})
			if err == nil {
				_ = m.Shutdown(ctx)
				t.Fatalf("telemetry.New succeeded, want error containing %q", tc.wantText)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantText)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("error = %q, want errors.Is %v", err.Error(), tc.wantIs)
			}
		})
	}
}
