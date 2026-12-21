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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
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
