package otlp

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/1password2otel/internal/events"
	"github.com/rknightion/1password2otel/internal/telemetry"
	"github.com/rknightion/1password2otel/internal/telemetry/semconv"
)

func decodeOTLPRequest(t *testing.T, r *http.Request) *collectorlogspb.ExportLogsServiceRequest {
	t.Helper()
	var reader io.Reader = r.Body
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatalf("gzip reader: %v", err)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	var req collectorlogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(raw, &req); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	return &req
}

func makeRecord(id string) *events.LogRecord {
	now := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	return &events.LogRecord{
		EventID:        id,
		Timestamp:      now,
		ObservedTime:   now,
		EventName:      events.EventNameAudit,
		SeverityNumber: events.SeverityInfo,
		SeverityText:   "INFO",
		Body:           "body-" + id,
		Attributes:     []events.Attr{{Key: "onepassword.event.id", Value: id}},
	}
}

func TestLogExporterPartialSuccessDoesNotBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic dXNlcjpwYXNz" {
			t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
		}
		req := decodeOTLPRequest(t, r)
		if len(req.ResourceLogs) != 1 || len(req.ResourceLogs[0].ScopeLogs[0].LogRecords) != 3 {
			t.Fatalf("unexpected request structure")
		}
		respBytes, _ := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{
			PartialSuccess: &collectorlogspb.ExportLogsPartialSuccess{
				RejectedLogRecords: 1,
				ErrorMessage:       "entry too old",
			},
		})
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
	}))
	defer srv.Close()

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:    srv.URL + "/v1/logs",
		Compression: "gzip",
		AuthHeader:  "Basic dXNlcjpwYXNz",
		Version:     "v0.1.0",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}

	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{
		makeRecord("E1"), makeRecord("E2"), makeRecord("E3"),
	})
	if err != nil {
		t.Fatalf("ExportBatch unexpected error on partial success: %v", err)
	}
	if res.PartialRejected != 1 || len(res.Accepted) != 0 || len(res.PartialBatches) != 3 || res.AcceptedCount() != 2 {
		t.Fatalf("res = %+v, want PartialRejected=1 Accepted=0 PartialBatches=3 AcceptedCount=2", res)
	}
}

func TestLogExporterBinarySplits400PoisonRecord(t *testing.T) {
	var mu sync.Mutex
	var delivered []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := decodeOTLPRequest(t, r)
		recs := req.ResourceLogs[0].ScopeLogs[0].LogRecords
		for _, rec := range recs {
			if rec.GetBody().GetStringValue() == "body-POISON" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("invalid metadata entry"))
				return
			}
		}
		mu.Lock()
		for _, rec := range recs {
			delivered = append(delivered, rec.GetBody().GetStringValue())
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:    srv.URL + "/v1/logs",
		Compression: "none",
		HTTPClient:  srv.Client(),
		BaseBackoff: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}

	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{
		makeRecord("OK1"),
		makeRecord("POISON"),
		makeRecord("OK2"),
		makeRecord("OK3"),
	})
	if err != nil {
		t.Fatalf("ExportBatch unexpected error after binary split: %v", err)
	}
	if len(res.Accepted) != 3 {
		t.Fatalf("Accepted = %d, want 3", len(res.Accepted))
	}
	if len(res.PoisonDropped) != 1 || res.PoisonDropped[0].EventID != "POISON" {
		t.Fatalf("PoisonDropped = %+v, want [POISON]", res.PoisonDropped)
	}
	if len(delivered) != 3 {
		t.Fatalf("delivered = %v, want 3 healthy records", delivered)
	}
}

func TestLogExporterTransient500FailsCleanly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("backend unavailable"))
	}))
	defer srv.Close()

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:    srv.URL + "/v1/logs",
		HTTPClient:  srv.Client(),
		MaxRetries:  1,
		BaseBackoff: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}

	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("E1")})
	if err == nil {
		t.Fatalf("expected error on 503, got nil")
	}
	if len(res.Accepted) != 0 {
		t.Fatalf("expected 0 accepted on 503, got %d", len(res.Accepted))
	}
}

func collectLogExportRequests(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	counts := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != semconv.ExportRequestsName {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s: unexpected data type %T", m.Name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				sig, _ := dp.Attributes.Value(semconv.SignalKey)
				res, _ := dp.Attributes.Value(semconv.ResultKey)
				if sig.AsString() == "logs" {
					counts[res.AsString()] += dp.Value
				}
			}
		}
	}
	return counts
}

func TestLogExporterMalformed2xxResponseFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()

	reader := sdkmetric.NewManualReader()
	metrics, err := telemetry.New(context.Background(), telemetry.Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:   srv.URL + "/v1/logs",
		HTTPClient: srv.Client(),
		Metrics:    metrics,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}

	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("E1"), makeRecord("E2")})
	if err == nil {
		t.Fatalf("ExportBatch succeeded on malformed 2xx body, want error")
	}
	if len(res.Accepted) != 0 || len(res.PartialBatches) != 0 || len(res.PoisonDropped) != 0 || res.PartialRejected != 0 {
		t.Fatalf("res = %+v, want zero accepted/partial/dropped records", res)
	}

	counts := collectLogExportRequests(t, reader)
	if counts["error"] != 1 || counts["ok"] != 0 {
		t.Fatalf("export.requests logs counts = %v, want error=1 ok=0", counts)
	}
}

func TestLogExporterMalformed2xxPreservesEarlierChunks(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		if calls.Add(1) == 2 {
			_, _ = w.Write([]byte{0xff, 0xff})
		}
	}))
	defer srv.Close()

	reader := sdkmetric.NewManualReader()
	metrics, err := telemetry.New(context.Background(), telemetry.Config{Region: "eu", Reader: reader})
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	t.Cleanup(func() { _ = metrics.Shutdown(context.Background()) })

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:   srv.URL + "/v1/logs",
		BatchSize:  1,
		HTTPClient: srv.Client(),
		Metrics:    metrics,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}

	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("E1"), makeRecord("E2")})
	if err == nil {
		t.Fatalf("ExportBatch succeeded on malformed second chunk 2xx body, want error")
	}
	if len(res.Accepted) != 1 || res.Accepted[0].EventID != "E1" {
		t.Fatalf("Accepted = %+v, want [E1]", res.Accepted)
	}
	if len(res.PartialBatches) != 0 || len(res.PoisonDropped) != 0 || res.PartialRejected != 0 {
		t.Fatalf("res = %+v, want no partial/dropped records", res)
	}

	counts := collectLogExportRequests(t, reader)
	if counts["ok"] != 1 || counts["error"] != 1 {
		t.Fatalf("export.requests logs counts = %v, want ok=1 error=1", counts)
	}
}

func writeTestClientKeyPair(t *testing.T, dir, prefix string) (certPath, keyPath string, cert *x509.Certificate) {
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
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, cert
}

func TestLogExporterUsesTLSEnvironment(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, clientCert := writeTestClientKeyPair(t, dir, "client")

	var hits atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = decodeOTLPRequest(t, r)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(clientCert)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", certFile) // overridden by _LOGS_
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", caFile)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", certFile)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", keyFile)

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:   srv.URL + "/v1/logs",
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}
	res, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("TLS1")})
	if err != nil {
		t.Fatalf("ExportBatch: %v", err)
	}
	if len(res.Accepted) != 1 || hits.Load() != 1 {
		t.Fatalf("accepted=%d hits=%d, want 1/1", len(res.Accepted), hits.Load())
	}
}

func TestLogExporterTLSEnvPreservesRedirectBlockingAndErrors(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, clientCert := writeTestClientKeyPair(t, dir, "client")

	var targetHits atomic.Int64
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(clientCert)
	target.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	target.StartTLS()
	defer target.Close()

	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	redir := httptest.NewUnstartedServer(http.RedirectHandler(target.URL+"/v1/logs", http.StatusTemporaryRedirect))
	redir.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	redir.StartTLS()
	defer redir.Close()

	// Trust both redir and target server certs so the only reason target is
	// unreached is redirect blocking.
	bothCA := filepath.Join(dir, "both-ca.crt")
	combined := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redir.Certificate().Raw})...,
	)
	if err := os.WriteFile(bothCA, combined, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", bothCA)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", certFile)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", keyFile)

	exp, err := NewLogExporter(LogExporterConfig{
		Endpoint:   redir.URL + "/v1/logs",
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewLogExporter: %v", err)
	}
	if _, err := exp.ExportBatch(context.Background(), []*events.LogRecord{makeRecord("R1")}); err == nil {
		t.Fatal("ExportBatch succeeded through redirect")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
	}

	// Half-set pair must fail NewLogExporter at startup.
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", "")
	if _, err := NewLogExporter(LogExporterConfig{Endpoint: target.URL + "/v1/logs"}); err == nil {
		t.Fatal("NewLogExporter succeeded with half-set client cert/key")
	}
}

func TestLogExporterCheck(t *testing.T) {
	t.Run("sends empty ExportLogsServiceRequest and checks auth and response", func(t *testing.T) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.Method != http.MethodPost || r.URL.Path != "/v1/logs" {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			if got := r.Header.Get("Content-Type"); got != "application/x-protobuf" {
				t.Errorf("Content-Type = %q, want application/x-protobuf", got)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer synthetic-token" {
				t.Errorf("Authorization = %q, want Bearer synthetic-token", got)
			}
			req := decodeOTLPRequest(t, r)
			if len(req.ResourceLogs) != 0 {
				t.Fatalf("expected 0 ResourceLogs in preflight probe, got %d", len(req.ResourceLogs))
			}
			respBytes, err := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{})
			if err != nil {
				t.Fatal(err)
			}
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(respBytes)
		}))
		defer srv.Close()

		exp, err := NewLogExporter(LogExporterConfig{
			Endpoint:   srv.URL + "/v1/logs",
			AuthHeader: "Bearer synthetic-token",
			HTTPClient: srv.Client(),
			MaxRetries: -1,
		})
		if err != nil {
			t.Fatalf("NewLogExporter: %v", err)
		}
		if err := exp.Check(context.Background()); err != nil {
			t.Fatalf("Check: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
	})

	for _, tc := range []struct {
		name   string
		status int
		body   []byte
	}{
		{"401 unauthorized", http.StatusUnauthorized, []byte("unauthorized")},
		{"403 forbidden", http.StatusForbidden, []byte("forbidden")},
		{"500 internal error", http.StatusInternalServerError, []byte("server error")},
		{"malformed 200 body", http.StatusOK, []byte("not-protobuf")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer srv.Close()

			exp, err := NewLogExporter(LogExporterConfig{
				Endpoint:    srv.URL + "/v1/logs",
				HTTPClient:  srv.Client(),
				MaxRetries:  1,
				BaseBackoff: time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewLogExporter: %v", err)
			}
			if err := exp.Check(context.Background()); err == nil {
				t.Fatalf("Check succeeded on %s, want error", tc.name)
			}
		})
	}

	t.Run("connection refused fails", func(t *testing.T) {
		srv := httptest.NewServer(http.NewServeMux())
		url := srv.URL + "/v1/logs"
		srv.Close()

		exp, err := NewLogExporter(LogExporterConfig{
			Endpoint:    url,
			MaxRetries:  1,
			BaseBackoff: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewLogExporter: %v", err)
		}
		if err := exp.Check(context.Background()); err == nil {
			t.Fatal("Check succeeded against closed server, want error")
		}
	})

	t.Run("honours OTEL_EXPORTER_OTLP_LOGS mTLS env vars", func(t *testing.T) {
		dir := t.TempDir()
		certFile, keyFile, clientCert := writeTestClientKeyPair(t, dir, "client")

		var hits atomic.Int64
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			req := decodeOTLPRequest(t, r)
			if len(req.ResourceLogs) != 0 {
				t.Fatalf("expected 0 ResourceLogs, got %d", len(req.ResourceLogs))
			}
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		pool := x509.NewCertPool()
		pool.AddCert(clientCert)
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		defer srv.Close()

		caFile := filepath.Join(dir, "ca.crt")
		if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}

		// Without trusted CA, Check must fail with TLS error.
		untrustedExp, err := NewLogExporter(LogExporterConfig{
			Endpoint:    srv.URL + "/v1/logs",
			MaxRetries:  -1,
			BaseBackoff: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewLogExporter (untrusted): %v", err)
		}
		if err := untrustedExp.Check(context.Background()); err == nil {
			t.Fatal("Check succeeded without CA or client cert")
		}

		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", caFile)
		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", certFile)
		t.Setenv("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", keyFile)

		exp, err := NewLogExporter(LogExporterConfig{
			Endpoint:   srv.URL + "/v1/logs",
			MaxRetries: -1,
		})
		if err != nil {
			t.Fatalf("NewLogExporter (mTLS): %v", err)
		}
		if err := exp.Check(context.Background()); err != nil {
			t.Fatalf("Check (mTLS): %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
	})
}
