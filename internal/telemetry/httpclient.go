package telemetry

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"strings"
)

// WithoutRedirects returns a copy of hc that hands 3xx responses back to the
// caller, so OTLP headers and payloads are only ever sent to the configured
// endpoint.
func WithoutRedirects(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// metricsTransport applies the OTLP TLS environment variables, which the
// metrics exporter ignores when it is given an HTTP client. It returns nil
// (the default transport) when none are set.
func metricsTransport() http.RoundTripper {
	cfg := &tls.Config{} //nolint:gosec // Go's default minimum version, as the exporter uses.
	// Later prefixes win. Unusable files are skipped here because the
	// exporter still reads the same variables and logs the error.
	for _, prefix := range []string{"OTEL_EXPORTER_OTLP_", "OTEL_EXPORTER_OTLP_METRICS_"} {
		env := func(name string) string { return strings.TrimSpace(os.Getenv(prefix + name)) }
		if path := env("CERTIFICATE"); path != "" {
			pool := x509.NewCertPool()
			if pem, err := os.ReadFile(path); err == nil && pool.AppendCertsFromPEM(pem) { //nolint:gosec // Operator-supplied path.
				cfg.RootCAs = pool
			}
		}
		if certPath, keyPath := env("CLIENT_CERTIFICATE"), env("CLIENT_KEY"); certPath != "" && keyPath != "" {
			if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
				cfg.Certificates = []tls.Certificate{cert}
			}
		}
	}
	if cfg.RootCAs == nil && cfg.Certificates == nil {
		return nil
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = cfg
	return t
}
