package telemetry

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/rknightion/1password2otel/internal/safefile"
)

const maxTLSCertBytes = 4 << 20 // 4 MiB bounds PEM bundle reads against oversized or special files.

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

// LogsTransport builds an HTTP transport configured from OTLP TLS environment
// variables for log export. Signal-specific OTEL_EXPORTER_OTLP_LOGS_* variables
// override the generic OTEL_EXPORTER_OTLP_* variables. It returns (nil, nil)
// when none are set. Half-set client keypairs and unreadable or invalid
// certificate files return an error.
func LogsTransport() (http.RoundTripper, error) {
	return logsTransport(os.LookupEnv)
}

func logsTransport(lookupEnv func(string) (string, bool)) (http.RoundTripper, error) {
	env := func(key string) string {
		v, ok := lookupEnv(key)
		if !ok {
			return ""
		}
		return strings.TrimSpace(v)
	}

	caVar, caPath := resolveTLSVar(env, "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", "OTEL_EXPORTER_OTLP_CERTIFICATE")
	certVar, certPath, keyVar, keyPath, err := resolveClientKeyPairVars(env)
	if err != nil {
		return nil, err
	}

	if caPath == "" && certPath == "" {
		return nil, nil
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		pemBytes, err := safefile.ReadRegular(caPath, maxTLSCertBytes)
		if err != nil {
			return nil, fmt.Errorf("telemetry: read %s: %w", caVar, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("telemetry: %s (%s): no valid PEM certificates found", caVar, filepath.Clean(caPath))
		}
		cfg.RootCAs = pool
	}
	if certPath != "" {
		certPEM, err := safefile.ReadRegular(certPath, maxTLSCertBytes)
		if err != nil {
			return nil, fmt.Errorf("telemetry: read %s: %w", certVar, err)
		}
		keyPEM, err := safefile.ReadRegular(keyPath, maxTLSCertBytes)
		if err != nil {
			return nil, fmt.Errorf("telemetry: read %s: %w", keyVar, err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("telemetry: load client keypair (%s, %s): %w", certVar, keyVar, err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("telemetry: default HTTP transport is not *http.Transport")
	}
	t := base.Clone()
	t.TLSClientConfig = cfg
	return t, nil
}

func resolveTLSVar(env func(string) string, primary, fallback string) (name, value string) {
	if v := env(primary); v != "" {
		return primary, v
	}
	if v := env(fallback); v != "" {
		return fallback, v
	}
	return "", ""
}

// resolveClientKeyPairVars resolves client cert and key as a signal-specific or
// generic pair (matching the OTel Go SDK's pair-level precedence) so a partial
// signal override cannot silently pair with a generic key or cert.
func resolveClientKeyPairVars(env func(string) string) (certVar, certPath, keyVar, keyPath string, err error) {
	const (
		logsCertVar = "OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE"
		logsKeyVar  = "OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY"
		genCertVar  = "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"
		genKeyVar   = "OTEL_EXPORTER_OTLP_CLIENT_KEY"
	)

	logsCert, logsKey := env(logsCertVar), env(logsKeyVar)
	if logsCert != "" || logsKey != "" {
		if logsCert == "" || logsKey == "" {
			return "", "", "", "", fmt.Errorf("telemetry: %s and %s must both be set", logsCertVar, logsKeyVar)
		}
		return logsCertVar, logsCert, logsKeyVar, logsKey, nil
	}

	genCert, genKey := env(genCertVar), env(genKeyVar)
	if genCert != "" || genKey != "" {
		if genCert == "" || genKey == "" {
			return "", "", "", "", fmt.Errorf("telemetry: %s and %s must both be set", genCertVar, genKeyVar)
		}
		return genCertVar, genCert, genKeyVar, genKey, nil
	}

	return "", "", "", "", nil
}
