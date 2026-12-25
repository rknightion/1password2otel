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

// MetricsTransport builds an HTTP transport configured from OTLP TLS environment
// variables for metrics export. Signal-specific OTEL_EXPORTER_OTLP_METRICS_*
// variables override the generic OTEL_EXPORTER_OTLP_* variables. It returns
// (nil, nil) when none are set. Half-set client keypairs and unreadable or
// invalid certificate files return an error so startup and live preflight fail
// fast.
func MetricsTransport() (http.RoundTripper, error) {
	return signalTransport("METRICS", os.LookupEnv)
}

// LogsTransport builds an HTTP transport configured from OTLP TLS environment
// variables for log export. Signal-specific OTEL_EXPORTER_OTLP_LOGS_* variables
// override the generic OTEL_EXPORTER_OTLP_* variables. It returns (nil, nil)
// when none are set. Half-set client keypairs and unreadable or invalid
// certificate files return an error.
func LogsTransport() (http.RoundTripper, error) {
	return signalTransport("LOGS", os.LookupEnv)
}

func signalTransport(signal string, lookupEnv func(string) (string, bool)) (http.RoundTripper, error) {
	env := func(key string) string {
		v, ok := lookupEnv(key)
		if !ok {
			return ""
		}
		return strings.TrimSpace(v)
	}

	caVar, caPath := resolveTLSVar(env, "OTEL_EXPORTER_OTLP_"+signal+"_CERTIFICATE", "OTEL_EXPORTER_OTLP_CERTIFICATE")
	certVar, certPath, keyVar, keyPath, err := resolveClientKeyPairVars(signal, env)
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
func resolveClientKeyPairVars(signal string, env func(string) string) (certVar, certPath, keyVar, keyPath string, err error) {
	const (
		genCertVar = "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE"
		genKeyVar  = "OTEL_EXPORTER_OTLP_CLIENT_KEY"
	)
	sigCertVar := "OTEL_EXPORTER_OTLP_" + signal + "_CLIENT_CERTIFICATE"
	sigKeyVar := "OTEL_EXPORTER_OTLP_" + signal + "_CLIENT_KEY"

	sigCert, sigKey := env(sigCertVar), env(sigKeyVar)
	if sigCert != "" || sigKey != "" {
		if sigCert == "" || sigKey == "" {
			return "", "", "", "", fmt.Errorf("telemetry: %s and %s must both be set", sigCertVar, sigKeyVar)
		}
		return sigCertVar, sigCert, sigKeyVar, sigKey, nil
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
