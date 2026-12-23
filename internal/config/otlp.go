package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

const otlpEndpointEnv = "OTEL_EXPORTER_OTLP_ENDPOINT"

func validateOTLP(o *OTLPConfig, lookupEnv func(string) (string, bool)) (logsEP, metricsEP string, headers map[string]string, authHeader string, err error) {
	comp := strings.ToLower(strings.TrimSpace(o.Compression))
	switch comp {
	case "gzip", "none":
		o.Compression = comp
	default:
		return "", "", nil, "", fmt.Errorf("config: otlp.compression must be 'gzip' or 'none', got %q", o.Compression)
	}
	if o.Timeout.Std() < time.Second || o.Timeout.Std() > 5*time.Minute {
		return "", "", nil, "", fmt.Errorf("config: otlp.timeout must be between 1s and 5m, got %s", o.Timeout.Std())
	}
	if o.BatchSize < 1 || o.BatchSize > 512 {
		return "", "", nil, "", fmt.Errorf("config: otlp.batch_size must be in 1..512, got %d", o.BatchSize)
	}
	if o.MetricsInterval.Std() < 5*time.Second || o.MetricsInterval.Std() > 15*time.Minute {
		return "", "", nil, "", fmt.Errorf("config: otlp.metrics_interval must be between 5s and 15m, got %s", o.MetricsInterval.Std())
	}

	yamlBase := strings.TrimSpace(o.Endpoint)
	var envBase string
	if yamlBase == "" {
		if raw, ok := lookupEnv(otlpEndpointEnv); ok {
			envBase = strings.TrimSpace(raw)
		}
	}
	logsEP, err = resolveOTLPEndpoint("logs", o.LogsEndpoint, yamlBase, envBase, lookupEnv)
	if err != nil {
		return "", "", nil, "", err
	}
	metricsEP, err = resolveOTLPEndpoint("metrics", o.MetricsEndpoint, yamlBase, envBase, lookupEnv)
	if err != nil {
		return "", "", nil, "", err
	}

	// Merge headers: OTEL_EXPORTER_OTLP_HEADERS < explicit YAML otlp.headers.
	headers = make(map[string]string)
	if rawEnvHeaders, ok := lookupEnv("OTEL_EXPORTER_OTLP_HEADERS"); ok && strings.TrimSpace(rawEnvHeaders) != "" {
		parsedHeaders, hErr := parseOTLPHeadersEnv(rawEnvHeaders)
		if hErr != nil {
			return "", "", nil, "", fmt.Errorf("config: OTEL_EXPORTER_OTLP_HEADERS: %w", hErr)
		}
		for k, v := range parsedHeaders {
			headers[k] = v
		}
	}
	for k, v := range o.Headers {
		key := strings.TrimSpace(k)
		if key == "" {
			return "", "", nil, "", errors.New("config: otlp.headers contains an empty header name")
		}
		if strings.EqualFold(key, "authorization") {
			return "", "", nil, "", errors.New("config: do not put Authorization in otlp.headers; use otlp.auth secret references")
		}
		headers[key] = strings.TrimSpace(v)
	}

	// Resolve OTLP authentication (Basic XOR Bearer).
	authHeader, err = resolveOTLPAuth(o.Auth, lookupEnv)
	if err != nil {
		return "", "", nil, "", err
	}

	// Authorization needs TLS off the local host. It comes from otlp.auth or, as
	// otlp.headers rejects it, from a headers environment variable. Other
	// headers, such as a tenant ID, may go over http.
	hasAuth := authHeader != ""
	for name := range headers {
		hasAuth = hasAuth || strings.EqualFold(name, "authorization")
	}
	// With no other headers, the metrics exporter reads this variable itself.
	metricsAuth := hasAuth
	if len(headers) == 0 {
		raw, _ := lookupEnv("OTEL_EXPORTER_OTLP_METRICS_HEADERS")
		for entry := range strings.SplitSeq(raw, ",") {
			name, _, ok := strings.Cut(entry, "=")
			metricsAuth = metricsAuth || (ok && strings.EqualFold(strings.TrimSpace(name), "authorization"))
		}
	}
	if hasAuth && isRemotePlaintext(logsEP) {
		return "", "", nil, "", errors.New("config: the OTLP logs endpoint must use https when it takes authentication (http is allowed only on loopback)")
	}
	if metricsAuth && isRemotePlaintext(metricsEP) {
		return "", "", nil, "", errors.New("config: the OTLP metrics endpoint must use https when it takes authentication (http is allowed only on loopback)")
	}

	return logsEP, metricsEP, headers, authHeader, nil
}

// YAML wins over environment, and a signal endpoint wins over the base within
// each source. Only a base endpoint gets the signal path appended.
func resolveOTLPEndpoint(signal, yamlSignal, yamlBase, envBase string, lookupEnv func(string) (string, bool)) (string, error) {
	if strings.TrimSpace(yamlSignal) != "" {
		return validateOTLPURL("otlp."+signal+"_endpoint", yamlSignal)
	}
	suffix := "/v1/" + signal
	if yamlBase != "" {
		return joinOTLPPath("otlp.endpoint", yamlBase, suffix)
	}
	envKey := "OTEL_EXPORTER_OTLP_" + strings.ToUpper(signal) + "_ENDPOINT"
	if value, ok := lookupEnv(envKey); ok && strings.TrimSpace(value) != "" {
		return validateOTLPURL(envKey, value)
	}
	if envBase != "" {
		return joinOTLPPath(otlpEndpointEnv, envBase, suffix)
	}
	return "", errors.New("config: otlp.endpoint (or " + otlpEndpointEnv + ") is required")
}

// isRemotePlaintext reports whether a validated OTLP URL uses http to a host
// other than localhost or a loopback address.
func isRemotePlaintext(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return !strings.EqualFold(u.Hostname(), "localhost") && (ip == nil || !ip.IsLoopback())
}

func resolveOTLPAuth(a OTLPAuthConfig, lookupEnv func(string) (string, bool)) (string, error) {
	hasBasicUser := strings.TrimSpace(a.BasicUsernameFile) != "" || strings.TrimSpace(a.BasicUsernameEnv) != ""
	hasBasicPass := strings.TrimSpace(a.BasicPasswordFile) != "" || strings.TrimSpace(a.BasicPasswordEnv) != ""
	hasBearer := strings.TrimSpace(a.BearerTokenFile) != "" || strings.TrimSpace(a.BearerTokenEnv) != ""

	if (hasBasicUser || hasBasicPass) && hasBearer {
		return "", errors.New("config: otlp.auth basic and bearer credentials are mutually exclusive")
	}
	if hasBasicUser != hasBasicPass {
		return "", errors.New("config: otlp.auth basic authentication requires both username and password")
	}
	if hasBasicUser {
		user, err := resolveRequiredSecret("otlp.auth.basic_username", a.BasicUsernameFile, a.BasicUsernameEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		pass, err := resolveRequiredSecret("otlp.auth.basic_password", a.BasicPasswordFile, a.BasicPasswordEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)), nil
	}
	if hasBearer {
		tok, err := resolveRequiredSecret("otlp.auth.bearer_token", a.BearerTokenFile, a.BearerTokenEnv, lookupEnv)
		if err != nil {
			return "", err
		}
		return "Bearer " + tok, nil
	}
	return "", nil
}

func validateOTLPURL(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("config: %s: %w", field, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("config: %s: scheme must be http or https, got %q", field, parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("config: %s: host must not be empty", field)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("config: %s: embedded URL credentials are not allowed; use otlp.auth", field)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("config: %s: query and fragment are not allowed", field)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func joinOTLPPath(field, baseRaw, suffix string) (string, error) {
	cleanBase, err := validateOTLPURL(field, baseRaw)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(cleanBase, suffix) {
		return cleanBase, nil
	}
	return cleanBase + suffix, nil
}

func parseOTLPHeadersEnv(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("malformed header pair %q", entry)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" {
			return nil, errors.New("empty header name")
		}
		if unescaped, err := url.QueryUnescape(v); err == nil {
			v = unescaped
		}
		out[k] = v
	}
	return out, nil
}
