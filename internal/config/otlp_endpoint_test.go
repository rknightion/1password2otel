package config

import "testing"

func TestLoadBytesOTLPEndpointMatrix(t *testing.T) {
	const yamlPrefix = `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
`
	const (
		baseEnv    = "OTEL_EXPORTER_OTLP_ENDPOINT"
		logsEnv    = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"
		metricsEnv = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
		missing    = "config: otlp.endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is required"
	)
	allEnvEndpoints := map[string]string{
		baseEnv:    "https://collector.example.com/env/",
		logsEnv:    " https://collector.example.com/env/logs/ ",
		metricsEnv: " https://collector.example.com/env/metrics/ ",
	}
	for _, tc := range []struct {
		name       string
		yaml       string
		env        map[string]string
		wantLogs   string
		wantMetric string
		wantErr    string
	}{
		{
			name: "YAML signal endpoints beat YAML base and environment",
			yaml: `otlp:
  endpoint: https://collector.example.com/yaml/base
  logs_endpoint: ' https://collector.example.com/yaml/logs/ '
  metrics_endpoint: ' https://collector.example.com/yaml/metrics/ '
`,
			env:        allEnvEndpoints,
			wantLogs:   "https://collector.example.com/yaml/logs",
			wantMetric: "https://collector.example.com/yaml/metrics",
		},
		{
			name:       "YAML base beats signal and base environment",
			yaml:       "otlp: {endpoint: ' https://collector.example.com/yaml/base/ '}\n",
			env:        allEnvEndpoints,
			wantLogs:   "https://collector.example.com/yaml/base/v1/logs",
			wantMetric: "https://collector.example.com/yaml/base/v1/metrics",
		},
		{
			name:       "signal environment beats base environment with blank YAML",
			yaml:       "otlp: {endpoint: ' ', logs_endpoint: ' ', metrics_endpoint: ' '}\n",
			env:        allEnvEndpoints,
			wantLogs:   "https://collector.example.com/env/logs",
			wantMetric: "https://collector.example.com/env/metrics",
		},
		{
			name:       "environment base supplies both suffixes",
			env:        map[string]string{baseEnv: " https://collector.example.com/env/ ", logsEnv: " ", metricsEnv: " "},
			wantLogs:   "https://collector.example.com/env/v1/logs",
			wantMetric: "https://collector.example.com/env/v1/metrics",
		},
		{
			name:       "keep existing YAML base logs suffix",
			yaml:       "otlp: {endpoint: 'https://collector.example.com/v1/logs/', metrics_endpoint: 'https://collector.example.com/metrics'}\n",
			env:        allEnvEndpoints,
			wantLogs:   "https://collector.example.com/v1/logs",
			wantMetric: "https://collector.example.com/metrics",
		},
		{
			name:       "keep existing environment base metrics suffix",
			env:        map[string]string{baseEnv: "https://collector.example.com/v1/metrics/", logsEnv: "https://collector.example.com/logs"},
			wantLogs:   "https://collector.example.com/logs",
			wantMetric: "https://collector.example.com/v1/metrics",
		},
		{
			name:    "invalid YAML logs endpoint wins over valid fallbacks and invalid metrics",
			yaml:    "otlp: {endpoint: 'https://collector.example.com', logs_endpoint: 'ftp://collector.example.com', metrics_endpoint: 'https://collector.example.com#bad'}\n",
			env:     allEnvEndpoints,
			wantErr: `config: otlp.logs_endpoint: scheme must be http or https, got "ftp"`,
		},
		{
			name:    "invalid YAML metrics endpoint wins over valid fallbacks",
			yaml:    "otlp: {endpoint: 'https://collector.example.com', metrics_endpoint: 'https://collector.example.com?bad=1'}\n",
			env:     allEnvEndpoints,
			wantErr: "config: otlp.metrics_endpoint: query and fragment are not allowed",
		},
		{
			name:    "invalid YAML base wins over valid environment",
			yaml:    "otlp: {endpoint: 'http:///missing-host'}\n",
			env:     allEnvEndpoints,
			wantErr: "config: otlp.endpoint: host must not be empty",
		},
		{
			name:    "invalid environment logs endpoint wins over valid base",
			env:     map[string]string{baseEnv: "https://collector.example.com", logsEnv: "https://synthetic@collector.example.com"},
			wantErr: "config: OTEL_EXPORTER_OTLP_LOGS_ENDPOINT: embedded URL credentials are not allowed; use otlp.auth",
		},
		{
			name:    "invalid environment metrics endpoint wins over valid base",
			env:     map[string]string{baseEnv: "https://collector.example.com", metricsEnv: "https://collector.example.com#bad"},
			wantErr: "config: OTEL_EXPORTER_OTLP_METRICS_ENDPOINT: query and fragment are not allowed",
		},
		{
			name:    "invalid environment base",
			env:     map[string]string{baseEnv: "http:///missing-host"},
			wantErr: "config: OTEL_EXPORTER_OTLP_ENDPOINT: host must not be empty",
		},
		{
			name:    "missing logs endpoint",
			env:     map[string]string{metricsEnv: "https://collector.example.com/metrics"},
			wantErr: missing,
		},
		{
			name:    "missing metrics endpoint",
			yaml:    "otlp: {logs_endpoint: 'https://collector.example.com/logs'}\n",
			wantErr: missing,
		},
		{
			name:    "authenticated logs use resolved environment endpoint",
			env:     map[string]string{baseEnv: "https://collector.example.com", logsEnv: "http://collector.example.com/logs", "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer%20synthetic"},
			wantErr: "config: the OTLP logs endpoint must use https when it takes authentication (http is allowed only on loopback)",
		},
		{
			name:    "authenticated metrics use resolved environment endpoint",
			env:     map[string]string{baseEnv: "https://collector.example.com", metricsEnv: "http://collector.example.com/metrics", "OTEL_EXPORTER_OTLP_METRICS_HEADERS": "Authorization=Bearer%20synthetic"},
			wantErr: "config: the OTLP metrics endpoint must use https when it takes authentication (http is allowed only on loopback)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := LoadBytes([]byte(yamlPrefix+tc.yaml), func(key string) (string, bool) {
				switch key {
				case "CID", "CSEC":
					return "synthetic", true
				default:
					value, ok := tc.env[key]
					return value, ok
				}
			})
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("LoadBytes error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadBytes: %v", err)
			}
			if res.LogsEndpoint != tc.wantLogs || res.MetricsEndpoint != tc.wantMetric {
				t.Errorf("resolved endpoints = (%q, %q), want (%q, %q)", res.LogsEndpoint, res.MetricsEndpoint, tc.wantLogs, tc.wantMetric)
			}
		})
	}
}
