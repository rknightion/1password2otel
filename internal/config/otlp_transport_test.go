package config

import (
	"strings"
	"testing"
)

func TestOTLPAuthRequiresHTTPSOffLoopback(t *testing.T) {
	const base = `
onepassword:
  region: eu
  oauth:
    client_id_env: CID
    client_secret_env: CSEC
otlp:
`
	const auth = "  auth:\n    bearer_token_env: TOKEN\n"
	const headers = "  headers:\n    X-Scope-OrgID: synthetic\n"
	cases := []struct {
		name    string
		otlp    string
		env     map[string]string
		wantErr bool
	}{
		{name: "auth over remote http", otlp: "  endpoint: http://collector.example.com:4318\n" + auth, wantErr: true},
		{name: "env authorization over remote http", otlp: "  endpoint: http://collector.example.com:4318\n", env: map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "X-Scope-OrgID=a,authorization=Bearer%20synthetic"}, wantErr: true},
		{name: "env metrics authorization over remote http", otlp: "  endpoint: http://collector.example.com:4318\n", env: map[string]string{"OTEL_EXPORTER_OTLP_METRICS_HEADERS": "Authorization=Bearer%20synthetic"}, wantErr: true},
		{name: "custom headers over remote http", otlp: "  endpoint: http://alloy:4318\n" + headers},
		{name: "env custom headers over remote http", otlp: "  endpoint: http://alloy:4318\n", env: map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "X-Scope-OrgID=a"}},
		{name: "env metrics custom headers over remote http", otlp: "  endpoint: http://alloy:4318\n", env: map[string]string{"OTEL_EXPORTER_OTLP_METRICS_HEADERS": "X-Scope-OrgID=a"}},
		{name: "overridden env metrics authorization", otlp: "  endpoint: http://alloy:4318\n" + headers, env: map[string]string{"OTEL_EXPORTER_OTLP_METRICS_HEADERS": "Authorization=Bearer%20synthetic"}},
		{name: "only logs endpoint is remote http", otlp: "  endpoint: https://collector.example.com\n  logs_endpoint: http://logs.example.com/v1/logs\n" + auth, wantErr: true},
		{name: "only metrics endpoint is remote http", otlp: "  endpoint: https://collector.example.com\n  metrics_endpoint: http://metrics.example.com/v1/metrics\n" + auth, wantErr: true},
		{name: "auth over https", otlp: "  endpoint: https://collector.example.com\n" + auth},
		{name: "auth over loopback ipv4", otlp: "  endpoint: http://127.0.0.1:4318\n" + auth},
		{name: "auth over loopback ipv6", otlp: "  endpoint: http://[::1]:4318\n" + auth},
		{name: "auth over localhost", otlp: "  endpoint: http://localhost:4318\n" + auth},
		{name: "no credentials over remote http", otlp: "  endpoint: http://collector.example.com:4318\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{"CID": "cid", "CSEC": "csec", "TOKEN": "synthetic"}
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := LoadBytes([]byte(base+tc.otlp), func(k string) (string, bool) {
				v, ok := env[k]
				return v, ok
			})
			switch {
			case tc.wantErr && (err == nil || !strings.Contains(err.Error(), "must use https")):
				t.Errorf("LoadBytes error = %v, want one containing %q", err, "must use https")
			case !tc.wantErr && err != nil:
				t.Errorf("LoadBytes: %v", err)
			}
		})
	}
}
