package proof

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	collectormetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/protobuf/proto"
)

// TestCompiledBinarySharedCollectorMetrics reads the collector metrics from the
// binary's real OTLP export, against an upstream that fails and one that works.
func TestCompiledBinarySharedCollectorMetrics(t *testing.T) {
	const (
		lastSuccess = "io.m7kni.exporter.collector.last_success.timestamp"
		duration    = "io.m7kni.exporter.collector.duration"
		errorCount  = "io.m7kni.exporter.collector.errors"
		ok          = "io.m7kni.exporter.collector.name=audit_events region=eu"
		failed      = "error.type=500 " + ok
		catalogOK   = "io.m7kni.exporter.collector.name=metadata_catalog_file region=eu"
	)
	for _, tc := range []struct {
		name   string
		status int
		want   []string
		absent []string
	}{
		{
			name:   "failing upstream",
			status: http.StatusInternalServerError,
			want:   []string{duration + " " + failed, errorCount + " " + failed, lastSuccess + " " + catalogOK},
			absent: []string{lastSuccess + " " + ok},
		},
		{
			name:   "working upstream",
			status: http.StatusOK,
			want:   []string{duration + " " + ok, lastSuccess + " " + ok, lastSuccess + " " + catalogOK, errorCount + " error.type=decode " + ok},
			absent: []string{errorCount + " " + failed},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			series := runForMetrics(t, tc.status)
			t.Log("exported:\n" + strings.Join(series, "\n"))
			for _, want := range tc.want {
				if !slices.Contains(series, want) {
					t.Errorf("export is missing %q", want)
				}
			}
			for _, absent := range tc.absent {
				if slices.Contains(series, absent) {
					t.Errorf("export should not have %q", absent)
				}
			}
			for _, s := range series {
				if strings.HasPrefix(s, "onepassword2otel.poll.duration") || strings.HasPrefix(s, "onepassword2otel.poll.last_success") {
					t.Errorf("old name still exported: %q", s)
				}
			}
		})
	}
}

// runForMetrics runs the binary until its first poll has been answered, stops
// it, and returns each exported series as "name key=value ...".
func runForMetrics(t *testing.T, status int) []string {
	t.Helper()
	bin := buildBinary(t)
	dir := t.TempDir()
	cidPath := filepath.Join(dir, "cid")
	csecPath := filepath.Join(dir, "csec")
	catalogPath := filepath.Join(dir, "catalog.json")
	writeFile(t, cidPath, []byte("CID_PROOF_METRICS_12345678"))
	writeFile(t, csecPath, []byte("CSEC_PROOF_METRICS"))
	writeFile(t, catalogPath, []byte(`{"version":1,"vaults":{},"items":{}}`))

	polled := make(chan struct{}, 1)
	opSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/oauth/token" {
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`))
			return
		}
		w.WriteHeader(status)
		// One record that is not an object: skipped, and counted as an error.
		_, _ = w.Write([]byte(`{"results":["malformed"],"next_page_token":""}`))
		select {
		case polled <- struct{}{}:
		default:
		}
	}))
	defer opSrv.Close()

	var mu sync.Mutex
	series := map[string]bool{}
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := readMaybeGzip(t, r)
		var req collectormetricspb.ExportMetricsServiceRequest
		if r.URL.Path != "/v1/metrics" || proto.Unmarshal(raw, &req) != nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		add := func(name string, attrs []*commonpb.KeyValue) {
			pairs := make([]string, 0, len(attrs))
			for _, kv := range attrs {
				pairs = append(pairs, kv.GetKey()+"="+kv.GetValue().GetStringValue())
			}
			slices.Sort(pairs)
			series[strings.TrimSpace(name+" "+strings.Join(pairs, " "))] = true
		}
		for _, rm := range req.ResourceMetrics {
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					for _, p := range m.GetGauge().GetDataPoints() {
						add(m.GetName(), p.GetAttributes())
					}
					for _, p := range m.GetSum().GetDataPoints() {
						add(m.GetName(), p.GetAttributes())
					}
					for _, p := range m.GetHistogram().GetDataPoints() {
						add(m.GetName(), p.GetAttributes())
					}
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, []byte(fmt.Sprintf(`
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
enrichment:
  mode: catalog_file
  catalog_file: %s
state:
  directory: %s
otlp:
  endpoint: %s
  metrics_interval: 5s
admin:
  listen: %s
`, opSrv.URL, cidPath, csecPath, catalogPath, filepath.Join(dir, "state"), otlpSrv.URL, freeLoopbackAddr(t))))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proc := exec.CommandContext(ctx, bin, "--config", cfgPath)
	proc.Env = os.Environ()
	var stderr strings.Builder
	proc.Stderr = &stderr
	if err := proc.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}
	select {
	case <-polled:
	case <-ctx.Done():
		t.Fatalf("no poll; stderr:\n%s", stderr.String())
	}
	// Let the answered poll finish before the shutdown flush.
	time.Sleep(500 * time.Millisecond)
	if err := proc.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	if err := proc.Wait(); err != nil {
		t.Fatalf("binary exit: %v\nstderr:\n%s", err, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	out := make([]string, 0, len(series))
	for s := range series {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
