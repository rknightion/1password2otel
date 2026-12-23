package proof

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/rknightion/1password2otel/internal/checkpoint"
)

func TestCompiledBinaryBackfillBoundaries(t *testing.T) {
	bin := buildBinary(t)
	const slice = time.Minute
	since := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		duration time.Duration
	}{
		{"exact final slice", 2 * slice},
		{"short final slice", 3 * slice / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := since.Add(tc.duration)
			fixture := []struct {
				id string
				at time.Time
			}{
				{"before-since", since.Add(-time.Nanosecond)},
				{"at-since", since},
				{"at-join", since.Add(slice)},
				{"just-before", before.Add(-time.Nanosecond)},
				{"at-before", before},
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/oauth/token":
					_, _ = io.WriteString(w, `{"access_token":"fixture-token","token_type":"Bearer","expires_in":900,"scope":"audit-events.view"}`)
				case "/v3/accounts/-/audit-events":
					q := r.URL.Query()
					start, startErr := time.Parse(time.RFC3339Nano, q.Get("start_time"))
					end, endErr := time.Parse(time.RFC3339Nano, q.Get("end_time"))
					if startErr != nil || endErr != nil {
						http.Error(w, "expected a bounded window", http.StatusBadRequest)
						return
					}
					// The Events API excludes both wire bounds and filters on insert_time.
					results := []json.RawMessage{}
					for _, e := range fixture {
						if e.at.After(start) && e.at.Before(end) {
							ts := e.at.Format(time.RFC3339Nano)
							results = append(results, json.RawMessage(fmt.Sprintf(`{"id":%q,"create_time":%q,"insert_time":%q,"category":"vault-item-usage","action":"vault-item.fetch"}`, e.id, ts, ts)))
						}
					}
					_ = json.NewEncoder(w).Encode(map[string][]json.RawMessage{"results": results})
				default:
					http.NotFound(w, r)
				}
			}))
			defer upstream.Close()

			var mu sync.Mutex
			var delivered []string
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/logs" {
					http.NotFound(w, r)
					return
				}
				var req collectorlogspb.ExportLogsServiceRequest
				body, err := io.ReadAll(r.Body)
				if err != nil || proto.Unmarshal(body, &req) != nil {
					t.Error("invalid OTLP logs request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				for _, resource := range req.ResourceLogs {
					for _, scope := range resource.ScopeLogs {
						for _, record := range scope.LogRecords {
							for _, attr := range record.Attributes {
								if attr.Key == "onepassword.event.id" {
									delivered = append(delivered, attr.Value.GetStringValue())
								}
							}
						}
					}
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer receiver.Close()

			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")
			const clientID = "fixture-client"
			store, err := checkpoint.Open(stateDir, checkpoint.Fingerprint("eu", clientID), 1000)
			if err != nil {
				t.Fatal(err)
			}
			store.SetScanWatermark(before)
			store.Record("at-since", since)
			saveErr, closeErr := store.Save(), store.Close()
			if saveErr != nil || closeErr != nil {
				t.Fatalf("seed checkpoint: save: %v; close: %v", saveErr, closeErr)
			}
			checkpointPath := filepath.Join(stateDir, "checkpoint.json")
			original, err := os.ReadFile(checkpointPath)
			if err != nil {
				t.Fatal(err)
			}

			cfg := filepath.Join(dir, "config.yaml")
			writeFile(t, cfg, fmt.Appendf(nil, `
onepassword:
  region: eu
  base_url: %q
  oauth:
    client_id_env: FIXTURE_CLIENT_ID
    client_secret_env: FIXTURE_CLIENT_SECRET
polling:
  catchup_slice_duration: %s
state:
  directory: %q
otlp:
  endpoint: %q
  compression: none
`, upstream.URL, slice, stateDir, receiver.URL))

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "backfill", "--config", cfg,
				"--since", since.Format(time.RFC3339Nano), "--before", before.Format(time.RFC3339Nano))
			cmd.Env = []string{"HOME=" + dir, "FIXTURE_CLIENT_ID=" + clientID, "FIXTURE_CLIENT_SECRET=fixture-secret"}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("backfill: %v\n%s", err, stderr.String())
			}

			mu.Lock()
			got := slices.Clone(delivered)
			mu.Unlock()
			slices.Sort(got)
			if want := []string{"at-join", "at-since", "just-before"}; !slices.Equal(got, want) {
				t.Errorf("backfill delivered %v, want %v", got, want)
			}
			var summary struct{ Slices, Fetched, Emitted int }
			if err := json.Unmarshal(out, &summary); err != nil {
				t.Fatalf("decode backfill summary: %v", err)
			}
			if summary.Slices != 2 || summary.Fetched != 3 || summary.Emitted != 3 {
				t.Errorf("backfill summary = %+v, want two slices and three fetched and emitted events", summary)
			}
			if current, err := os.ReadFile(checkpointPath); err != nil || !bytes.Equal(current, original) {
				t.Errorf("backfill did not preserve checkpoint bytes: read error %v", err)
			}
		})
	}
}
