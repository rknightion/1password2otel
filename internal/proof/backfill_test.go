package proof

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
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

func TestCompiledBinaryBackfillDryRun(t *testing.T) {
	bin := buildBinary(t)
	const slice = time.Minute
	since := time.Date(2026, 12, 12, 18, 0, 0, 0, time.UTC)
	before := since.Add(2 * slice)

	eventsFixture := []struct {
		id      string
		at      time.Time
		vaultID string
		vType   string
	}{
		{"dry-allow-1", since.Add(10 * time.Second), "V_AUTO", "U"},
		{"dry-excl-1", since.Add(20 * time.Second), "V_PERS", "P"},
		{"dry-allow-2", since.Add(slice + 10*time.Second), "V_AUTO", "U"},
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
			results := []json.RawMessage{}
			for _, e := range eventsFixture {
				if e.at.After(start) && e.at.Before(end) {
					ts := e.at.Format(time.RFC3339Nano)
					results = append(results, json.RawMessage(fmt.Sprintf(
						`{"id":%q,"create_time":%q,"insert_time":%q,"category":"vault-item-usage","action":"vault-item.fetch","actor":{"type":"service-account","id":"SA_1"},"targets":[{"type":"vault","id":%q,"vault":{"id":%q,"type":%q}}],"outcome":{"result":"success"}}`,
						e.id, ts, ts, e.vaultID, e.vaultID, e.vType,
					)))
				}
			}
			_ = json.NewEncoder(w).Encode(map[string][]json.RawMessage{"results": results})
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	var otlpHits atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otlpHits.Add(1)
		t.Errorf("unexpected OTLP HTTP request during --dry-run: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer receiver.Close()

	for _, tc := range []struct {
		name           string
		seedCheckpoint bool
	}{
		{"empty state dir", false},
		{"existing checkpoint preserved", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otlpHits.Store(0)
			dir := t.TempDir()
			stateDir := filepath.Join(dir, "state")
			const clientID = "fixture-client"
			checkpointPath := filepath.Join(stateDir, "checkpoint.json")
			lockPath := filepath.Join(stateDir, "checkpoint.lock")

			var origBytes []byte
			var origModTime time.Time
			if tc.seedCheckpoint {
				store, err := checkpoint.Open(stateDir, checkpoint.Fingerprint("eu", clientID), 1000)
				if err != nil {
					t.Fatal(err)
				}
				store.SetScanWatermark(before)
				if saveErr, closeErr := store.Save(), store.Close(); saveErr != nil || closeErr != nil {
					t.Fatalf("seed checkpoint: save: %v; close: %v", saveErr, closeErr)
				}
				if err := os.Remove(lockPath); err != nil {
					t.Fatalf("remove seed lock: %v", err)
				}
				origBytes, err = os.ReadFile(checkpointPath)
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(checkpointPath)
				if err != nil {
					t.Fatal(err)
				}
				origModTime = info.ModTime()
			} else if err := os.MkdirAll(stateDir, 0o700); err != nil {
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
scope:
  mode: scoped
  vaults:
    V_AUTO: automation
state:
  directory: %q
otlp:
  endpoint: %q
  compression: none
`, upstream.URL, slice, stateDir, receiver.URL))

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "backfill", "--config", cfg,
				"--since", since.Format(time.RFC3339Nano),
				"--before", before.Format(time.RFC3339Nano),
				"--dry-run",
			)
			cmd.Env = []string{"HOME=" + dir, "FIXTURE_CLIENT_ID=" + clientID, "FIXTURE_CLIENT_SECRET=fixture-secret"}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("backfill --dry-run: %v\n%s", err, stderr.String())
			}

			if hits := otlpHits.Load(); hits != 0 {
				t.Fatalf("OTLP receiver hit %d times during --dry-run, want 0", hits)
			}

			var summary struct {
				DryRun       bool
				Slices       int
				Fetched      int
				Emitted      int
				WouldEmit    int
				Excluded     int
				Dropped      int
				DecodeErrors int
			}
			if err := json.Unmarshal(out, &summary); err != nil {
				t.Fatalf("decode dry-run summary: %v\nout=%s", err, out)
			}
			if !summary.DryRun || summary.Slices != 2 || summary.Fetched != 3 || summary.Emitted != 0 || summary.WouldEmit != 2 || summary.Excluded != 1 || summary.Dropped != 0 || summary.DecodeErrors != 0 {
				t.Fatalf("dry-run summary = %+v, want DryRun=true Slices=2 Fetched=3 Emitted=0 WouldEmit=2 Excluded=1 Dropped=0 DecodeErrors=0", summary)
			}

			if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("checkpoint.lock state = %v, want not exist", err)
			}
			if tc.seedCheckpoint {
				curBytes, err := os.ReadFile(checkpointPath)
				if err != nil {
					t.Fatalf("read checkpoint.json: %v", err)
				}
				if !bytes.Equal(curBytes, origBytes) {
					t.Errorf("checkpoint.json bytes mutated during --dry-run")
				}
				info, err := os.Stat(checkpointPath)
				if err != nil {
					t.Fatalf("stat checkpoint.json: %v", err)
				}
				if !info.ModTime().Equal(origModTime) {
					t.Errorf("checkpoint.json mtime changed: %s -> %s", origModTime, info.ModTime())
				}
			} else if _, err := os.Stat(checkpointPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("checkpoint.json state = %v, want not exist", err)
			}
		})
	}
}
