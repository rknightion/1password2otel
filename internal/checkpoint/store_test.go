package checkpoint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreLifecycleLockingAndSaltedDedup(t *testing.T) {
	dir := t.TempDir()
	fp := Fingerprint("eu", "CLIENT_A")

	st, err := Open(dir, fp, 100)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Second concurrent Open in the same directory must fail with ErrLocked.
	if _, err := Open(dir, fp, 100); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open error = %v, want ErrLocked", err)
	}

	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	st.SetScanWatermark(t0)
	st.RecordEventInsertTime(t0.Add(-30 * time.Second))
	st.Record("RAW_EVENT_ID_SECRET_CANARY", t0.Add(-30*time.Second))
	if !st.Has("RAW_EVENT_ID_SECRET_CANARY") {
		t.Fatalf("expected recorded event to be present in dedup")
	}

	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Verify raw event ID does not appear in checkpoint.json on disk.
	rawBytes, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatalf("read checkpoint.json: %v", err)
	}
	if strings.Contains(string(rawBytes), "RAW_EVENT_ID_SECRET_CANARY") {
		t.Fatalf("checkpoint.json leaked raw event ID")
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open with wrong fingerprint must fail loudly.
	if _, err := Open(dir, Fingerprint("eu", "CLIENT_B"), 100); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("mismatched fingerprint error = %v, want ErrFingerprintMismatch", err)
	}

	// Re-open with matching fingerprint preserves watermark and dedup across restarts.
	st2, err := Open(dir, fp, 100)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if !st2.ScanWatermark().Equal(t0) {
		t.Fatalf("ScanWatermark = %s, want %s", st2.ScanWatermark(), t0)
	}
	if !st2.Has("RAW_EVENT_ID_SECRET_CANARY") {
		t.Fatalf("salted dedup entry did not survive reload")
	}
}

func TestStoreWatermarkAnchoredPruneAndCap(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir, Fingerprint("eu", "CLIENT_A"), 3)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	wm := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	st.SetScanWatermark(wm)

	// Old entry beyond overlap (5m) + slack (5m) = 10m should be pruned.
	st.Record("old-evt", wm.Add(-15*time.Minute))
	// Entries inside overlap window must be retained.
	st.Record("keep-1", wm.Add(-4*time.Minute))
	st.Record("keep-2", wm.Add(-3*time.Minute))
	st.Record("keep-3", wm.Add(-2*time.Minute))
	st.Record("keep-4", wm.Add(-1*time.Minute))

	evicted := st.Prune(5 * time.Minute)
	if st.Has("old-evt") {
		t.Fatalf("expected old-evt to be pruned by watermark")
	}
	// Cap is 3, 4 remained after watermark prune -> 1 evicted (oldest keep-1).
	if evicted != 1 {
		t.Fatalf("cap evicted = %d, want 1", evicted)
	}
	if st.Has("keep-1") {
		t.Fatalf("expected oldest entry keep-1 to be evicted by cap")
	}
	if !st.Has("keep-2") || !st.Has("keep-3") || !st.Has("keep-4") {
		t.Fatalf("expected newer entries to remain after cap eviction")
	}
}

func TestStoreRejectsCorruptJSONAndBadSchema(t *testing.T) {
	dir := t.TempDir()
	fp := Fingerprint("eu", "CLIENT_A")

	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fp, 100); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt JSON error = %v, want ErrCorrupt", err)
	}

	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"schema_version":99,"client_fingerprint":"`+fp+`","salt":"abc"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, fp, 100); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("bad schema error = %v, want ErrUnsupportedSchema", err)
	}
}

func TestCheckDirNonLockingAndRecoveryGuidance(t *testing.T) {
	t.Run("passes while lock is held and leaves no extra files", func(t *testing.T) {
		dir := t.TempDir()
		fp := Fingerprint("eu", "CLIENT_LOCKED")

		st, err := Open(dir, fp, 100)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		st.SetScanWatermark(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
		if err := st.Save(); err != nil {
			t.Fatalf("Save: %v", err)
		}

		beforeEntries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckDir(dir, fp); err != nil {
			t.Fatalf("CheckDir while locked: %v", err)
		}
		afterEntries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(beforeEntries) != len(afterEntries) {
			t.Fatalf("CheckDir changed directory entries: before=%d after=%d", len(beforeEntries), len(afterEntries))
		}
		for i := range beforeEntries {
			if beforeEntries[i].Name() != afterEntries[i].Name() {
				t.Fatalf("directory entry %d = %q, want %q", i, afterEntries[i].Name(), beforeEntries[i].Name())
			}
		}
	})

	t.Run("passes on fresh uncreated directory without creating it", func(t *testing.T) {
		parent := t.TempDir()
		nested := filepath.Join(parent, "not-created", "state")
		if err := CheckDir(nested, Fingerprint("eu", "CLIENT_FRESH")); err != nil {
			t.Fatalf("CheckDir on uncreated dir: %v", err)
		}
		if _, err := os.Stat(filepath.Join(parent, "not-created")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("CheckDir created state directory or ancestor: stat err = %v", err)
		}
		entries, err := os.ReadDir(parent)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("CheckDir left files in parent: %v", entries)
		}
	})

	t.Run("fails on unusable directory", func(t *testing.T) {
		parent := t.TempDir()
		filePath := filepath.Join(parent, "not-a-dir")
		if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckDir(filePath, Fingerprint("eu", "CLIENT_A")); err == nil {
			t.Fatal("CheckDir succeeded on regular file")
		}
		if err := CheckDir(filepath.Join(filePath, "child"), Fingerprint("eu", "CLIENT_A")); err == nil {
			t.Fatal("CheckDir succeeded under non-directory path")
		}

		if os.Geteuid() != 0 {
			roDir := filepath.Join(parent, "ro")
			if err := os.Mkdir(roDir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })
			if err := CheckDir(roDir, Fingerprint("eu", "CLIENT_A")); err == nil {
				t.Fatal("CheckDir succeeded on read-only directory")
			}
			if err := CheckDir(filepath.Join(roDir, "nested"), Fingerprint("eu", "CLIENT_A")); err == nil {
				t.Fatal("CheckDir succeeded under read-only ancestor")
			}
		}
	})

	t.Run("checkpoint compatibility errors include recovery guidance", func(t *testing.T) {
		fp := Fingerprint("eu", "CLIENT_A")
		cases := []struct {
			name     string
			content  string
			wantErr  error
			wantHint string
		}{
			{
				name:     "corrupt json",
				content:  "{corrupt",
				wantErr:  ErrCorrupt,
				wantHint: "backfill --since --before",
			},
			{
				name:     "missing salt",
				content:  `{"schema_version":1,"client_fingerprint":"` + fp + `","salt":""}`,
				wantErr:  ErrCorrupt,
				wantHint: "remove",
			},
			{
				name:     "unsupported schema",
				content:  `{"schema_version":99,"client_fingerprint":"` + fp + `","salt":"abc"}`,
				wantErr:  ErrUnsupportedSchema,
				wantHint: "upgrade or downgrade",
			},
			{
				name:     "fingerprint mismatch",
				content:  `{"schema_version":1,"client_fingerprint":"` + Fingerprint("us", "CLIENT_B") + `","salt":"abc"}`,
				wantErr:  ErrFingerprintMismatch,
				wantHint: "onepassword.region",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				statePath := filepath.Join(dir, stateFileName)
				if err := os.WriteFile(statePath, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				err := CheckDir(dir, fp)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CheckDir error = %v, want %v", err, tc.wantErr)
				}
				msg := err.Error()
				if !strings.Contains(msg, statePath) || !strings.Contains(msg, tc.wantHint) {
					t.Fatalf("error message %q missing path %q or hint %q", msg, statePath, tc.wantHint)
				}
			})
		}
	})
}

func TestStoreSavesCompactJSONAndLoadsPrettyJSON(t *testing.T) {
	dir := t.TempDir()
	fp := Fingerprint("eu", "CLIENT_COMPACT")

	st, err := Open(dir, fp, 100)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	wm := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ins := wm.Add(-15 * time.Second)
	st.SetScanWatermark(wm)
	st.RecordEventInsertTime(ins)
	st.Record("EVT_COMPACT_1", ins)

	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if st.SaveCount() != 1 {
		t.Fatalf("SaveCount = %d, want 1", st.SaveCount())
	}

	statePath := filepath.Join(dir, stateFileName)
	rawBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read checkpoint.json: %v", err)
	}
	if !bytes.HasSuffix(rawBytes, []byte("\n")) {
		t.Fatalf("checkpoint.json missing trailing newline")
	}
	if bytes.Contains(bytes.TrimSuffix(rawBytes, []byte("\n")), []byte("\n")) {
		t.Fatalf("expected compact single-line JSON, got multiline:\n%s", rawBytes)
	}

	var parsed State
	if err := json.Unmarshal(rawBytes, &parsed); err != nil {
		t.Fatalf("unmarshal compact checkpoint.json: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-write the exact state using legacy MarshalIndent formatting and verify Open loads it cleanly.
	prettyBytes, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	prettyBytes = append(prettyBytes, '\n')
	if err := os.WriteFile(statePath, prettyBytes, 0o600); err != nil {
		t.Fatalf("write pretty checkpoint.json: %v", err)
	}

	st2, err := Open(dir, fp, 100)
	if err != nil {
		t.Fatalf("Open pretty checkpoint.json: %v", err)
	}
	defer func() { _ = st2.Close() }()

	if !st2.ScanWatermark().Equal(wm) {
		t.Fatalf("ScanWatermark = %s, want %s", st2.ScanWatermark(), wm)
	}
	if !st2.LastEventInsertTime().Equal(ins) {
		t.Fatalf("LastEventInsertTime = %s, want %s", st2.LastEventInsertTime(), ins)
	}
	if !st2.Has("EVT_COMPACT_1") {
		t.Fatalf("expected dedup entry to survive pretty-JSON reload")
	}
}

func BenchmarkStoreSave10k(b *testing.B) {
	dir := b.TempDir()
	st, err := Open(dir, Fingerprint("eu", "BENCH_CLIENT"), 20000)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	t0 := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	st.SetScanWatermark(t0)
	st.RecordEventInsertTime(t0.Add(-30 * time.Second))
	for i := range 10000 {
		st.Record(fmt.Sprintf("EVT_%05d", i), t0.Add(-time.Duration(i)*time.Millisecond))
	}
	if err := st.Save(); err != nil {
		b.Fatalf("warm Save: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := st.Save(); err != nil {
			b.Fatalf("Save: %v", err)
		}
	}
	b.StopTimer()
	info, err := os.Stat(filepath.Join(dir, stateFileName))
	if err != nil {
		b.Fatalf("stat checkpoint.json: %v", err)
	}
	b.ReportMetric(float64(info.Size()), "file_bytes")
}
