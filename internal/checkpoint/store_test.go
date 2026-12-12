package checkpoint

import (
	"errors"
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
