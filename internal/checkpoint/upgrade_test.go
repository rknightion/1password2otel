package checkpoint

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenReadsStateWrittenByPreviousRelease holds the checkpoint.json layout of
// release 0.2.0 as a literal, so that an upgrade keeps its place in the feed.
func TestOpenReadsStateWrittenByPreviousRelease(t *testing.T) {
	dir := t.TempDir()
	fp := Fingerprint("eu", "SYNTHETIC_CLIENT")
	salt := "00112233445566778899aabbccddeeff"
	old := `{"schema_version":1,"client_fingerprint":"` + fp + `","salt":"` + salt + `",` +
		`"scan_watermark":"2026-01-02T03:04:05Z","last_event_insert_time":"2026-01-02T03:00:00Z","dedup":{}}`
	if err := os.WriteFile(filepath.Join(dir, "checkpoint.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, fp, 10)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !s.ScanWatermark().Equal(want) {
		t.Errorf("ScanWatermark = %v, want %v", s.ScanWatermark(), want)
	}
	if want := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC); !s.LastEventInsertTime().Equal(want) {
		t.Errorf("LastEventInsertTime = %v, want %v", s.LastEventInsertTime(), want)
	}
}
