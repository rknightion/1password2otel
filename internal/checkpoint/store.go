// Package checkpoint provides single-instance flock-guarded, atomic local
// checkpoint and overlap-deduplication state without storing audit payloads.
package checkpoint

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/rknightion/1password2otel/internal/safefile"
)

const (
	// SchemaVersion is the current checkpoint.json format version.
	SchemaVersion = 1

	lockFileName       = "checkpoint.lock"
	stateFileName      = "checkpoint.json"
	maxStateFileBytes  = 64 << 20 // 64 MiB defensive upper bound
	dedupPruneSlack    = 5 * time.Minute
	defaultMaxDedupCap = 250000
)

var (
	// ErrLocked indicates another 1password2otel process holds checkpoint.lock.
	ErrLocked = errors.New("checkpoint: state directory is already locked by another instance")
	// ErrCorrupt indicates checkpoint.json could not be parsed safely.
	ErrCorrupt = errors.New("checkpoint: state file is corrupt")
	// ErrUnsupportedSchema indicates an incompatible checkpoint schema_version.
	ErrUnsupportedSchema = errors.New("checkpoint: unsupported schema_version")
	// ErrFingerprintMismatch indicates the checkpoint belongs to a different region or OAuth client.
	ErrFingerprintMismatch = errors.New("checkpoint: client_fingerprint mismatch")
)

// State is the persisted checkpoint representation. It contains only watermark
// timestamps and salted event-ID digests; no raw audit payloads are stored.
type State struct {
	SchemaVersion       int                  `json:"schema_version"`
	ClientFingerprint   string               `json:"client_fingerprint"`
	Salt                string               `json:"salt"`
	ScanWatermark       time.Time            `json:"scan_watermark"`
	LastEventInsertTime time.Time            `json:"last_event_insert_time,omitempty"`
	Dedup               map[string]time.Time `json:"dedup,omitempty"`
}

// Fingerprint computes a deterministic, non-reversible binding for a region and
// OAuth client ID so checkpoints are never silently reused across accounts.
func Fingerprint(region, clientID string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(region)) + ":" + strings.TrimSpace(clientID)))
	return hex.EncodeToString(sum[:16])
}

// Store owns the exclusive directory lock and atomic checkpoint file.
type Store struct {
	dir        string
	statePath  string
	lockFile   *os.File
	maxEntries int
	state      State
	saveCount  uint64
}

// Open acquires an exclusive non-blocking flock on dir/checkpoint.lock and loads
// dir/checkpoint.json if present. Corrupt state or fingerprint mismatches fail loudly.
func Open(dir, clientFingerprint string, maxEntries int) (*Store, error) {
	cleaned, err := cleanDirAndFingerprint(dir, clientFingerprint)
	if err != nil {
		return nil, err
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxDedupCap
	}

	if err := os.MkdirAll(cleaned, 0o700); err != nil {
		return nil, fmt.Errorf("checkpoint: create directory %s: %w", cleaned, err)
	}

	lockPath := filepath.Join(cleaned, lockFileName)
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // Operator-configured state directory.
	if err != nil {
		return nil, fmt.Errorf("checkpoint: open lock %s: %w", lockPath, err)
	}
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lf.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, fmt.Errorf("%w: %s", ErrLocked, lockPath)
		}
		return nil, fmt.Errorf("checkpoint: lock %s: %w", lockPath, err)
	}

	store := &Store{
		dir:        cleaned,
		statePath:  filepath.Join(cleaned, stateFileName),
		lockFile:   lf,
		maxEntries: maxEntries,
	}

	if err := store.load(clientFingerprint); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// CheckDir verifies that dir (or its nearest existing ancestor if dir does not
// yet exist) is a writable directory and that any existing checkpoint.json is
// compatible with expectedFingerprint. It never acquires checkpoint.lock and
// leaves no files or directories on disk.
func CheckDir(dir, expectedFingerprint string) error {
	cleaned, err := cleanDirAndFingerprint(dir, expectedFingerprint)
	if err != nil {
		return err
	}

	info, err := os.Stat(cleaned)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("checkpoint: state directory %s is not a directory", cleaned)
		}
		if pErr := probeWritableDir(cleaned); pErr != nil {
			return fmt.Errorf("checkpoint: state directory %s is not writable: %w", cleaned, pErr)
		}
		_, _, lErr := loadState(filepath.Join(cleaned, stateFileName), expectedFingerprint)
		return lErr
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("checkpoint: stat state directory %s: %w", cleaned, err)
	}

	ancestor := filepath.Dir(cleaned)
	for {
		aInfo, aErr := os.Stat(ancestor)
		if aErr == nil {
			if !aInfo.IsDir() {
				return fmt.Errorf("checkpoint: ancestor %s of state directory %s is not a directory", ancestor, cleaned)
			}
			if pErr := probeWritableDir(ancestor); pErr != nil {
				return fmt.Errorf("checkpoint: parent directory %s is not writable to create state directory %s: %w", ancestor, cleaned, pErr)
			}
			return nil
		}
		if !errors.Is(aErr, os.ErrNotExist) {
			return fmt.Errorf("checkpoint: stat ancestor %s of state directory %s: %w", ancestor, cleaned, aErr)
		}
		next := filepath.Dir(ancestor)
		if next == ancestor {
			return fmt.Errorf("checkpoint: no existing ancestor found for state directory %s", cleaned)
		}
		ancestor = next
	}
}

func cleanDirAndFingerprint(dir, clientFingerprint string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if cleaned == "" || cleaned == "." && strings.TrimSpace(dir) == "" {
		return "", errors.New("checkpoint: directory must not be empty")
	}
	if strings.TrimSpace(clientFingerprint) == "" {
		return "", errors.New("checkpoint: client_fingerprint must not be empty")
	}
	return cleaned, nil
}

func probeWritableDir(dir string) error {
	probe, err := os.CreateTemp(dir, ".preflight-*")
	if err != nil {
		return err
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil {
		return fmt.Errorf("close preflight probe %s: %w", probePath, closeErr)
	}
	if removeErr != nil {
		return fmt.Errorf("remove preflight probe %s: %w", probePath, removeErr)
	}
	return nil
}

func loadState(statePath, expectedFingerprint string) (State, bool, error) {
	raw, err := safefile.ReadRegular(statePath, maxStateFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return State{}, false, nil
		}
		return State{}, false, fmt.Errorf("checkpoint: read state %s: %w", statePath, err)
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, false, fmt.Errorf(
			"%w (%s): %w; stop 1password2otel, back up and remove %s so the next poll or '1password2otel backfill --since --before' can rebuild state",
			ErrCorrupt, statePath, err, statePath,
		)
	}
	if st.SchemaVersion != SchemaVersion {
		return State{}, false, fmt.Errorf(
			"%w (%s): got %d, want %d; upgrade or downgrade 1password2otel to match schema_version %d, or stop 1password2otel, back up and remove %s and replay with '1password2otel backfill --since --before'",
			ErrUnsupportedSchema, statePath, st.SchemaVersion, SchemaVersion, st.SchemaVersion, statePath,
		)
	}
	if st.ClientFingerprint != expectedFingerprint {
		return State{}, false, fmt.Errorf(
			"%w (%s): checkpoint has %q, current client has %q; verify onepassword.region and OAuth client_id match this state directory, use a separate state.directory, or stop 1password2otel and back up/remove %s before switching accounts",
			ErrFingerprintMismatch, statePath, st.ClientFingerprint, expectedFingerprint, statePath,
		)
	}
	if strings.TrimSpace(st.Salt) == "" {
		return State{}, false, fmt.Errorf(
			"%w (%s): missing dedup salt; stop 1password2otel, back up and remove %s so the next poll or '1password2otel backfill --since --before' can rebuild state",
			ErrCorrupt, statePath, statePath,
		)
	}
	if st.Dedup == nil {
		st.Dedup = make(map[string]time.Time)
	}
	return st, true, nil
}

func (s *Store) load(expectedFingerprint string) error {
	st, exists, err := loadState(s.statePath, expectedFingerprint)
	if err != nil {
		return err
	}
	if !exists {
		salt, saltErr := randomSaltHex()
		if saltErr != nil {
			return saltErr
		}
		s.state = State{
			SchemaVersion:     SchemaVersion,
			ClientFingerprint: expectedFingerprint,
			Salt:              salt,
			Dedup:             make(map[string]time.Time),
		}
		return nil
	}
	s.state = st
	return nil
}

// ScanWatermark returns the current safe scan cursor.
func (s *Store) ScanWatermark() time.Time {
	return s.state.ScanWatermark
}

// LastEventInsertTime returns the latest observed raw event insert_time.
func (s *Store) LastEventInsertTime() time.Time {
	return s.state.LastEventInsertTime
}

// DedupSize returns the current number of tracked overlap dedup digests.
func (s *Store) DedupSize() int {
	return len(s.state.Dedup)
}

// SaveCount returns the number of successful atomic saves performed by this Store.
func (s *Store) SaveCount() uint64 {
	return s.saveCount
}

// SetScanWatermark monotonically advances scan_watermark.
func (s *Store) SetScanWatermark(ts time.Time) {
	u := ts.UTC()
	if u.After(s.state.ScanWatermark) {
		s.state.ScanWatermark = u
	}
}

// ForceScanWatermark sets scan_watermark unconditionally (used when clamping a
// checkpoint that fell beyond 1Password's 120-day retention window).
func (s *Store) ForceScanWatermark(ts time.Time) {
	s.state.ScanWatermark = ts.UTC()
}

// RecordEventInsertTime monotonically advances last_event_insert_time.
func (s *Store) RecordEventInsertTime(ts time.Time) {
	u := ts.UTC()
	if u.After(s.state.LastEventInsertTime) {
		s.state.LastEventInsertTime = u
	}
}

// Has reports whether eventID has already been processed within the dedup window.
func (s *Store) Has(eventID string) bool {
	if eventID == "" {
		return false
	}
	_, ok := s.state.Dedup[s.digest(eventID)]
	return ok
}

// Record marks eventID as processed with its server insert_time.
func (s *Store) Record(eventID string, insertTime time.Time) {
	if eventID == "" {
		return
	}
	d := s.digest(eventID)
	u := insertTime.UTC()
	if existing, ok := s.state.Dedup[d]; !ok || u.After(existing) {
		s.state.Dedup[d] = u
	}
}

// Prune evicts dedup entries strictly older than scan_watermark - overlap - 5m
// and enforces the hard entry cap by dropping the oldest entries if exceeded.
// It returns the number of entries evicted due to exceeding the hard cap.
func (s *Store) Prune(overlap time.Duration) int {
	if !s.state.ScanWatermark.IsZero() {
		cutoff := s.state.ScanWatermark.Add(-overlap - dedupPruneSlack)
		for k, ts := range s.state.Dedup {
			if ts.Before(cutoff) {
				delete(s.state.Dedup, k)
			}
		}
	}

	overflow := len(s.state.Dedup) - s.maxEntries
	if overflow <= 0 {
		return 0
	}

	type entry struct {
		key string
		ts  time.Time
	}
	items := make([]entry, 0, len(s.state.Dedup))
	for k, ts := range s.state.Dedup {
		items = append(items, entry{key: k, ts: ts})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ts.Equal(items[j].ts) {
			return items[i].key < items[j].key
		}
		return items[i].ts.Before(items[j].ts)
	})
	for i := 0; i < overflow; i++ {
		delete(s.state.Dedup, items[i].key)
	}
	return overflow
}

// Save atomically persists checkpoint.json via temp file + fsync + rename + dir fsync.
func (s *Store) Save() error {
	payload, err := json.Marshal(s.state)
	if err != nil {
		return fmt.Errorf("checkpoint: marshal state: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(s.dir, ".checkpoint-*.tmp")
	if err != nil {
		return fmt.Errorf("checkpoint: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("checkpoint: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("checkpoint: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("checkpoint: fsync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("checkpoint: close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, s.statePath); err != nil {
		return fmt.Errorf("checkpoint: rename state file: %w", err)
	}
	cleanup = false
	s.saveCount++

	// Fsync parent directory so the rename is durable across power loss.
	if dirFD, err := os.Open(s.dir); err == nil {
		_ = dirFD.Sync()
		_ = dirFD.Close()
	}
	return nil
}

// Close releases the exclusive directory lock.
func (s *Store) Close() error {
	if s.lockFile == nil {
		return nil
	}
	_ = unix.Flock(int(s.lockFile.Fd()), unix.LOCK_UN)
	err := s.lockFile.Close()
	s.lockFile = nil
	return err
}

func (s *Store) digest(eventID string) string {
	sum := sha256.Sum256([]byte(s.state.Salt + ":" + eventID))
	return hex.EncodeToString(sum[:16])
}

func randomSaltHex() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("checkpoint: generate dedup salt: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
