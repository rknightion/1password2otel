// Package catalog maintains a thread-safe, in-memory map of non-secret
// 1Password vault and item metadata (titles, categories, tags) backed by
// either a hot-reloaded read-only JSON catalog file or the 1Password Go SDK.
package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rknightion/1password2otel/internal/onepassword"
	"github.com/rknightion/1password2otel/internal/safefile"
)

// MaxCatalogBytes caps the size of a catalog JSON file read via safefile.
const MaxCatalogBytes = 16 * 1024 * 1024

// VaultMeta holds non-secret vault display metadata for log enrichment.
type VaultMeta struct {
	Name string `json:"name"`
}

// ItemMeta holds non-secret item overview metadata for log enrichment.
type ItemMeta struct {
	VaultID  string   `json:"vault_id,omitempty"`
	Title    string   `json:"title"`
	Category string   `json:"category,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// Snapshot is an immutable point-in-time set of vault and item metadata.
type Snapshot struct {
	Vaults map[string]VaultMeta
	Items  map[string]ItemMeta
}

// Stats summarizes the current in-memory catalog state.
type Stats struct {
	VaultCount  int
	ItemCount   int
	LastRefresh time.Time
	LastError   string
}

// Store provides concurrent read access and atomic updates for vault and item
// metadata lookups during audit event enrichment.
type Store struct {
	mu            sync.RWMutex
	retainDeleted bool
	vaults        map[string]VaultMeta
	items         map[string]ItemMeta
	lastRefresh   time.Time
	lastErr       string
}

// NewStore creates an empty metadata Store. When retainDeleted is true,
// subsequent refreshes merge new/updated entries without removing previously
// known IDs so deleted or rotated items remain human-readable in audit logs.
func NewStore(retainDeleted bool) *Store {
	return &Store{
		retainDeleted: retainDeleted,
		vaults:        make(map[string]VaultMeta),
		items:         make(map[string]ItemMeta),
	}
}

// LookupItem returns non-secret item metadata by 1Password item ID.
func (s *Store) LookupItem(itemID string) (ItemMeta, bool) {
	if s == nil || itemID == "" {
		return ItemMeta{}, false
	}
	s.mu.RLock()
	meta, ok := s.items[itemID]
	s.mu.RUnlock()
	if !ok {
		return ItemMeta{}, false
	}
	if len(meta.Tags) > 0 {
		cp := make([]string, len(meta.Tags))
		copy(cp, meta.Tags)
		meta.Tags = cp
	}
	return meta, true
}

// LookupVault returns non-secret vault metadata by 1Password vault ID.
func (s *Store) LookupVault(vaultID string) (VaultMeta, bool) {
	if s == nil || vaultID == "" {
		return VaultMeta{}, false
	}
	s.mu.RLock()
	meta, ok := s.vaults[vaultID]
	s.mu.RUnlock()
	return meta, ok
}

// Layered looks up metadata across several independently refreshed stores,
// returning the first match. Each source keeps its own Store so one source's
// refresh never removes another source's entries.
type Layered []*Store

// LookupItem returns the first matching item across layers.
func (l Layered) LookupItem(itemID string) (ItemMeta, bool) {
	for _, s := range l {
		if meta, ok := s.LookupItem(itemID); ok {
			return meta, true
		}
	}
	return ItemMeta{}, false
}

// LookupVault returns the first matching vault across layers.
func (l Layered) LookupVault(vaultID string) (VaultMeta, bool) {
	for _, s := range l {
		if meta, ok := s.LookupVault(vaultID); ok {
			return meta, true
		}
	}
	return VaultMeta{}, false
}

// Apply atomically updates the store with snap, preserving prior entries when
// retainDeleted is enabled.
func (s *Store) Apply(snap Snapshot, refreshedAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.retainDeleted {
		nextVaults := make(map[string]VaultMeta, len(snap.Vaults))
		for id, v := range snap.Vaults {
			nextVaults[id] = v
		}
		nextItems := make(map[string]ItemMeta, len(snap.Items))
		for id, it := range snap.Items {
			nextItems[id] = it
		}
		s.vaults = nextVaults
		s.items = nextItems
	} else {
		for id, v := range snap.Vaults {
			if v.Name != "" {
				s.vaults[id] = v
			}
		}
		for id, it := range snap.Items {
			if it.Title != "" || it.Category != "" || len(it.Tags) > 0 {
				s.items[id] = it
			}
		}
	}
	s.lastRefresh = refreshedAt.UTC()
	s.lastErr = ""
}

// RecordError records the latest refresh failure while preserving existing
// cached entries (stale-while-revalidate).
func (s *Store) RecordError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.lastErr = err.Error()
	s.mu.Unlock()
}

// Stats returns a snapshot of store entry counts and refresh status.
func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Stats{
		VaultCount:  len(s.vaults),
		ItemCount:   len(s.items),
		LastRefresh: s.lastRefresh,
		LastError:   s.lastErr,
	}
}

type canonicalFile struct {
	Version int                  `json:"version"`
	Vaults  map[string]VaultMeta `json:"vaults"`
	Items   map[string]ItemMeta  `json:"items"`
}

// listArrayEntry structurally decodes ONLY non-secret overview fields from
// `op item list --format json` or `agent-cred list` array exports.
type listArrayEntry struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Category string   `json:"category"`
	Tags     []string `json:"tags"`
	Vault    *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
}

// ParseJSON decodes either the canonical object catalog format
// (`{"version":1,"vaults":{...},"items":{...}}`) or a JSON array emitted by
// `op item list --format json` or `agent-cred list`. Secret field arrays are
// structurally ignored.
func ParseJSON(raw []byte) (Snapshot, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Snapshot{}, errors.New("catalog: empty JSON file")
	}

	snap := Snapshot{
		Vaults: make(map[string]VaultMeta),
		Items:  make(map[string]ItemMeta),
	}

	switch trimmed[0] {
	case '{':
		var doc canonicalFile
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return Snapshot{}, fmt.Errorf("catalog: decode object format: %w", err)
		}
		if doc.Version != 0 && doc.Version != 1 {
			return Snapshot{}, fmt.Errorf("catalog: unsupported version %d (supported: 1)", doc.Version)
		}
		for id, v := range doc.Vaults {
			cleanID := strings.TrimSpace(id)
			cleanName := strings.TrimSpace(v.Name)
			if cleanID != "" && cleanName != "" {
				snap.Vaults[cleanID] = VaultMeta{Name: cleanName}
			}
		}
		for id, it := range doc.Items {
			cleanID := strings.TrimSpace(id)
			if cleanID == "" {
				continue
			}
			norm := normalizeItemMeta(it)
			if norm.Title == "" && norm.Category == "" && len(norm.Tags) == 0 {
				continue
			}
			snap.Items[cleanID] = norm
		}
		return snap, nil

	case '[':
		var entries []listArrayEntry
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return Snapshot{}, fmt.Errorf("catalog: decode array format: %w", err)
		}
		for _, e := range entries {
			cleanID := strings.TrimSpace(e.ID)
			if cleanID == "" {
				continue
			}
			var vaultID string
			if e.Vault != nil {
				vaultID = strings.TrimSpace(e.Vault.ID)
				vaultName := strings.TrimSpace(e.Vault.Name)
				if vaultID != "" && vaultName != "" {
					snap.Vaults[vaultID] = VaultMeta{Name: vaultName}
				}
			}
			norm := normalizeItemMeta(ItemMeta{
				VaultID:  vaultID,
				Title:    e.Title,
				Category: e.Category,
				Tags:     e.Tags,
			})
			if norm.Title == "" && norm.Category == "" && len(norm.Tags) == 0 {
				continue
			}
			snap.Items[cleanID] = norm
		}
		return snap, nil

	default:
		return Snapshot{}, errors.New("catalog: expected JSON object or array")
	}
}

func normalizeItemMeta(in ItemMeta) ItemMeta {
	out := ItemMeta{
		VaultID:  strings.TrimSpace(in.VaultID),
		Title:    strings.TrimSpace(in.Title),
		Category: strings.TrimSpace(in.Category),
	}
	if len(in.Tags) > 0 {
		seen := make(map[string]struct{}, len(in.Tags))
		tags := make([]string, 0, len(in.Tags))
		for _, t := range in.Tags {
			clean := strings.TrimSpace(t)
			if clean == "" {
				continue
			}
			if _, ok := seen[clean]; ok {
				continue
			}
			seen[clean] = struct{}{}
			tags = append(tags, clean)
		}
		slices.Sort(tags)
		if len(tags) > 0 {
			out.Tags = tags
		}
	}
	return out
}

// FileRefresher reloads a read-only catalog JSON file via safefile whenever its
// modification time or size changes.
type FileRefresher struct {
	path  string
	store *Store

	mu          sync.Mutex
	haveStat    bool
	lastModTime time.Time
	lastSize    int64
}

// NewFileRefresher creates a FileRefresher bound to path and store.
func NewFileRefresher(path string, store *Store) *FileRefresher {
	return &FileRefresher{path: path, store: store}
}

// Refresh checks the catalog file stat and reloads it if changed.
func (r *FileRefresher) Refresh(_ context.Context) error {
	info, err := os.Stat(r.path)
	if err != nil {
		r.store.RecordError(err)
		return fmt.Errorf("catalog: stat %s: %w", r.path, err)
	}
	r.mu.Lock()
	unchanged := r.haveStat && info.ModTime().Equal(r.lastModTime) && info.Size() == r.lastSize
	r.mu.Unlock()
	if unchanged {
		return nil
	}

	raw, err := safefile.ReadRegular(r.path, MaxCatalogBytes)
	if err != nil {
		r.store.RecordError(err)
		return fmt.Errorf("catalog: read %s: %w", r.path, err)
	}
	snap, err := ParseJSON(raw)
	if err != nil {
		r.store.RecordError(err)
		return err
	}

	r.store.Apply(snap, time.Now().UTC())
	r.mu.Lock()
	r.haveStat = true
	r.lastModTime = info.ModTime()
	r.lastSize = info.Size()
	r.mu.Unlock()
	return nil
}

// SDKFetcher is the narrow interface satisfied by onepassword.SDKMetadataClient.
type SDKFetcher interface {
	FetchMetadata(ctx context.Context, vaultFilter []string) (onepassword.MetadataSnapshot, error)
}

// SDKRefresher periodically refreshes Store from the 1Password Go SDK overview API.
type SDKRefresher struct {
	fetcher     SDKFetcher
	vaultFilter []string
	store       *Store
}

// NewSDKRefresher creates an SDKRefresher bound to fetcher, vaultFilter, and store.
func NewSDKRefresher(fetcher SDKFetcher, vaultFilter []string, store *Store) *SDKRefresher {
	vf := make([]string, len(vaultFilter))
	copy(vf, vaultFilter)
	return &SDKRefresher{fetcher: fetcher, vaultFilter: vf, store: store}
}

// Refresh fetches non-secret vault and item overviews via the SDK and updates Store.
func (r *SDKRefresher) Refresh(ctx context.Context) error {
	sdkSnap, err := r.fetcher.FetchMetadata(ctx, r.vaultFilter)
	if err != nil {
		r.store.RecordError(err)
		return err
	}
	snap := Snapshot{
		Vaults: make(map[string]VaultMeta, len(sdkSnap.Vaults)),
		Items:  make(map[string]ItemMeta, len(sdkSnap.Items)),
	}
	for id, v := range sdkSnap.Vaults {
		snap.Vaults[id] = VaultMeta{Name: v.Name}
	}
	for id, it := range sdkSnap.Items {
		snap.Items[id] = ItemMeta{
			VaultID:  it.VaultID,
			Title:    it.Title,
			Category: it.Category,
			Tags:     it.Tags,
		}
	}
	r.store.Apply(snap, time.Now().UTC())
	return nil
}

// StartPeriodicRefresh runs an initial best-effort refresh synchronously and
// then refreshes on interval in a background goroutine until ctx is cancelled.
// Refresh failures are logged and never abort the main audit poller.
func StartPeriodicRefresh(
	ctx context.Context,
	interval time.Duration,
	refresh func(context.Context) error,
	store *Store,
	mode string,
	logger *slog.Logger,
) {
	if logger == nil {
		logger = slog.Default()
	}
	runOnce := func() {
		rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := refresh(rCtx); err != nil {
			logger.Warn("metadata catalog refresh failed; keeping cached entries", "mode", mode, "error", err.Error())
			return
		}
		st := store.Stats()
		logger.Info("metadata catalog refreshed", "mode", mode, "vaults", st.VaultCount, "items", st.ItemCount)
	}

	runOnce()

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
}
