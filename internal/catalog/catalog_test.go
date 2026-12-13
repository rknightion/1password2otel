package catalog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rknightion/1password2otel/internal/onepassword"
)

func TestParseJSONCanonicalAndOpAndAgentCredFormats(t *testing.T) {
	t.Run("canonical v1 object", func(t *testing.T) {
		raw := `{
			"version": 1,
			"vaults": {"v-1": {"name": "Automation"}},
			"items": {
				"it-1": {"vault_id": "v-1", "title": "API Token", "category": "API_CREDENTIAL", "tags": ["prod", "camden", "prod"]}
			}
		}`
		snap, err := ParseJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseJSON: %v", err)
		}
		if snap.Vaults["v-1"].Name != "Automation" {
			t.Fatalf("vault = %+v", snap.Vaults["v-1"])
		}
		got := snap.Items["it-1"]
		if got.Title != "API Token" || got.Category != "API_CREDENTIAL" || !slices.Equal(got.Tags, []string{"camden", "prod"}) {
			t.Fatalf("item = %+v", got)
		}
	})

	t.Run("op item list json array ignores extra secret fields", func(t *testing.T) {
		raw := `[
			{
				"id": "it-2",
				"title": "Deploy Key",
				"category": "SSH_KEY",
				"tags": ["ci", "ops"],
				"vault": {"id": "v-2", "name": "Agents"},
				"fields": [{"id": "password", "value": "SHOULD_NEVER_BE_DECODED"}]
			}
		]`
		snap, err := ParseJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseJSON: %v", err)
		}
		if snap.Vaults["v-2"].Name != "Agents" {
			t.Fatalf("vault = %+v", snap.Vaults["v-2"])
		}
		got := snap.Items["it-2"]
		if got.Title != "Deploy Key" || got.Category != "SSH_KEY" || got.VaultID != "v-2" {
			t.Fatalf("item = %+v", got)
		}
	})

	t.Run("agent-cred list json array uppercase keys", func(t *testing.T) {
		raw := `[{"ID":"it-3","Title":"Grafana SA token"}]`
		snap, err := ParseJSON([]byte(raw))
		if err != nil {
			t.Fatalf("ParseJSON: %v", err)
		}
		if snap.Items["it-3"].Title != "Grafana SA token" {
			t.Fatalf("item = %+v", snap.Items["it-3"])
		}
	})
}

func TestFileRefresherHotReloadRetainsDeletedAndPreservesCacheOnError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")

	if err := os.WriteFile(path, []byte(`{"version":1,"items":{"it-1":{"title":"First Item","category":"LOGIN"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewStore(true)
	refresher := NewFileRefresher(path, store)
	if err := refresher.Refresh(context.Background()); err != nil {
		t.Fatalf("initial Refresh: %v", err)
	}
	if got, ok := store.LookupItem("it-1"); !ok || got.Title != "First Item" {
		t.Fatalf("LookupItem(it-1) = %+v, %v", got, ok)
	}

	// Update file with a new item and drop it-1; retainDeleted=true must preserve it-1.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`{"version":1,"items":{"it-2":{"title":"Second Item","category":"PASSWORD"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refresher.Refresh(context.Background()); err != nil {
		t.Fatalf("second Refresh: %v", err)
	}
	if got, ok := store.LookupItem("it-1"); !ok || got.Title != "First Item" {
		t.Fatalf("expected retained it-1, got %+v, %v", got, ok)
	}
	if got, ok := store.LookupItem("it-2"); !ok || got.Title != "Second Item" {
		t.Fatalf("expected new it-2, got %+v, %v", got, ok)
	}

	// Corrupt file must error without losing cached entries.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(path, []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refresher.Refresh(context.Background()); err == nil {
		t.Fatal("expected parse error on corrupt catalog file")
	}
	if got, ok := store.LookupItem("it-2"); !ok || got.Title != "Second Item" {
		t.Fatalf("cache should be preserved on error, got %+v, %v", got, ok)
	}
}

type stubSDKFetcher struct {
	snap onepassword.MetadataSnapshot
	err  error
}

func (s stubSDKFetcher) FetchMetadata(context.Context, []string) (onepassword.MetadataSnapshot, error) {
	return s.snap, s.err
}

func TestSDKRefresherUpdatesAndHonorsRetainDeletedFalse(t *testing.T) {
	store := NewStore(false)
	refresher := NewSDKRefresher(stubSDKFetcher{
		snap: onepassword.MetadataSnapshot{
			Vaults: map[string]onepassword.VaultMetadata{"v-1": {ID: "v-1", Name: "Auto"}},
			Items:  map[string]onepassword.ItemMetadata{"it-1": {ID: "it-1", VaultID: "v-1", Title: "Token A", Category: "API_CREDENTIAL"}},
		},
	}, []string{"v-1"}, store)

	if err := refresher.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh 1: %v", err)
	}
	if got, ok := store.LookupItem("it-1"); !ok || got.Title != "Token A" {
		t.Fatalf("LookupItem = %+v, %v", got, ok)
	}

	// Replace with a second snapshot without it-1; retainDeleted=false removes it-1.
	refresher.fetcher = stubSDKFetcher{
		snap: onepassword.MetadataSnapshot{
			Vaults: map[string]onepassword.VaultMetadata{"v-1": {ID: "v-1", Name: "Auto"}},
			Items:  map[string]onepassword.ItemMetadata{"it-2": {ID: "it-2", VaultID: "v-1", Title: "Token B"}},
		},
	}
	if err := refresher.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh 2: %v", err)
	}
	if _, ok := store.LookupItem("it-1"); ok {
		t.Fatal("expected it-1 removed when retainDeleted=false")
	}
	if got, ok := store.LookupItem("it-2"); !ok || got.Title != "Token B" {
		t.Fatalf("LookupItem(it-2) = %+v, %v", got, ok)
	}

	// Error preserves last-good cache.
	refresher.fetcher = stubSDKFetcher{err: errors.New("upstream unavailable")}
	if err := refresher.Refresh(context.Background()); err == nil {
		t.Fatal("expected error from fetcher")
	}
	if got, ok := store.LookupItem("it-2"); !ok || got.Title != "Token B" {
		t.Fatalf("expected cached it-2 preserved on error, got %+v, %v", got, ok)
	}
}

func TestLayeredLookupKeepsSourcesIndependent(t *testing.T) {
	// retainDeleted=false replaces a store's whole map on every refresh, so each
	// source needs its own store or one refresh would wipe the other's entries.
	shared := NewStore(false)
	personal := NewStore(false)
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	shared.Apply(Snapshot{
		Vaults: map[string]VaultMeta{"v-shared": {Name: "Automation"}},
		Items:  map[string]ItemMeta{"i-shared": {Title: "Deploy key"}, "i-both": {Title: "From SDK"}},
	}, now)
	personal.Apply(Snapshot{
		Vaults: map[string]VaultMeta{"v-personal": {Name: "Private"}},
		Items:  map[string]ItemMeta{"i-personal": {Title: "Home router"}, "i-both": {Title: "From file"}},
	}, now)
	// A later shared refresh must not drop personal entries.
	shared.Apply(Snapshot{
		Vaults: map[string]VaultMeta{"v-shared": {Name: "Automation"}},
		Items:  map[string]ItemMeta{"i-shared": {Title: "Deploy key v2"}, "i-both": {Title: "From SDK"}},
	}, now.Add(time.Minute))

	layers := Layered{shared, personal}
	for id, want := range map[string]string{"i-shared": "Deploy key v2", "i-personal": "Home router", "i-both": "From SDK"} {
		got, ok := layers.LookupItem(id)
		if !ok || got.Title != want {
			t.Fatalf("LookupItem(%q) = %q, %v; want %q", id, got.Title, ok, want)
		}
	}
	if v, ok := layers.LookupVault("v-personal"); !ok || v.Name != "Private" {
		t.Fatalf("LookupVault(v-personal) = %q, %v", v.Name, ok)
	}
	if _, ok := layers.LookupItem("missing"); ok {
		t.Fatal("LookupItem(missing) found an entry")
	}
}
