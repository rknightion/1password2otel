package onepassword

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"
	"weak"

	sdk "github.com/1password/onepassword-sdk-go"
)

type stubVaultLister struct {
	sdk.VaultsAPI
	vaults []sdk.VaultOverview
	err    error
}

func (s stubVaultLister) List(context.Context, ...sdk.VaultListParams) ([]sdk.VaultOverview, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.vaults, nil
}

type stubItemLister struct {
	sdk.ItemsAPI
	byVault map[string][]sdk.ItemOverview
	errFor  map[string]error
	called  []string
}

func (s *stubItemLister) List(_ context.Context, vaultID string, _ ...sdk.ItemListFilter) ([]sdk.ItemOverview, error) {
	s.called = append(s.called, vaultID)
	if err := s.errFor[vaultID]; err != nil {
		return nil, err
	}
	return s.byVault[vaultID], nil
}

func TestSDKMetadataClientExcludesPersonalVaultsAndHonorsVaultFilter(t *testing.T) {
	vaults := stubVaultLister{
		vaults: []sdk.VaultOverview{
			{ID: "vault-personal", Title: "Private", VaultType: sdk.VaultTypePersonal},
			{ID: "vault-auto", Title: "Automation", VaultType: sdk.VaultTypeUserCreated},
			{ID: "vault-shared", Title: "Shared Ops", VaultType: sdk.VaultTypeUserCreated},
		},
	}
	items := &stubItemLister{
		byVault: map[string][]sdk.ItemOverview{
			"vault-personal": {
				{ID: "item-priv", Title: "Home Bank", Category: sdk.ItemCategoryLogin},
			},
			"vault-auto": {
				{
					ID:       "item-1",
					Title:    "  Synthetic API Credential  ",
					Category: sdk.ItemCategoryAPICredentials,
					VaultID:  "vault-auto",
					Tags:     []string{"prod", "camden", "prod", "  "},
				},
			},
			"vault-shared": {
				{ID: "item-2", Title: "Shared Cert", Category: sdk.ItemCategoryServer, VaultID: "vault-shared"},
			},
		},
	}

	c := newSDKMetadataClient(&sdk.Client{VaultsAPI: vaults, ItemsAPI: items})

	// Explicitly requesting vault-personal MUST still exclude it.
	snap, err := c.FetchMetadata(context.Background(), []string{"vault-personal", "vault-auto"})
	if err != nil {
		t.Fatalf("FetchMetadata: %v", err)
	}
	if _, ok := snap.Vaults["vault-personal"]; ok {
		t.Fatal("personal vault must never be included in metadata snapshot")
	}
	if _, ok := snap.Items["item-priv"]; ok {
		t.Fatal("personal item must never be included in metadata snapshot")
	}
	if _, ok := snap.Vaults["vault-shared"]; ok {
		t.Fatal("unselected vault-shared should be filtered out")
	}
	if !slices.Equal(items.called, []string{"vault-auto"}) {
		t.Fatalf("unexpected listed vaults: got %v, want [vault-auto]", items.called)
	}

	gotVault := snap.Vaults["vault-auto"]
	if gotVault.Name != "Automation" {
		t.Fatalf("vault name = %q, want Automation", gotVault.Name)
	}
	gotItem := snap.Items["item-1"]
	if gotItem.Title != "Synthetic API Credential" {
		t.Fatalf("item title = %q, want Synthetic API Credential", gotItem.Title)
	}
	if gotItem.Category != string(sdk.ItemCategoryAPICredentials) {
		t.Fatalf("item category = %q, want %q", gotItem.Category, sdk.ItemCategoryAPICredentials)
	}
	if !slices.Equal(gotItem.Tags, []string{"camden", "prod"}) {
		t.Fatalf("item tags = %v, want [camden prod]", gotItem.Tags)
	}
}

func TestSDKMetadataClientPropagatesListErrors(t *testing.T) {
	vaults := stubVaultLister{
		vaults: []sdk.VaultOverview{
			{ID: "vault-auto", Title: "Automation", VaultType: sdk.VaultTypeUserCreated},
		},
	}
	items := &stubItemLister{
		errFor: map[string]error{"vault-auto": errors.New("rate limit exceeded")},
	}
	c := newSDKMetadataClient(&sdk.Client{VaultsAPI: vaults, ItemsAPI: items})
	if _, err := c.FetchMetadata(context.Background(), nil); err == nil {
		t.Fatal("expected error from item listing failure")
	}
}

func TestSDKMetadataClientKeepsSessionAcrossRefreshes(t *testing.T) {
	// The SDK releases the session when the parent client becomes unreachable.
	// Its list APIs hold only the inner client, so they cannot keep it alive.
	parent := &sdk.Client{
		VaultsAPI: stubVaultLister{vaults: []sdk.VaultOverview{{ID: "shared", Title: "Shared"}}},
		ItemsAPI:  &stubItemLister{},
	}
	session := weak.Make(parent)
	client := newSDKMetadataClient(parent)
	if _, err := client.FetchMetadata(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	if session.Value() == nil {
		t.Fatal("SDK session became eligible for release between refreshes")
	}
	snapshot, err := client.FetchMetadata(t.Context(), nil)
	if err != nil || snapshot.Vaults["shared"].Name != "Shared" {
		t.Fatalf("second refresh: %+v, %v", snapshot, err)
	}
}
