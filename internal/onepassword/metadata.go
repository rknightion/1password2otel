package onepassword

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	sdk "github.com/1password/onepassword-sdk-go"
)

// VaultMetadata holds non-secret vault display metadata returned by the
// 1Password Go SDK overview API.
type VaultMetadata struct {
	ID   string
	Name string
}

// ItemMetadata holds non-secret item overview metadata returned by the
// 1Password Go SDK overview API. Secret field values are never fetched.
type ItemMetadata struct {
	ID       string
	VaultID  string
	Title    string
	Category string
	Tags     []string
}

// MetadataSnapshot holds a consistent snapshot of vault and item overviews.
type MetadataSnapshot struct {
	Vaults map[string]VaultMetadata
	Items  map[string]ItemMetadata
}

type sdkVaultLister interface {
	List(ctx context.Context, params ...sdk.VaultListParams) ([]sdk.VaultOverview, error)
}

type sdkItemLister interface {
	List(ctx context.Context, vaultID string, filters ...sdk.ItemListFilter) ([]sdk.ItemOverview, error)
}

// SDKMetadataClient fetches non-secret vault and item overviews via the
// official 1Password Go SDK using a Service Account token. It only calls
// Vaults.List and Items.List (overviews) and never calls Items.Get or
// Secrets.Resolve.
type SDKMetadataClient struct {
	vaults sdkVaultLister
	items  sdkItemLister
}

// NewSDKMetadataClient initializes a 1Password Go SDK client scoped to the
// provided Service Account token for read-only metadata listing.
func NewSDKMetadataClient(ctx context.Context, serviceAccountToken, version string) (*SDKMetadataClient, error) {
	token := strings.TrimSpace(serviceAccountToken)
	if token == "" {
		return nil, errors.New("onepassword sdk: service account token is required")
	}
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	client, err := sdk.NewClient(
		ctx,
		sdk.WithServiceAccountToken(token),
		sdk.WithIntegrationInfo("1password2otel", v),
	)
	if err != nil {
		return nil, fmt.Errorf("onepassword sdk: init client: %w", err)
	}
	return newSDKMetadataClient(client.Vaults(), client.Items()), nil
}

func newSDKMetadataClient(vaults sdkVaultLister, items sdkItemLister) *SDKMetadataClient {
	return &SDKMetadataClient{vaults: vaults, items: items}
}

// FetchMetadata lists accessible non-Personal vaults and their item overviews.
// When vaultFilter is non-empty, only vaults whose IDs appear in vaultFilter
// are listed. Personal/Employee vaults are always excluded.
func (c *SDKMetadataClient) FetchMetadata(ctx context.Context, vaultFilter []string) (MetadataSnapshot, error) {
	if c == nil || c.vaults == nil || c.items == nil {
		return MetadataSnapshot{}, errors.New("onepassword sdk: metadata client is not initialized")
	}

	var allow map[string]struct{}
	if len(vaultFilter) > 0 {
		allow = make(map[string]struct{}, len(vaultFilter))
		for _, id := range vaultFilter {
			trimmed := strings.TrimSpace(id)
			if trimmed != "" {
				allow[trimmed] = struct{}{}
			}
		}
	}

	vaultOverviews, err := c.vaults.List(ctx)
	if err != nil {
		return MetadataSnapshot{}, fmt.Errorf("onepassword sdk: list vaults: %w", err)
	}

	snap := MetadataSnapshot{
		Vaults: make(map[string]VaultMetadata, len(vaultOverviews)),
		Items:  make(map[string]ItemMetadata),
	}

	for _, v := range vaultOverviews {
		vaultID := strings.TrimSpace(v.ID)
		if vaultID == "" {
			continue
		}
		// Never enrich Personal/Employee vaults even if somehow visible to a token.
		if v.VaultType == sdk.VaultTypePersonal {
			continue
		}
		if allow != nil {
			if _, ok := allow[vaultID]; !ok {
				continue
			}
		}
		if name := strings.TrimSpace(v.Title); name != "" {
			snap.Vaults[vaultID] = VaultMetadata{ID: vaultID, Name: name}
		}

		items, err := c.items.List(ctx, vaultID)
		if err != nil {
			return MetadataSnapshot{}, fmt.Errorf("onepassword sdk: list items in vault %s: %w", vaultID, err)
		}
		for _, it := range items {
			itemID := strings.TrimSpace(it.ID)
			if itemID == "" {
				continue
			}
			snap.Items[itemID] = ItemMetadata{
				ID:       itemID,
				VaultID:  vaultID,
				Title:    strings.TrimSpace(it.Title),
				Category: strings.TrimSpace(string(it.Category)),
				Tags:     normalizeTags(it.Tags),
			}
		}
	}

	return snap, nil
}

func normalizeTags(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}
