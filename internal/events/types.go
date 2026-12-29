// Package events decodes, filters, redacts, and projects 1Password Events API v3
// audit records into OTLP-ready log envelopes and bounded metric classifications.
package events

import (
	"encoding/json"
	"time"
)

// FullEvent models the complete verified 1Password Events API v3 audit event
// wire structure used when privacy.strip_pii is false.
type FullEvent struct {
	ID            string      `json:"id"`
	CreateTime    string      `json:"create_time"`
	InsertTime    string      `json:"insert_time"`
	Category      string      `json:"category"`
	Action        string      `json:"action"`
	CorrelationID string      `json:"correlation_id,omitempty"`
	Actor         FullActor   `json:"actor"`
	Context       FullContext `json:"context"`
	Targets       []Target    `json:"targets,omitempty"`
	Diff          *FullDiff   `json:"diff,omitempty"`
	Outcome       Outcome     `json:"outcome"`
}

// FullActor holds full actor metadata from the Events API v3 payload.
type FullActor struct {
	Type          string         `json:"type"`
	ID            string         `json:"id"`
	Name          string         `json:"name,omitempty"`
	Email         string         `json:"email,omitempty"`
	LinkedAccount *LinkedAccount `json:"linked_account,omitempty"`
}

// LinkedAccount holds linked-account details observed on oauth-app actors.
type LinkedAccount struct {
	Domain           string `json:"domain,omitempty"`
	ID               string `json:"id,omitempty"`
	Name             string `json:"name,omitempty"`
	State            string `json:"state,omitempty"`
	StateDescription string `json:"state_description,omitempty"`
	Type             string `json:"type,omitempty"`
	TypeDescription  string `json:"type_description,omitempty"`
}

// FullContext holds client, device, location, OS, and session context.
type FullContext struct {
	Origin    string           `json:"origin,omitempty"`
	Account   *ContextAccount  `json:"account,omitempty"`
	Client    *ContextClient   `json:"client,omitempty"`
	Device    *ContextDevice   `json:"device,omitempty"`
	Location  *ContextLocation `json:"location,omitempty"`
	OS        *ContextOS       `json:"os,omitempty"`
	Session   *ContextSession  `json:"session,omitempty"`
	UserAgent string           `json:"user_agent,omitempty"`
}

// ContextAccount identifies the tenant account.
type ContextAccount struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// ContextClient describes the 1Password client application.
type ContextClient struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// ContextDevice describes the originating device.
type ContextDevice struct {
	ID    string `json:"id,omitempty"`
	Model string `json:"model,omitempty"`
	Name  string `json:"name,omitempty"`
}

// ContextLocation holds IP and coarse geolocation details.
type ContextLocation struct {
	IPAddress  string   `json:"ip_address,omitempty"`
	City       string   `json:"city,omitempty"`
	RegionCode string   `json:"region_code,omitempty"`
	Latitude   *float64 `json:"latitude,omitempty"`
	Longitude  *float64 `json:"longitude,omitempty"`
}

// ContextOS describes the client operating system.
type ContextOS struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// ContextSession describes the authenticated client session.
type ContextSession struct {
	ID        string `json:"id,omitempty"`
	LoginTime string `json:"login_time,omitempty"`
}

// Outcome describes whether the audited operation succeeded or failed.
type Outcome struct {
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
}

// FullDiff captures before/after values on mutation events.
type FullDiff struct {
	Type     string          `json:"type,omitempty"`
	OldValue json.RawMessage `json:"old_value,omitempty"`
	NewValue json.RawMessage `json:"new_value,omitempty"`
}

// Target models one entry in the polymorphic targets[] array.
type Target struct {
	Type             string                  `json:"type"`
	ID               string                  `json:"id,omitempty"`
	Vault            *VaultTarget            `json:"vault,omitempty"`
	VaultItem        *VaultItemTarget        `json:"vault_item,omitempty"`
	User             *UserTarget             `json:"user,omitempty"`
	Group            *GroupTarget            `json:"group,omitempty"`
	Device           *DeviceTarget           `json:"device,omitempty"`
	Account          *AccountTarget          `json:"account,omitempty"`
	SignIn           *SignInTarget           `json:"sign_in,omitempty"`
	DelegatedSession *DelegatedSessionTarget `json:"delegated_session,omitempty"`
	OAuthApplication *OAuthAppTarget         `json:"oauth_application,omitempty"`
	APIAccessToken   *APIAccessTokenTarget   `json:"api_access_token,omitempty"`
	Report           *ReportTarget           `json:"report,omitempty"`
	ServiceAccount   *ServiceAccountTarget   `json:"service_account,omitempty"`
}

// VaultTarget holds vault metadata from targets[].vault.
type VaultTarget struct {
	ID              string `json:"id,omitempty"`
	Type            string `json:"type,omitempty"`
	TypeDescription string `json:"type_description,omitempty"`
}

// VaultItemTarget holds item metadata from targets[].vault_item.
type VaultItemTarget struct {
	ID      string `json:"id,omitempty"`
	Version int    `json:"version,omitempty"`
}

// UserTarget holds target user details.
type UserTarget struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// GroupTarget holds target group details.
type GroupTarget struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// DeviceTarget holds target device details.
type DeviceTarget struct {
	ID    string `json:"id,omitempty"`
	Model string `json:"model,omitempty"`
	Name  string `json:"name,omitempty"`
}

// AccountTarget holds target account metadata.
type AccountTarget struct {
	ID               string `json:"id,omitempty"`
	Domain           string `json:"domain,omitempty"`
	Name             string `json:"name,omitempty"`
	State            string `json:"state,omitempty"`
	StateDescription string `json:"state_description,omitempty"`
	Type             string `json:"type,omitempty"`
	TypeDescription  string `json:"type_description,omitempty"`
}

// SignInTarget holds sign-in stage and firewall rule metadata.
type SignInTarget struct {
	Stage             string `json:"stage,omitempty"`
	FirewallRuleType  string `json:"firewall_rule_type,omitempty"`
	FirewallRuleValue string `json:"firewall_rule_value,omitempty"`
}

// DelegatedSessionTarget holds delegated session metadata.
type DelegatedSessionTarget struct {
	NewDeviceID   string `json:"new_device_id,omitempty"`
	RootSessionID string `json:"root_session_id,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
}

// OAuthAppTarget holds target OAuth application metadata.
type OAuthAppTarget struct {
	AccountID string `json:"account_id,omitempty"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
}

// APIAccessTokenTarget holds API access token metadata (token_hash is a SHA-256 digest).
type APIAccessTokenTarget struct {
	SubjectID   string `json:"subject_id,omitempty"`
	SubjectType string `json:"subject_type,omitempty"`
	TokenHash   string `json:"token_hash,omitempty"`
}

// ReportTarget holds report target metadata.
type ReportTarget struct {
	Name string `json:"name,omitempty"`
}

// ServiceAccountTarget holds service account target metadata.
type ServiceAccountTarget struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// strictRawEvent omits all PII and diff value fields at JSON decode time when
// privacy.strip_pii is enabled, so disallowed fields are structurally discarded.
type strictRawEvent struct {
	ID            string         `json:"id"`
	CreateTime    string         `json:"create_time"`
	InsertTime    string         `json:"insert_time"`
	Category      string         `json:"category"`
	Action        string         `json:"action"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Actor         strictActor    `json:"actor"`
	Context       strictContext  `json:"context"`
	Targets       []strictTarget `json:"targets,omitempty"`
	Diff          *strictDiff    `json:"diff,omitempty"`
	Outcome       Outcome        `json:"outcome"`
}

type strictActor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type strictContext struct {
	Origin string         `json:"origin,omitempty"`
	Client *strictNameObj `json:"client,omitempty"`
	OS     *strictNameObj `json:"os,omitempty"`
}

type strictNameObj struct {
	Name string `json:"name,omitempty"`
}

type strictDiff struct {
	Type string `json:"type,omitempty"`
}

type strictTarget struct {
	Type             string              `json:"type"`
	ID               string              `json:"id,omitempty"`
	Vault            *VaultTarget        `json:"vault,omitempty"`
	VaultItem        *VaultItemTarget    `json:"vault_item,omitempty"`
	Group            *strictIDTarget     `json:"group,omitempty"`
	Account          *strictIDTarget     `json:"account,omitempty"`
	SignIn           *strictSignInTarget `json:"sign_in,omitempty"`
	OAuthApplication *strictIDTarget     `json:"oauth_application,omitempty"`
	APIAccessToken   *strictTokenTarget  `json:"api_access_token,omitempty"`
	ServiceAccount   *strictIDTarget     `json:"service_account,omitempty"`
}

type strictSignInTarget struct {
	Stage string `json:"stage,omitempty"`
}

type strictTokenTarget struct {
	SubjectID   string `json:"subject_id,omitempty"`
	SubjectType string `json:"subject_type,omitempty"`
}

type strictIDTarget struct {
	ID string `json:"id,omitempty"`
}

// Attr represents a key-value structured metadata entry on an OTLP LogRecord.
type Attr struct {
	Key   string
	Value string
}

// ItemMeta holds non-secret item overview metadata resolved from a catalog
// file or the 1Password Go SDK.
type ItemMeta struct {
	Title    string
	Category string
	Tags     []string
}

// VaultMeta holds non-secret vault display metadata resolved from a catalog
// file or the 1Password Go SDK.
type VaultMeta struct {
	Name string
}

// Catalog resolves non-secret item and vault metadata by 1Password ID for log
// enrichment only. Metrics never use catalog strings as labels.
type Catalog interface {
	LookupItem(itemID string) (ItemMeta, bool)
	LookupVault(vaultID string) (VaultMeta, bool)
}

// LogRecord is the OTLP-ready audit log envelope produced by Processor.
type LogRecord struct {
	EventID        string
	Timestamp      time.Time
	ObservedTime   time.Time
	EventName      string
	SeverityNumber int32
	SeverityText   string
	Body           string
	Attributes     []Attr

	// Bounded metric classification labels.
	Category        string
	ActionGroup     string
	ActorType       string
	Outcome         string
	VaultAlias      string
	PrincipalAlias  string
	IsAutomationUse bool
	InsertTime      time.Time
	CreateTime      time.Time
	HasCreateTime   bool
	HasInsertTime   bool
}

// Decision records whether a raw upstream event was admitted or excluded.
type Decision struct {
	EventID    string
	InsertTime time.Time
	MetricCat  string
	Admitted   bool
	DropReason string
	Record     *LogRecord
}
