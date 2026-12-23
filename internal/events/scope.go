package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/rknightion/1password2otel/internal/eventcategory"
)

const (
	// DropReasonSelfOAuthNoise identifies the poller's own 15-minute OAuth token exchanges.
	DropReasonSelfOAuthNoise = "self_oauth_noise"
	// DropReasonPersonalVault identifies events touching Personal/Employee vaults (vault.type == "P").
	DropReasonPersonalVault = "personal_vault"
	// DropReasonOutOfScopeVault identifies vault events outside scope.vaults.
	DropReasonOutOfScopeVault = "out_of_scope_vault"
	// DropReasonOutOfScopeActor identifies service-account events outside scope.service_accounts.
	DropReasonOutOfScopeActor = "out_of_scope_actor"
	// DropReasonExcludedCategory identifies control-plane categories not enabled in scope.control_plane_categories.
	DropReasonExcludedCategory = "excluded_category"
	// DropReasonUnclassified identifies unrecognised or untargeted events dropped fail-closed.
	DropReasonUnclassified = "unclassified"
)

// HMACActorID computes a versioned 128-bit truncated keyed HMAC-SHA256 digest
// ("h1:" + 32 lowercase hex chars) for stable cross-event actor correlation.
func HMACActorID(key []byte, actorID string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("actor:"))
	_, _ = mac.Write([]byte(actorID))
	sum := mac.Sum(nil)
	return "h1:" + hex.EncodeToString(sum[:16])
}

// NormalizeActorType maps upstream actor.type wire strings ("user",
// "service-account", "oauth-app", "system") onto a closed metric enum.
func NormalizeActorType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "service-account", "service_account":
		return "service_account"
	case "oauth-app", "oauth_app":
		return "oauth_app"
	case "user":
		return "user"
	case "system":
		return "system"
	default:
		return "other"
	}
}

// NormalizeOutcome maps outcome.result onto a closed enum.
func NormalizeOutcome(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success":
		return "success"
	case "failure":
		return "failure"
	case "timeout":
		return "timeout"
	case "report":
		return "report"
	default:
		return "unknown"
	}
}

// NormalizeActionGroup maps dotted Events API v3 action names onto a closed
// 10-value metric enum.
func NormalizeActionGroup(action string) string {
	a := strings.ToLower(strings.TrimSpace(action))
	switch a {
	case "vault-item.fetch",
		"vault-item.fill",
		"vault-item.concealed-field.copy",
		"vault-item.concealed-field.reveal",
		"vault-item.export",
		"vault-item.share",
		"vault-item.sign-in-with.sign-in",
		"vault-item.agentic-autofill.grant",
		"vault-item.broker",
		"vault-item.share.view":
		return "item_read"

	case "vault-item.create",
		"vault-item.update",
		"vault-item.edit",
		"vault-item.delete",
		"vault-item.restore",
		"vault-item.purge",
		"vault-item.share.create",
		"vault-item.share.delete":
		return "item_write"

	case "vault.access.grant",
		"vault.access.update",
		"vault.access.revoke",
		"policy.vault-default-permissions.update":
		return "vault_access"

	case "vault.create",
		"vault.update",
		"vault.delete",
		"vault.export",
		"vault.purge",
		"vault.rename":
		return "vault_admin"

	case "sign-in.evaluate", "user.lockout":
		return "sign_in"
	}

	switch {
	case strings.HasPrefix(a, "service-account."),
		strings.HasPrefix(a, "credential-broker."),
		strings.HasPrefix(a, "machine-identity."):
		return "service_account"
	case strings.HasPrefix(a, "oauth-app."),
		strings.HasPrefix(a, "oauth-grant."),
		strings.HasPrefix(a, "api-access-token."):
		return "oauth_admin"
	case strings.HasPrefix(a, "policy."),
		strings.HasPrefix(a, "sso-settings."),
		strings.HasPrefix(a, "account."),
		strings.HasPrefix(a, "mfa."),
		strings.HasPrefix(a, "duo-settings."):
		return "policy_admin"
	case strings.HasPrefix(a, "user."),
		strings.HasPrefix(a, "group."),
		strings.HasPrefix(a, "invitation."),
		strings.HasPrefix(a, "device."):
		return "user_group_admin"
	default:
		return "other"
	}
}

type scopeEval struct {
	admitted         bool
	dropReason       string
	primaryVaultID   string
	primaryVaultType string
	primaryVaultDesc string
	vaultAlias       string
	hasPersonalVault bool
	vaultOutOfScope  bool
	principalAlias   string
	actorInAllowlist bool
}

func (p *Processor) evaluateScope(ev *FullEvent, cat string, kind eventcategory.Kind) scopeEval {
	action := strings.ToLower(strings.TrimSpace(ev.Action))
	actorType := strings.ToLower(strings.TrimSpace(ev.Actor.Type))
	actorID := strings.TrimSpace(ev.Actor.ID)

	// Step 1 (applies in both tenant and scoped modes): self-OAuth token exchange noise.
	if p.cfg.IgnoreSelfOAuth && p.clientID != "" &&
		cat == "access-token" &&
		action == "api-access-token.api.create" &&
		actorType == "oauth-app" &&
		actorID == p.clientID {
		return scopeEval{admitted: false, dropReason: DropReasonSelfOAuthNoise}
	}

	principalAlias, actorAllowed := p.cfg.ServiceAccounts[actorID]

	// Collect vault targets across targets[].
	var allVaults []VaultTarget
	hasPersonalVault := false
	for _, t := range ev.Targets {
		if strings.ToLower(strings.TrimSpace(t.Type)) == "vault" {
			vt := VaultTarget{ID: strings.TrimSpace(t.ID)}
			if t.Vault != nil {
				if strings.TrimSpace(t.Vault.ID) != "" {
					vt.ID = strings.TrimSpace(t.Vault.ID)
				}
				vt.Type = strings.TrimSpace(t.Vault.Type)
				vt.TypeDescription = strings.TrimSpace(t.Vault.TypeDescription)
			}
			if strings.EqualFold(vt.Type, "P") {
				hasPersonalVault = true
			}
			allVaults = append(allVaults, vt)
		}
	}

	// Default full-tenant mode admits all events beyond Step 1.
	if p.cfg.Mode == "tenant" {
		res := scopeEval{
			hasPersonalVault: hasPersonalVault,
			admitted:         true,
			principalAlias:   principalAlias,
			actorInAllowlist: actorAllowed,
		}
		if len(allVaults) > 0 {
			// Prefer a configured vault alias if any target vault is aliased.
			res.primaryVaultID = allVaults[0].ID
			res.primaryVaultType = allVaults[0].Type
			res.primaryVaultDesc = allVaults[0].TypeDescription
			for _, v := range allVaults {
				if alias, ok := p.cfg.Vaults[v.ID]; ok {
					res.primaryVaultID = v.ID
					res.primaryVaultType = v.Type
					res.primaryVaultDesc = v.TypeDescription
					res.vaultAlias = alias
					break
				}
			}
		}
		return res
	}

	// Step 2 (scoped mode): Hard-deny any event touching a Personal/Employee vault ("P").
	if hasPersonalVault {
		return scopeEval{admitted: false, dropReason: DropReasonPersonalVault}
	}

	switch kind {
	case eventcategory.Vault: // Step 3: Vault-scoped categories.
		for _, v := range allVaults {
			if alias, ok := p.cfg.Vaults[v.ID]; ok {
				return scopeEval{
					admitted:         true,
					primaryVaultID:   v.ID,
					primaryVaultType: v.Type,
					primaryVaultDesc: v.TypeDescription,
					vaultAlias:       alias,
					principalAlias:   principalAlias,
					actorInAllowlist: actorAllowed,
				}
			}
		}
		if actorAllowed {
			// Step 3b: Allowed service account accessed an unconfigured non-personal vault.
			return scopeEval{
				admitted:         true,
				primaryVaultID:   "out_of_scope",
				vaultAlias:       "out_of_scope",
				vaultOutOfScope:  true,
				principalAlias:   principalAlias,
				actorInAllowlist: true,
			}
		}
		if len(allVaults) > 0 {
			return scopeEval{admitted: false, dropReason: DropReasonOutOfScopeVault}
		}
		return scopeEval{admitted: false, dropReason: DropReasonUnclassified}

	case eventcategory.IdentityLifecycle: // Step 4: Service-account and workload identity categories.
		if p.cfg.IncludeSALifecycle {
			return scopeEval{
				admitted:         true,
				principalAlias:   principalAlias,
				actorInAllowlist: actorAllowed,
			}
		}
		if actorAllowed || p.targetsMatchServiceAccount(ev.Targets) {
			return scopeEval{
				admitted:         true,
				principalAlias:   principalAlias,
				actorInAllowlist: actorAllowed,
			}
		}
		return scopeEval{admitted: false, dropReason: DropReasonOutOfScopeActor}

	case eventcategory.ControlPlane: // Step 5: Explicit control-plane categories.
		if _, enabled := p.controlPlaneSet[cat]; enabled {
			return scopeEval{
				admitted:         true,
				principalAlias:   principalAlias,
				actorInAllowlist: actorAllowed,
			}
		}
		return scopeEval{admitted: false, dropReason: DropReasonExcludedCategory}

	default: // Step 6: Unknown or future category -> fail closed.
		return scopeEval{admitted: false, dropReason: DropReasonUnclassified}
	}
}

func (p *Processor) targetsMatchServiceAccount(targets []Target) bool {
	for _, t := range targets {
		if _, ok := p.cfg.ServiceAccounts[strings.TrimSpace(t.ID)]; ok {
			return true
		}
		if t.ServiceAccount != nil {
			if _, ok := p.cfg.ServiceAccounts[strings.TrimSpace(t.ServiceAccount.ID)]; ok {
				return true
			}
		}
	}
	return false
}
