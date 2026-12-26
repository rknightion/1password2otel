package onepassword

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RedactedSchemaSummary captures structural JSON key paths, observed value
// types, and documented low-cardinality enum values from Events API v3
// responses. No identifiers, names, emails, IPs, locations, user agents,
// tokens, or diff values are ever retained. An observed field key, target
// type, or enum value is reported verbatim only when it appears in the
// documented vocabulary for its path; any other value or key is reported as
// "<unrecognised>".
type RedactedSchemaSummary struct {
	EventCount       int                 `json:"event_count"`
	InsertTimeOrder  string              `json:"insert_time_order"`
	FieldTypes       map[string][]string `json:"field_types"`
	FieldPresence    map[string]int      `json:"field_presence"`
	ObservedEnums    map[string][]string `json:"observed_enums"`
	TargetNestedKeys map[string][]string `json:"target_nested_keys"`
}

const unrecognisedValue = "<unrecognised>"

func stringSet(values ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		set[v] = struct{}{}
	}
	return set
}

// Documented Events API v3 vocabularies derived from the pinned OpenAPI 3.1.0
// specification (events-api-v3_2026-12-01.yaml), docs/sources.md, and the
// pinned 1Password Events API v3 reference pages (audit-events,
// data-availability, get-started, and migrate-from-v2).

var knownCategories = stringSet(
	"access-token",
	"account",
	"billing",
	"credential-broker",
	"custom-email-template",
	"developer-watchtower",
	"device",
	"file",
	"group",
	"integration",
	"invitation",
	"item-share-settings",
	"machine-identity",
	"managed-account",
	"managed-credential",
	"mfa",
	"msp-integration",
	"oauth-app",
	"oauth-grant",
	"oidc-issuer",
	"policy",
	"policy-template",
	"receiver",
	"recovery-key",
	"report",
	"service-account",
	"settings",
	"sign-in",
	"sso-settings",
	"user",
	"vault",
	"vault-item",
	"vault-item-template",
	"vault-item-usage",
)

var knownActions = stringSet(
	"account.create",
	"account.delete",
	"account.domain.update",
	"account.firewall-rules.update",
	"account.free-family-account.link",
	"account.free-family-account.unlink",
	"account.mfa.disable",
	"account.name.update",
	"account.promotions.add",
	"account.update",
	"account.verified-domain.create",
	"account.verified-domain.delete",
	"account.verified-domain.update",
	"api-access-token.api.create",
	"api-access-token.api.revoke",
	"billing.invoice.view",
	"billing.promotions.delete",
	"billing.update",
	"credential-broker.access-request.complete",
	"credential-broker.access-request.create",
	"credential-broker.configuration.create",
	"credential-broker.configuration.delete",
	"credential-broker.grant.create",
	"credential-broker.grant.delete",
	"credential.probe",
	"custom-email-template.update",
	"custom-policy.create",
	"custom-policy.delete",
	"custom-policy.group.add",
	"custom-policy.group.remove",
	"custom-policy.policy.update",
	"custom-policy.rename",
	"device.create",
	"device.delete",
	"device.inactive.delete",
	"device.reauth",
	"device.update",
	"duo-settings.duo.disable",
	"duo-settings.duo.enable",
	"duo-settings.duo.update",
	"email-change.begin",
	"email-change.complete",
	"email-change.create",
	"federated-session.launch",
	"file.create",
	"group.access.grant",
	"group.access.revoke",
	"group.access.update",
	"group.create",
	"group.delete",
	"group.keyset.update",
	"group.managed-account-permissions.update",
	"group.purge",
	"group.update",
	"invitation.create",
	"invitation.update",
	"item-share-settings.update",
	"machine-identity.delegation.create",
	"machine-identity.delegation.expire",
	"machine-identity.delegation.revoke",
	"machine-identity.workload-identity-provider.create",
	"machine-identity.workload-identity-provider.delete",
	"machine-identity.workload-identity-provider.update",
	"machine-identity.workload.create",
	"machine-identity.workload.delete",
	"machine-identity.workload.update",
	"managed-account.create",
	"managed-account.managed-account-permissions.update",
	"managed-account.permission.delete",
	"managed-account.permission.update",
	"managed-account.unlink",
	"managed-account.update",
	"managed-credential-accessor.create",
	"managed-credential-accessor.delete",
	"managed-credential-accessor.update",
	"managed-credential-policy.create",
	"managed-credential-policy.delete",
	"managed-credential-policy.disable",
	"managed-credential-policy.enforce",
	"managed-credential-policy.unenforce",
	"managed-credential-policy.update",
	"managed-credential-signed-key.create",
	"managed-credential.archive",
	"managed-credential.concealed-field.copy",
	"managed-credential.concealed-field.reveal",
	"managed-credential.create",
	"managed-credential.edit",
	"managed-credential.export",
	"managed-credential.fill",
	"managed-credential.share",
	"managed-credential.update",
	"migrating-user.complete",
	"migrating-user.create",
	"migrating-user.decline",
	"msp-integration.create",
	"msp-integration.credentials.update",
	"msp-integration.customer.link",
	"msp-integration.customer.unlink",
	"msp-integration.delete",
	"msp-link-request.accept",
	"msp-link-request.cancel",
	"msp-link-request.create",
	"msp-link-request.decline",
	"msp-link-request.finalize",
	"oauth-app.create",
	"oauth-app.delete",
	"oauth-app.oauth-client-credentials.update",
	"oauth-app.update",
	"oauth-grant.create",
	"oauth-grant.revoke",
	"oidc-issuer.create",
	"oidc-issuer.delete",
	"oidc-issuer.update",
	"policy-template.child-account.apply",
	"policy-template.child-account.remove",
	"policy-template.create",
	"policy-template.delete",
	"policy-template.override.allow",
	"policy-template.override.disallow",
	"policy-template.policy.add",
	"policy-template.policy.remove",
	"policy-template.rename",
	"policy.update",
	"policy.vault-default-permissions.update",
	"provisioning-invites-secret.access.grant",
	"provisioning-invites-secret.access.revoke",
	"receiver.generation.update",
	"recovery-key.create",
	"recovery-key.delete",
	"report.export",
	"report.view",
	"service-account.create",
	"service-account.delete",
	"service-account.hosted-provisioning.delete",
	"service-account.hosted-provisioning.disable",
	"service-account.hosted-provisioning.enable",
	"service-account.token.create",
	"service-account.token.delete",
	"service-account.token.rename",
	"service-account.token.update",
	"service-account.update",
	"settings.email-notification-settings.add",
	"settings.email-notification-settings.remove",
	"settings.email-notification-settings.reset",
	"sign-in.evaluate",
	"signin-token.access",
	"slack-app.create",
	"slack-app.delete",
	"slack-app.update",
	"sso-settings.disable",
	"sso-settings.enable",
	"sso-settings.group.add",
	"sso-settings.group.delete",
	"sso-settings.update",
	"stripe-card.create",
	"stripe-card.delete",
	"stripe-card.update",
	"stripe-payment-method.create",
	"stripe-payment-method.delete",
	"stripe-subscription.cancel",
	"stripe-subscription.create",
	"stripe-subscription.update",
	"user.activate",
	"user.delegated-session.create",
	"user.delete",
	"user.eject",
	"user.join",
	"user.keyset.update",
	"user.lockout",
	"user.managed-account-permissions.update",
	"user.mfa.create",
	"user.mfa.disable",
	"user.mfa.update",
	"user.migration.cancel",
	"user.migration.complete",
	"user.migration.start",
	"user.passkey.create",
	"user.passkey.delete",
	"user.password.update",
	"user.provision",
	"user.provision-started-email.send",
	"user.reactivate",
	"user.recovery.begin",
	"user.recovery.cancel",
	"user.recovery.complete",
	"user.secret-key.update",
	"user.sso.setup",
	"user.suspend",
	"user.trusted-device.enroll",
	"user.update",
	"user.upgrade",
	"user.verify",
	"vault-item-template.create",
	"vault-item-template.delete",
	"vault-item-template.update",
	"vault-item.agentic-autofill.grant",
	"vault-item.broker",
	"vault-item.concealed-field.copy",
	"vault-item.concealed-field.reveal",
	"vault-item.create",
	"vault-item.delete",
	"vault-item.edit",
	"vault-item.export",
	"vault-item.fetch",
	"vault-item.fill",
	"vault-item.purge",
	"vault-item.restore",
	"vault-item.share",
	"vault-item.share.create",
	"vault-item.share.delete",
	"vault-item.share.view",
	"vault-item.sign-in-with.sign-in",
	"vault-item.update",
	"vault.access.grant",
	"vault.access.revoke",
	"vault.access.update",
	"vault.copy-to-managed-account",
	"vault.create",
	"vault.delete",
	"vault.export",
	"vault.purge",
	"vault.update",
)

var knownActorTypes = stringSet(
	"oauth-app",
	"service-account",
	"system",
	"user",
)

var knownOrigins = stringSet(
	"1Password CLI",
	"API Token Service",
	"Admin Console",
	"password_manager",
)

var knownDiffTypes = stringSet(
	"account-change",
	"user-vault-access-change",
)

var knownOutcomeResults = stringSet(
	"failure",
	"report",
	"success",
	"timeout",
)

var knownOutcomeReasons = stringSet(
	"challenge-expired",
	"client-version-missing",
	"client-version-unsupported",
	"factor-invalid",
	"factor-not-provided",
	"factor-rejected",
	"firewall-rule-blocked",
	"firewall-rule-reported",
	"invalid-credentials",
	"no-factor-enrolled",
	"sso-identity-mismatch",
	"sso-not-enabled-for-user",
	"sso-service-account-not-allowed",
)

var knownTargetTypes = stringSet(
	"account",
	"api-access-token",
	"delegated-session",
	"device",
	"group",
	"oauth-application",
	"report",
	"service-account",
	"sign-in",
	"user",
	"vault",
	"vault-item",
)

var knownVaultTypes = stringSet(
	"E",
	"G",
	"P",
	"S",
	"U",
)

var knownVaultTypeDescriptions = stringSet(
	"everyone",
	"generated-passwords",
	"personal/employee",
	"system",
	"user-created",
)

var knownAccountStates = stringSet(
	"A",
	"D",
	"R",
	"S",
	"X",
	"Z",
)

var knownAccountStateDescriptions = stringSet(
	"active",
	"deleted",
	"purged",
	"purging",
	"registered",
	"suspended",
)

var knownAccountTypes = stringSet(
	"B",
	"F",
	"I",
)

var knownAccountTypeDescriptions = stringSet(
	"business",
	"family",
	"individual",
)

var knownAPIAccessTokenSubjectTypes = stringSet(
	"client",
)

var knownSignInStages = stringSet(
	"client-version",
	"credentials",
	"firewall",
	"mfa",
	"sso",
)

// safeEnumPaths enumerates ONLY bounded structural vocabulary paths whose
// string values are safe to report during a redacted schema probe, paired
// with the documented value vocabulary each path permits verbatim.
var safeEnumPaths = map[string]map[string]struct{}{
	"category":                                knownCategories,
	"action":                                  knownActions,
	"actor.type":                              knownActorTypes,
	"context.origin":                          knownOrigins,
	"diff.type":                               knownDiffTypes,
	"outcome.result":                          knownOutcomeResults,
	"outcome.reason":                          knownOutcomeReasons,
	"targets[].type":                          knownTargetTypes,
	"targets[].vault.type":                    knownVaultTypes,
	"targets[].vault.type_description":        knownVaultTypeDescriptions,
	"targets[].account.state":                 knownAccountStates,
	"targets[].account.state_description":     knownAccountStateDescriptions,
	"targets[].account.type":                  knownAccountTypes,
	"targets[].account.type_description":      knownAccountTypeDescriptions,
	"targets[].api_access_token.subject_type": knownAPIAccessTokenSubjectTypes,
	"targets[].sign_in.stage":                 knownSignInStages,
}

// knownFieldKeysByParent enumerates documented JSON object keys for each
// schema path. Keys outside the parent path's documented list (or under an
// unrecognised parent path) are reported as "<unrecognised>".
var knownFieldKeysByParent = map[string]map[string]struct{}{
	"": stringSet(
		"action",
		"actor",
		"category",
		"context",
		"correlation_id",
		"create_time",
		"diff",
		"id",
		"insert_time",
		"outcome",
		"targets",
	),
	"actor": stringSet(
		"email",
		"id",
		"linked_account",
		"name",
		"type",
	),
	"actor.linked_account": stringSet(
		"domain",
		"id",
		"name",
		"state",
		"state_description",
		"type",
		"type_description",
	),
	"context": stringSet(
		"account",
		"client",
		"device",
		"location",
		"origin",
		"os",
		"session",
		"user_agent",
	),
	"context.account": stringSet(
		"id",
		"name",
	),
	"context.client": stringSet(
		"name",
		"version",
	),
	"context.device": stringSet(
		"id",
		"model",
		"name",
	),
	"context.location": stringSet(
		"city",
		"ip_address",
		"latitude",
		"longitude",
		"region_code",
	),
	"context.os": stringSet(
		"name",
		"version",
	),
	"context.session": stringSet(
		"id",
		"login_time",
	),
	"diff": stringSet(
		"new_value",
		"old_value",
		"type",
	),
	"outcome": stringSet(
		"reason",
		"result",
	),
	"targets[]": stringSet(
		"account",
		"api_access_token",
		"delegated_session",
		"device",
		"group",
		"id",
		"oauth_application",
		"report",
		"service_account",
		"sign_in",
		"type",
		"user",
		"vault",
		"vault_item",
	),
	"targets[].account": stringSet(
		"domain",
		"id",
		"name",
		"state",
		"state_description",
		"type",
		"type_description",
	),
	"targets[].api_access_token": stringSet(
		"subject_id",
		"subject_type",
		"token_hash",
	),
	"targets[].delegated_session": stringSet(
		"new_device_id",
		"root_session_id",
		"session_id",
	),
	"targets[].device": stringSet(
		"id",
		"model",
		"name",
	),
	"targets[].group": stringSet(
		"id",
		"name",
	),
	"targets[].oauth_application": stringSet(
		"account_id",
		"id",
		"name",
	),
	"targets[].report": stringSet(
		"name",
	),
	"targets[].service_account": stringSet(
		"id",
		"name",
	),
	"targets[].sign_in": stringSet(
		"firewall_rule_type",
		"firewall_rule_value",
		"stage",
	),
	"targets[].user": stringSet(
		"email",
		"id",
		"name",
	),
	"targets[].vault": stringSet(
		"id",
		"type",
		"type_description",
	),
	"targets[].vault_item": stringSet(
		"id",
		"version",
	),
}

// KnownFieldKeysByParent returns a sorted defensive copy of the documented
// Events API v3 JSON object keys grouped by parent JSON path.
func KnownFieldKeysByParent() map[string][]string {
	out := make(map[string][]string, len(knownFieldKeysByParent))
	for parent, keys := range knownFieldKeysByParent {
		out[parent] = sortedKeys(keys)
	}
	return out
}

// SummarizeRedactedSchema inspects raw Events API v3 event JSON objects and
// returns a strictly redacted structural summary. Only documented field keys,
// target types, and enum values from the pinned Events API v3 specification
// and docs/sources.md are retained verbatim; all other keys and enum values
// are replaced with "<unrecognised>".
func SummarizeRedactedSchema(events []json.RawMessage) (RedactedSchemaSummary, error) {
	summary := RedactedSchemaSummary{
		EventCount:       len(events),
		InsertTimeOrder:  "insufficient_events",
		FieldTypes:       make(map[string][]string),
		FieldPresence:    make(map[string]int),
		ObservedEnums:    make(map[string][]string),
		TargetNestedKeys: make(map[string][]string),
	}

	typeSets := make(map[string]map[string]struct{})
	enumSets := make(map[string]map[string]struct{})
	targetNestedSets := make(map[string]map[string]struct{})
	insertTimes := make([]string, 0, len(events))

	for i, raw := range events {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return RedactedSchemaSummary{}, fmt.Errorf("onepassword schema: decode event %d: %w", i, err)
		}
		if ts, ok := obj["insert_time"].(string); ok && ts != "" {
			insertTimes = append(insertTimes, ts)
		}

		seenInEvent := make(map[string]struct{})
		walkValue("", obj, typeSets, enumSets, seenInEvent, 0)
		for path := range seenInEvent {
			summary.FieldPresence[path]++
		}

		// Record target type -> nested object keys (keys only, never values).
		if rawTargets, ok := obj["targets"].([]any); ok {
			for _, elem := range rawTargets {
				tm, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				tType, _ := tm["type"].(string)
				tType = strings.TrimSpace(tType)
				if tType == "" {
					tType = "<empty>"
				} else {
					tType = sanitizeEnum(knownTargetTypes, tType)
				}
				if targetNestedSets[tType] == nil {
					targetNestedSets[tType] = make(map[string]struct{})
				}
				for k, v := range tm {
					if k == "type" || k == "id" {
						continue
					}
					sk := sanitizeFieldKey("targets[]", k)
					if nested, isObj := v.(map[string]any); isObj {
						nestedParent := "targets[]." + sk
						for nk := range nested {
							targetNestedSets[tType][sk+"."+sanitizeFieldKey(nestedParent, nk)] = struct{}{}
						}
					} else {
						targetNestedSets[tType][sk] = struct{}{}
					}
				}
			}
		}
	}

	summary.InsertTimeOrder = classifyOrder(insertTimes)
	for path, set := range typeSets {
		summary.FieldTypes[path] = sortedKeys(set)
	}
	for path, set := range enumSets {
		summary.ObservedEnums[path] = sortedKeys(set)
	}
	for tType, set := range targetNestedSets {
		summary.TargetNestedKeys[tType] = sortedKeys(set)
	}

	return summary, nil
}

const maxWalkDepth = 8

func walkValue(
	path string,
	val any,
	typeSets map[string]map[string]struct{},
	enumSets map[string]map[string]struct{},
	seenInEvent map[string]struct{},
	depth int,
) {
	if depth > maxWalkDepth {
		return
	}
	if path != "" {
		seenInEvent[path] = struct{}{}
		addSet(typeSets, path, jsonTypeName(val))
	}

	// Never walk inside diff.old_value or diff.new_value so arbitrary user/policy
	// keys cannot leak through field names.
	if path == "diff.old_value" || path == "diff.new_value" {
		return
	}

	switch typed := val.(type) {
	case map[string]any:
		for k, child := range typed {
			sk := sanitizeFieldKey(path, k)
			childPath := sk
			if path != "" {
				childPath = path + "." + sk
			}
			walkValue(childPath, child, typeSets, enumSets, seenInEvent, depth+1)
		}
	case []any:
		elemPath := path + "[]"
		for _, elem := range typed {
			walkValue(elemPath, elem, typeSets, enumSets, seenInEvent, depth+1)
		}
	case string:
		if allowed, ok := safeEnumPaths[path]; ok {
			if cleaned := strings.TrimSpace(typed); cleaned != "" {
				addSet(enumSets, path, sanitizeEnum(allowed, cleaned))
			}
		}
	}
}

func sanitizeEnum(allowed map[string]struct{}, value string) string {
	if _, ok := allowed[value]; ok {
		return value
	}
	return unrecognisedValue
}

func sanitizeFieldKey(parentPath, key string) string {
	if allowed, ok := knownFieldKeysByParent[parentPath]; ok {
		if _, known := allowed[key]; known {
			return key
		}
	}
	return unrecognisedValue
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func addSet(m map[string]map[string]struct{}, key, item string) {
	if m[key] == nil {
		m[key] = make(map[string]struct{})
	}
	m[key][item] = struct{}{}
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func classifyOrder(timestamps []string) string {
	if len(timestamps) < 2 {
		return "insufficient_events"
	}
	asc := true
	desc := true
	prev, prevErr := time.Parse(time.RFC3339Nano, timestamps[0])
	for i := 1; i < len(timestamps); i++ {
		curr, err := time.Parse(time.RFC3339Nano, timestamps[i])
		var order int
		if prevErr == nil && err == nil {
			order = curr.Compare(prev)
		} else {
			// Preserve lexical ordering for pairs with a malformed timestamp.
			order = strings.Compare(timestamps[i], timestamps[i-1])
		}
		prev, prevErr = curr, err
		if order < 0 {
			asc = false
		}
		if order > 0 {
			desc = false
		}
	}
	switch {
	case asc && desc:
		return "equal"
	case asc:
		return "ascending"
	case desc:
		return "descending"
	default:
		return "mixed"
	}
}
