package onepassword

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSummarizeRedactedSchemaExcludesSensitiveValues(t *testing.T) {
	// Canary values using RFC 5737 TEST-NET and example.com synthetic fixtures.
	canaries := []string{
		"CANARY_ACCOUNT_NAME",
		"CANARY_USER_NAME",
		"canary.person@example.com",
		"203.0.113.42",
		"CANARY_CITY",
		"CANARY_DEVICE_NAME",
		"CANARY_EVENT_ID_1",
		"CANARY_ACTOR_ID_1",
		"CANARY_VAULT_ID_1",
		"CANARY_ITEM_ID_1",
		"CANARY_DIFF_SECRET_KEY",
		"CANARY_DIFF_VALUE",
		"CANARY_USER_AGENT",
	}

	raw1 := json.RawMessage(`{
		"id": "CANARY_EVENT_ID_1",
		"create_time": "2026-12-12T18:00:00Z",
		"insert_time": "2026-12-12T18:00:01Z",
		"category": "vault-item-usage",
		"action": "vault-item.fetch",
		"actor": {
			"type": "service-account",
			"id": "CANARY_ACTOR_ID_1",
			"name": "CANARY_USER_NAME",
			"email": "canary.person@example.com"
		},
		"context": {
			"account": {"id": "ACCT1", "name": "CANARY_ACCOUNT_NAME"},
			"origin": "password_manager",
			"location": {"ip_address": "203.0.113.42", "city": "CANARY_CITY"},
			"device": {"id": "DEV1", "name": "CANARY_DEVICE_NAME"},
			"user_agent": "CANARY_USER_AGENT"
		},
		"targets": [
			{"type": "vault", "id": "CANARY_VAULT_ID_1", "vault": {"id": "CANARY_VAULT_ID_1", "type": "U"}},
			{"type": "vault-item", "id": "CANARY_ITEM_ID_1", "vault_item": {"id": "CANARY_ITEM_ID_1", "vault_id": "CANARY_VAULT_ID_1"}}
		],
		"diff": {
			"type": "user-vault-access-change",
			"old_value": {"CANARY_DIFF_SECRET_KEY": "CANARY_DIFF_VALUE"},
			"new_value": {"acl": 42}
		},
		"outcome": {"result": "success"}
	}`)

	raw2 := json.RawMessage(`{
		"id": "EVT2",
		"create_time": "2026-12-12T18:05:00Z",
		"insert_time": "2026-12-12T18:05:01Z",
		"category": "sign-in",
		"action": "sign-in.evaluate",
		"actor": {"type": "user", "id": "USR2"},
		"targets": [{"type": "sign-in", "id": "", "sign_in": {"stage": "mfa"}}],
		"outcome": {"result": "failure", "reason": "factor-invalid"}
	}`)

	summary, err := SummarizeRedactedSchema([]json.RawMessage{raw1, raw2})
	if err != nil {
		t.Fatalf("SummarizeRedactedSchema: %v", err)
	}

	if summary.EventCount != 2 {
		t.Fatalf("EventCount = %d, want 2", summary.EventCount)
	}
	if summary.InsertTimeOrder != "ascending" {
		t.Fatalf("InsertTimeOrder = %q, want ascending", summary.InsertTimeOrder)
	}
	if got := strings.Join(summary.ObservedEnums["actor.type"], ","); got != "service-account,user" {
		t.Fatalf("actor.type enums = %q, want service-account,user", got)
	}
	if got := strings.Join(summary.ObservedEnums["targets[].vault.type"], ","); got != "U" {
		t.Fatalf("vault.type enums = %q, want U", got)
	}
	if got := strings.Join(summary.TargetNestedKeys["vault-item"], ","); got != "vault_item.id,vault_item.vault_id" {
		t.Fatalf("vault-item nested keys = %q", got)
	}

	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	serialized := string(encoded)
	for _, c := range canaries {
		if strings.Contains(serialized, c) {
			t.Errorf("redacted schema leaked canary %q in output: %s", c, serialized)
		}
	}
}
