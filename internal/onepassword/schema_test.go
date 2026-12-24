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
			{"type": "vault", "id": "CANARY_VAULT_ID_1", "vault": {"id": "CANARY_VAULT_ID_1", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "CANARY_ITEM_ID_1", "vault_item": {"id": "CANARY_ITEM_ID_1", "version": 3}}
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

	raw3 := json.RawMessage(`{
		"id": "EVT3",
		"create_time": "2026-12-12T18:10:00Z",
		"insert_time": "2026-12-12T18:10:01Z",
		"category": "access-token",
		"action": "api-access-token.api.create",
		"actor": {"type": "oauth-app", "id": "CANARY_ACTOR_ID_1"},
		"context": {"origin": "API Token Service"},
		"targets": [{"type": "api-access-token", "id": "TOK1", "api_access_token": {"subject_type": "client", "subject_id": "CANARY_ACTOR_ID_1", "token_hash": "CANARY_DIFF_VALUE"}}],
		"outcome": {"result": "success"}
	}`)

	summary, err := SummarizeRedactedSchema([]json.RawMessage{raw1, raw2, raw3})
	if err != nil {
		t.Fatalf("SummarizeRedactedSchema: %v", err)
	}

	if summary.EventCount != 3 {
		t.Fatalf("EventCount = %d, want 3", summary.EventCount)
	}
	if summary.InsertTimeOrder != "ascending" {
		t.Fatalf("InsertTimeOrder = %q, want ascending", summary.InsertTimeOrder)
	}
	if got := strings.Join(summary.ObservedEnums["actor.type"], ","); got != "oauth-app,service-account,user" {
		t.Fatalf("actor.type enums = %q, want oauth-app,service-account,user", got)
	}
	if got := strings.Join(summary.ObservedEnums["targets[].vault.type"], ","); got != "U" {
		t.Fatalf("vault.type enums = %q, want U", got)
	}
	if got := strings.Join(summary.ObservedEnums["targets[].vault.type_description"], ","); got != "user-created" {
		t.Fatalf("vault.type_description enums = %q, want user-created", got)
	}
	if got := strings.Join(summary.ObservedEnums["targets[].api_access_token.subject_type"], ","); got != "client" {
		t.Fatalf("api_access_token.subject_type enums = %q, want client", got)
	}
	if got := strings.Join(summary.TargetNestedKeys["vault-item"], ","); got != "vault_item.id,vault_item.version" {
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

func TestSummarizeRedactedSchemaRedactsUnrecognisedEnumsAndKeys(t *testing.T) {
	oversized := strings.Repeat("a", 65)
	canaries := []string{
		"SYNTHETIC_PRIVATE_VALUE",
		"syntheticid1234567890abcde",
		"SYNTHETIC_ACTION_VALUE",
		"SYNTHETIC_ACTOR_TYPE",
		"SYNTHETIC_ORIGIN_NAME",
		"SYNTHETIC_DIFF_TYPE",
		"SYNTHETIC_OUTCOME",
		"synthetic.user@example.com",
		"203.0.113.42",
		"SYNTHETIC_TARGET_TYPE",
		"SYNTHETIC_TARGET_KEY",
		"SYNTHETIC_NESTED_KEY",
		"SYNTHETIC_VAULT_CODE",
		"SYNTHETIC_VAULT_DESC",
		"SYNTHETIC_STATE",
		"SYNTHETIC_STATE_DESC",
		"SYNTHETIC_ACCT_CODE",
		"SYNTHETIC_ACCT_DESC",
		"SYNTHETIC_SUBJECT_TYPE",
		"SYNTHETIC_STAGE",
		"SYNTHETIC_EXTRA_KEY",
		"SYNTHETIC_TOP_KEY",
		oversized,
	}

	raw1 := json.RawMessage(`{
		"insert_time": "2026-12-12T18:00:01Z",
		"category": "SYNTHETIC_PRIVATE_VALUE",
		"action": "SYNTHETIC_ACTION_VALUE",
		"actor": {"type": "SYNTHETIC_ACTOR_TYPE"},
		"context": {"origin": "SYNTHETIC_ORIGIN_NAME"},
		"diff": {"type": "SYNTHETIC_DIFF_TYPE"},
		"outcome": {"result": "SYNTHETIC_OUTCOME", "reason": "denied for synthetic.user@example.com from 203.0.113.42"},
		"SYNTHETIC_TOP_KEY": "ignored",
		"targets": [
			{"type": "SYNTHETIC_TARGET_TYPE", "SYNTHETIC_TARGET_KEY": {"SYNTHETIC_NESTED_KEY": "ignored"}},
			{"type": "vault", "vault": {"id": "V1", "type": "SYNTHETIC_VAULT_CODE", "type_description": "SYNTHETIC_VAULT_DESC", "SYNTHETIC_EXTRA_KEY": "ignored"}},
			{"type": "account", "account": {"state": "SYNTHETIC_STATE", "state_description": "SYNTHETIC_STATE_DESC", "type": "SYNTHETIC_ACCT_CODE", "type_description": "SYNTHETIC_ACCT_DESC"}},
			{"type": "api-access-token", "api_access_token": {"subject_type": "SYNTHETIC_SUBJECT_TYPE"}},
			{"type": "sign-in", "sign_in": {"stage": "SYNTHETIC_STAGE"}}
		]
	}`)
	raw2 := json.RawMessage(`{
		"insert_time": "2026-12-12T18:01:01Z",
		"category": "syntheticid1234567890abcde"
	}`)
	raw3 := json.RawMessage(`{"insert_time":"2026-12-12T18:02:01Z","category":"` + oversized + `"}`)

	summary, err := SummarizeRedactedSchema([]json.RawMessage{raw1, raw2, raw3})
	if err != nil {
		t.Fatalf("SummarizeRedactedSchema: %v", err)
	}

	encoded, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	serialized := string(encoded)
	for _, c := range canaries {
		if strings.Contains(serialized, c) {
			t.Errorf("redacted schema leaked canary %q", c)
		}
	}

	for _, path := range []string{
		"category",
		"action",
		"actor.type",
		"context.origin",
		"diff.type",
		"outcome.result",
		"outcome.reason",
		"targets[].vault.type",
		"targets[].vault.type_description",
		"targets[].account.state",
		"targets[].account.state_description",
		"targets[].account.type",
		"targets[].account.type_description",
		"targets[].api_access_token.subject_type",
		"targets[].sign_in.stage",
	} {
		if got := strings.Join(summary.ObservedEnums[path], ","); got != "<unrecognised>" {
			t.Errorf("ObservedEnums[%q] = %q, want %q", path, got, "<unrecognised>")
		}
	}

	if got := strings.Join(summary.ObservedEnums["targets[].type"], ","); got != "<unrecognised>,account,api-access-token,sign-in,vault" {
		t.Errorf("ObservedEnums[targets[].type] = %q, want %q", got, "<unrecognised>,account,api-access-token,sign-in,vault")
	}
	if got := strings.Join(summary.TargetNestedKeys["<unrecognised>"], ","); got != "<unrecognised>.<unrecognised>" {
		t.Errorf("TargetNestedKeys[<unrecognised>] = %q, want %q", got, "<unrecognised>.<unrecognised>")
	}
	if got := strings.Join(summary.TargetNestedKeys["vault"], ","); got != "vault.<unrecognised>,vault.id,vault.type,vault.type_description" {
		t.Errorf("TargetNestedKeys[vault] = %q, want %q", got, "vault.<unrecognised>,vault.id,vault.type,vault.type_description")
	}
}

func TestSummarizeRedactedSchemaPreservesVerifiedWireShapes(t *testing.T) {
	raw1 := json.RawMessage(`{
		"insert_time": "2026-12-12T18:00:01Z",
		"category": "vault-item-usage",
		"action": "vault-item.concealed-field.reveal",
		"actor": {"type": "service-account"},
		"context": {"origin": "1Password CLI"},
		"targets": [
			{"type": "vault", "vault": {"id": "V1", "type": "P", "type_description": "personal/employee"}},
			{"type": "account", "account": {"id": "A1", "state": "A", "state_description": "active", "type": "B", "type_description": "business"}}
		],
		"outcome": {"result": "success"}
	}`)
	raw2 := json.RawMessage(`{
		"insert_time": "2026-12-12T18:01:01Z",
		"category": "account",
		"action": "account.update",
		"actor": {"type": "user"},
		"context": {"origin": "Admin Console"},
		"targets": [
			{"type": "account", "account": {"id": "A2", "state": "R", "state_description": "registered", "type": "B", "type_description": "business"}}
		],
		"outcome": {"result": "report"}
	}`)

	summary, err := SummarizeRedactedSchema([]json.RawMessage{raw1, raw2})
	if err != nil {
		t.Fatalf("SummarizeRedactedSchema: %v", err)
	}

	checks := map[string]string{
		"context.origin":                      "1Password CLI,Admin Console",
		"targets[].vault.type":                "P",
		"targets[].vault.type_description":    "personal/employee",
		"targets[].account.state":             "A,R",
		"targets[].account.state_description": "active,registered",
		"targets[].account.type":              "B",
		"targets[].account.type_description":  "business",
	}
	for path, want := range checks {
		if got := strings.Join(summary.ObservedEnums[path], ","); got != want {
			t.Errorf("ObservedEnums[%q] = %q, want %q", path, got, want)
		}
	}
}

func TestSummarizeRedactedSchemaRejectsUnknownShapeMatchingValuesAndKeys(t *testing.T) {
	t.Run("issue 134 synthetic event", func(t *testing.T) {
		raw := json.RawMessage(`{"category":"syntheticsecret","syntheticname":"ignored"}`)

		summary, err := SummarizeRedactedSchema([]json.RawMessage{raw})
		if err != nil {
			t.Fatalf("SummarizeRedactedSchema: %v", err)
		}

		encoded, err := json.Marshal(summary)
		if err != nil {
			t.Fatalf("marshal summary: %v", err)
		}
		serialized := string(encoded)
		for _, canary := range []string{"syntheticsecret", "syntheticname"} {
			if strings.Contains(serialized, canary) {
				t.Errorf("redacted schema leaked %q in output: %s", canary, serialized)
			}
		}

		if got := strings.Join(summary.ObservedEnums["category"], ","); got != "<unrecognised>" {
			t.Errorf("ObservedEnums[category] = %q, want %q", got, "<unrecognised>")
		}
		if got := strings.Join(summary.FieldTypes["<unrecognised>"], ","); got != "string" {
			t.Errorf("FieldTypes[<unrecognised>] = %q, want %q", got, "string")
		}
		if got := summary.FieldPresence["<unrecognised>"]; got != 1 {
			t.Errorf("FieldPresence[<unrecognised>] = %d, want 1", got)
		}
		if _, leaked := summary.FieldTypes["syntheticname"]; leaked {
			t.Errorf("FieldTypes unexpectedly retained unknown key %q", "syntheticname")
		}
	})

	t.Run("lowercase shape-matching unknown enums and nested keys", func(t *testing.T) {
		canaries := []string{
			"synthetic-category",
			"synthetic.secret.action",
			"synthetic-actor",
			"synthetic_actor_key",
			"synthetic-origin",
			"synthetic_context_key",
			"nested_secret_key",
			"synthetic_location_key",
			"synthetic-diff",
			"synthetic_diff_key",
			"synthetic-result",
			"synthetic-reason",
			"synthetic_outcome_key",
			"synthetic-target",
			"synthetic_target",
			"synthetic_nested",
			"ZZ",
			"synthetic/vault",
			"synthetic_vault_key",
			"QQ",
			"synthetic-state",
			"WW",
			"synthetic-account-type",
			"synthetic_account_key",
			"synthetic-subject",
			"synthetic_token_key",
			"synthetic-stage",
			"synthetic_signin_key",
		}

		raw := json.RawMessage(`{
			"insert_time": "2026-12-12T18:00:01Z",
			"category": "synthetic-category",
			"action": "synthetic.secret.action",
			"city": "ignored",
			"actor": {
				"type": "synthetic-actor",
				"synthetic_actor_key": "ignored"
			},
			"context": {
				"origin": "synthetic-origin",
				"synthetic_context_key": {"nested_secret_key": "ignored"},
				"location": {"synthetic_location_key": "ignored"}
			},
			"diff": {
				"type": "synthetic-diff",
				"synthetic_diff_key": "ignored"
			},
			"outcome": {
				"result": "synthetic-result",
				"reason": "synthetic-reason",
				"synthetic_outcome_key": "ignored"
			},
			"targets": [
				{"type": "synthetic-target", "synthetic_target": {"synthetic_nested": "ignored"}},
				{"type": "vault", "vault": {"id": "V1", "type": "ZZ", "type_description": "synthetic/vault", "synthetic_vault_key": "ignored", "city": "ignored"}},
				{"type": "account", "account": {"state": "QQ", "state_description": "synthetic-state", "type": "WW", "type_description": "synthetic-account-type", "synthetic_account_key": "ignored"}},
				{"type": "api-access-token", "api_access_token": {"subject_type": "synthetic-subject", "synthetic_token_key": "ignored"}},
				{"type": "sign-in", "sign_in": {"stage": "synthetic-stage", "synthetic_signin_key": "ignored"}}
			]
		}`)

		summary, err := SummarizeRedactedSchema([]json.RawMessage{raw})
		if err != nil {
			t.Fatalf("SummarizeRedactedSchema: %v", err)
		}

		encoded, err := json.Marshal(summary)
		if err != nil {
			t.Fatalf("marshal summary: %v", err)
		}
		serialized := string(encoded)
		for _, canary := range canaries {
			if strings.Contains(serialized, canary) {
				t.Errorf("redacted schema leaked %q", canary)
			}
		}

		for _, path := range []string{
			"category",
			"action",
			"actor.type",
			"context.origin",
			"diff.type",
			"outcome.result",
			"outcome.reason",
			"targets[].vault.type",
			"targets[].vault.type_description",
			"targets[].account.state",
			"targets[].account.state_description",
			"targets[].account.type",
			"targets[].account.type_description",
			"targets[].api_access_token.subject_type",
			"targets[].sign_in.stage",
		} {
			if got := strings.Join(summary.ObservedEnums[path], ","); got != "<unrecognised>" {
				t.Errorf("ObservedEnums[%q] = %q, want %q", path, got, "<unrecognised>")
			}
		}

		if got := strings.Join(summary.ObservedEnums["targets[].type"], ","); got != "<unrecognised>,account,api-access-token,sign-in,vault" {
			t.Errorf("ObservedEnums[targets[].type] = %q, want %q", got, "<unrecognised>,account,api-access-token,sign-in,vault")
		}
		if got := strings.Join(summary.TargetNestedKeys["<unrecognised>"], ","); got != "<unrecognised>.<unrecognised>" {
			t.Errorf("TargetNestedKeys[<unrecognised>] = %q, want %q", got, "<unrecognised>.<unrecognised>")
		}
		if got := strings.Join(summary.TargetNestedKeys["vault"], ","); got != "vault.<unrecognised>,vault.id,vault.type,vault.type_description" {
			t.Errorf("TargetNestedKeys[vault] = %q, want %q", got, "vault.<unrecognised>,vault.id,vault.type,vault.type_description")
		}
		if _, leaked := summary.FieldTypes["city"]; leaked {
			t.Errorf("FieldTypes unexpectedly retained out-of-context key %q at top level", "city")
		}
		if _, leaked := summary.FieldTypes["targets[].vault.city"]; leaked {
			t.Errorf("FieldTypes unexpectedly retained out-of-context key %q under targets[].vault", "city")
		}
	})
}
