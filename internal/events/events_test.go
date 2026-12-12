package events

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func attrMap(attrs []Attr) map[string]string {
	m := make(map[string]string, len(attrs))
	for _, a := range attrs {
		m[a.Key] = a.Value
	}
	return m
}

func TestProcessorDefaultTenantFullDataAndHMAC(t *testing.T) {
	hmacKey := bytes.Repeat([]byte("k"), 32)
	proc := NewProcessor(ProcessorConfig{
		Mode:            "tenant",
		AccountAlias:    "org-synthetic",
		ClientID:        "OAUTH_CLIENT_ID_26CHARS_01",
		Vaults:          map[string]string{"VLT_AUTO_1": "automation"},
		ServiceAccounts: map[string]string{"SA_HOST_1": "host-a-sa"},
		IgnoreSelfOAuth: true,
		StripPII:        false,
		ActorIDMode:     "raw",
		EmitActorHMAC:   true,
		HMACKey:         hmacKey,
	})

	observed := time.Date(2026, 12, 12, 18, 10, 0, 0, time.UTC)

	// 1. Self-OAuth token event must be dropped even in tenant mode.
	selfOAuth := json.RawMessage(`{
		"id": "EVT_OAUTH_1",
		"create_time": "2026-12-12T18:09:00Z",
		"insert_time": "2026-12-12T18:09:01Z",
		"category": "access-token",
		"action": "api-access-token.api.create",
		"actor": {"type": "oauth-app", "id": "OAUTH_CLIENT_ID_26CHARS_01"},
		"context": {"origin": "API Token Service"},
		"targets": [{"type": "api-access-token", "id": "T1", "api_access_token": {"subject_type": "client", "subject_id": "OAUTH_CLIENT_ID_26CHARS_01"}}],
		"outcome": {"result": "success"}
	}`)
	dec, err := proc.Process(selfOAuth, observed)
	if err != nil {
		t.Fatalf("Process self-oauth: %v", err)
	}
	if dec.Admitted || dec.DropReason != DropReasonSelfOAuthNoise {
		t.Fatalf("self-oauth decision = %+v, want dropped self_oauth_noise", dec)
	}

	// 2. Full tenant event with PII and diff emits all fields plus Day-1 HMAC, while scrubbing leaked bearer tokens.
	full := json.RawMessage(`{
		"id": "EVT_USER_1",
		"create_time": "2026-12-12T18:09:00Z",
		"insert_time": "2026-12-12T18:09:05Z",
		"category": "vault-item-usage",
		"action": "vault-item.fetch",
		"correlation_id": "CORR_1",
		"actor": {"type": "service-account", "id": "SA_HOST_1", "name": "Host A SA", "email": "sa@example.com"},
		"context": {
			"account": {"id": "ACCT1", "name": "Example Org"},
			"origin": "1Password CLI",
			"client": {"name": "op", "version": "2.30.0"},
			"os": {"name": "Linux", "version": "6.12"},
			"device": {"id": "DEV1", "model": "x86_64", "name": "workstation-1"},
			"location": {"ip_address": "203.0.113.10", "city": "London", "region_code": "ENG", "latitude": 51.5, "longitude": -0.1},
			"session": {"id": "SESS1", "login_time": "2026-12-12T18:00:00Z"},
			"user_agent": "op/2.30.0 op_o_c_SECRET_LEAK_TOKEN"
		},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO_1", "vault": {"id": "VLT_AUTO_1", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "ITEM_1", "vault_item": {"id": "ITEM_1", "version": 4}}
		],
		"outcome": {"result": "success"}
	}`)
	dec, err = proc.Process(full, observed)
	if err != nil {
		t.Fatalf("Process full: %v", err)
	}
	if !dec.Admitted || dec.Record == nil {
		t.Fatalf("expected full event admitted, got %+v", dec)
	}
	attrs := attrMap(dec.Record.Attributes)
	if attrs["onepassword.actor.id"] != "SA_HOST_1" {
		t.Fatalf("actor.id = %q", attrs["onepassword.actor.id"])
	}
	wantHMAC := HMACActorID(hmacKey, "SA_HOST_1")
	if attrs["onepassword.actor.hmac"] != wantHMAC || !strings.HasPrefix(wantHMAC, "h1:") || len(wantHMAC) != 35 {
		t.Fatalf("actor.hmac = %q, want %q", attrs["onepassword.actor.hmac"], wantHMAC)
	}
	if attrs["onepassword.location.ip_address"] != "203.0.113.10" {
		t.Fatalf("full mode should retain location.ip_address, got %q", attrs["onepassword.location.ip_address"])
	}
	if attrs["onepassword.actor.email"] != "sa@example.com" {
		t.Fatalf("full mode should retain actor.email, got %q", attrs["onepassword.actor.email"])
	}
	if strings.Contains(attrs["onepassword.user_agent"], "op_o_c_SECRET_LEAK_TOKEN") || strings.Contains(dec.Record.Body, "op_o_c_SECRET_LEAK_TOKEN") {
		t.Fatalf("secret token leaked into output")
	}
	if dec.Record.ActionGroup != "item_read" || !dec.Record.IsAutomationUse || dec.Record.VaultAlias != "automation" || dec.Record.PrincipalAlias != "host-a-sa" {
		t.Fatalf("unexpected metric classification: %+v", dec.Record)
	}
}

func TestProcessorScopedModeAndStripPIIZeroCanaryLeak(t *testing.T) {
	hmacKey := bytes.Repeat([]byte("z"), 32)
	proc := NewProcessor(ProcessorConfig{
		Mode:                   "scoped",
		ClientID:               "OAUTH_SELF",
		Vaults:                 map[string]string{"VLT_SHARED_E": "everyone-shared", "VLT_AUTO_U": "automation"},
		ServiceAccounts:        map[string]string{"SA_ALLOW": "host-a-sa"},
		IncludeSALifecycle:     true,
		ControlPlaneCategories: []string{"oauth-app", "sign-in"},
		IgnoreSelfOAuth:        true,
		StripPII:               true,
		ActorIDMode:            "hmac",
		HMACKey:                hmacKey,
	})

	observed := time.Date(2026, 12, 12, 18, 30, 0, 0, time.UTC)

	// 1. Personal/Employee vault ("P") must be hard-denied even for an allowed Service Account.
	personalVault := json.RawMessage(`{
		"id": "EVT_P",
		"insert_time": "2026-12-12T18:29:00Z",
		"category": "vault-item-usage",
		"action": "vault-item.fetch",
		"actor": {"type": "service-account", "id": "SA_ALLOW"},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO_U", "vault": {"id": "VLT_AUTO_U", "type": "U"}},
			{"type": "vault", "id": "VLT_PERS", "vault": {"id": "VLT_PERS", "type": "P", "type_description": "personal/employee"}}
		],
		"outcome": {"result": "success"}
	}`)
	dec, err := proc.Process(personalVault, observed)
	if err != nil {
		t.Fatalf("Process personal: %v", err)
	}
	if dec.Admitted || dec.DropReason != DropReasonPersonalVault {
		t.Fatalf("personal vault decision = %+v, want personal_vault drop", dec)
	}

	// 2. Shared "E" (everyone) vault in scope.vaults IS admitted (verified EU vault.type correction!).
	// Also test PII canary stripping across all disallowed fields + timestamp clamping.
	canaries := []string{
		"CANARY_HUMAN_NAME",
		"human.canary@example.com",
		"198.51.100.77",
		"CANARY_CITY",
		"CANARY_IPHONE",
		"CANARY_UA",
		"CANARY_SESS",
		"CANARY_DIFF_OLD",
		"CANARY_DIFF_NEW",
		"HUMAN_RAW_UUID_123",
	}
	sharedEveryone := json.RawMessage(`{
		"id": "EVT_E",
		"create_time": "2026-12-01T00:00:00Z",
		"insert_time": "2026-12-12T15:00:00Z",
		"category": "vault-item-usage",
		"action": "vault-item.update",
		"actor": {"type": "user", "id": "HUMAN_RAW_UUID_123", "name": "CANARY_HUMAN_NAME", "email": "human.canary@example.com"},
		"context": {
			"account": {"id": "ACCT1", "name": "CANARY_HUMAN_NAME"},
			"origin": "Admin Console",
			"client": {"name": "1Password Web", "version": "9.9.9"},
			"os": {"name": "macOS", "version": "15.1"},
			"device": {"id": "D1", "name": "CANARY_IPHONE"},
			"location": {"ip_address": "198.51.100.77", "city": "CANARY_CITY"},
			"session": {"id": "CANARY_SESS"},
			"user_agent": "CANARY_UA"
		},
		"targets": [
			{"type": "vault", "id": "VLT_SHARED_E", "vault": {"id": "VLT_SHARED_E", "type": "E", "type_description": "everyone"}},
			{"type": "vault-item", "id": "ITEM_E1", "vault_item": {"id": "ITEM_E1", "version": 2}}
		],
		"diff": {"type": "item-update", "old_value": {"k": "CANARY_DIFF_OLD"}, "new_value": {"k": "CANARY_DIFF_NEW"}},
		"outcome": {"result": "failure", "reason": "denied for human.canary@example.com from 198.51.100.77"}
	}`)
	dec, err = proc.Process(sharedEveryone, observed)
	if err != nil {
		t.Fatalf("Process shared E: %v", err)
	}
	if !dec.Admitted || dec.Record == nil {
		t.Fatalf("expected shared E vault admitted, got %+v", dec)
	}
	if !dec.Record.TimestampClamped || !dec.Record.Timestamp.Equal(observed.Add(-time.Hour)) {
		t.Fatalf("expected timestamp clamped to observed-1h, got ts=%s clamped=%v", dec.Record.Timestamp, dec.Record.TimestampClamped)
	}
	if dec.Record.SeverityNumber != SeverityError {
		t.Fatalf("severity = %d, want ERROR (%d)", dec.Record.SeverityNumber, SeverityError)
	}

	attrs := attrMap(dec.Record.Attributes)
	wantHMAC := HMACActorID(hmacKey, "HUMAN_RAW_UUID_123")
	if attrs["onepassword.actor.id"] != wantHMAC {
		t.Fatalf("actor.id in hmac mode = %q, want %q", attrs["onepassword.actor.id"], wantHMAC)
	}

	// Verify ZERO canary bytes appear anywhere in attributes or body.
	var dump strings.Builder
	dump.WriteString(dec.Record.Body)
	for _, a := range dec.Record.Attributes {
		dump.WriteString(" ")
		dump.WriteString(a.Key)
		dump.WriteString("=")
		dump.WriteString(a.Value)
	}
	out := dump.String()
	for _, c := range canaries {
		if strings.Contains(out, c) {
			t.Errorf("strip_pii mode leaked canary %q in %s", c, out)
		}
	}

	// 3. Unknown category drops fail-closed as unclassified.
	unknownCat := json.RawMessage(`{
		"id": "EVT_UNK",
		"insert_time": "2026-12-12T18:29:00Z",
		"category": "brand-new-future-category",
		"action": "future.action",
		"actor": {"type": "user", "id": "U1"},
		"outcome": {"result": "success"}
	}`)
	dec, err = proc.Process(unknownCat, observed)
	if err != nil {
		t.Fatalf("Process unknown: %v", err)
	}
	if dec.Admitted || dec.DropReason != DropReasonUnclassified {
		t.Fatalf("unknown category decision = %+v, want unclassified", dec)
	}
}
