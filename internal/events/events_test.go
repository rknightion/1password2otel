package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rknightion/1password2otel/internal/onepassword"
	otelsemconv "go.opentelemetry.io/otel/semconv/v1.43.0"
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
	attrs := attrMap(dec.Record.Attributes)
	if attrs["onepassword.timestamp_clamped"] != "true" || !dec.Record.Timestamp.Equal(observed.Add(-time.Hour)) {
		t.Fatalf("expected timestamp clamped to observed-1h with onepassword.timestamp_clamped=true, got ts=%s attr=%q", dec.Record.Timestamp, attrs["onepassword.timestamp_clamped"])
	}
	if dec.Record.SeverityNumber != SeverityError {
		t.Fatalf("severity = %d, want ERROR (%d)", dec.Record.SeverityNumber, SeverityError)
	}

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

type stubCatalog struct {
	vaults map[string]VaultMeta
	items  map[string]ItemMeta
}

func (s stubCatalog) LookupItem(itemID string) (ItemMeta, bool) {
	m, ok := s.items[itemID]
	return m, ok
}

func (s stubCatalog) LookupVault(vaultID string) (VaultMeta, bool) {
	m, ok := s.vaults[vaultID]
	return m, ok
}

func TestProcessorCatalogEnrichmentTargetsDiffAndPersonalVaultGuard(t *testing.T) {
	cat := stubCatalog{
		vaults: map[string]VaultMeta{
			"VLT_AUTO":     {Name: "Automation Vault"},
			"VLT_PERSONAL": {Name: "Should Never Appear"},
		},
		items: map[string]ItemMeta{
			"ITEM_AUTO_1": {Title: "Grafana SA Token", Category: "API_CREDENTIAL", Tags: []string{"camden", "prod"}},
			"ITEM_PERS_1": {Title: "Personal Bank Login", Category: "LOGIN", Tags: []string{"private"}},
		},
	}

	proc := NewProcessor(ProcessorConfig{
		Mode:            "tenant",
		Vaults:          map[string]string{},
		ServiceAccounts: map[string]string{"SA_1": "agents-host"},
		IgnoreSelfOAuth: true,
		StripPII:        false,
		ActorIDMode:     "raw",
		Catalog:         cat,
	})
	observed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	// 1. Shared user-created vault item gets enriched with title/category/tags/vault.name,
	// while metric VaultAlias remains bounded ("other") because scope.vaults has no static alias.
	autoUsage := json.RawMessage(`{
		"id": "EVT_AUTO_1",
		"insert_time": "2026-12-13T09:59:50Z",
		"category": "vault-item-usage",
		"action": "vault-item.concealed-field.reveal",
		"actor": {"type": "service-account", "id": "SA_1", "name": "agents-host"},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO", "vault": {"id": "VLT_AUTO", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "ITEM_AUTO_1", "vault_item": {"id": "ITEM_AUTO_1", "version": 3}}
		],
		"outcome": {"result": "success"}
	}`)
	dec, err := proc.Process(autoUsage, observed)
	if err != nil {
		t.Fatalf("Process autoUsage: %v", err)
	}
	attrs := attrMap(dec.Record.Attributes)
	if attrs["onepassword.item.title"] != "Grafana SA Token" {
		t.Fatalf("item.title = %q, want Grafana SA Token", attrs["onepassword.item.title"])
	}
	if attrs["onepassword.item.category"] != "API_CREDENTIAL" {
		t.Fatalf("item.category = %q, want API_CREDENTIAL", attrs["onepassword.item.category"])
	}
	if attrs["onepassword.item.tags"] != "camden,prod" {
		t.Fatalf("item.tags = %q, want camden,prod", attrs["onepassword.item.tags"])
	}
	if attrs["onepassword.vault.name"] != "Automation Vault" {
		t.Fatalf("vault.name = %q, want Automation Vault", attrs["onepassword.vault.name"])
	}
	if dec.Record.VaultAlias != "other" {
		t.Fatalf("metric VaultAlias must stay bounded ('other'), got %q", dec.Record.VaultAlias)
	}

	// 2. Personal/Employee vault ("P") MUST NEVER be enriched from catalog even in tenant mode.
	persUsage := json.RawMessage(`{
		"id": "EVT_PERS_1",
		"insert_time": "2026-12-13T09:59:55Z",
		"category": "vault-item-usage",
		"action": "vault-item.fill",
		"actor": {"type": "user", "id": "U_1", "name": "Alice Example"},
		"targets": [
			{"type": "vault", "id": "VLT_PERSONAL", "vault": {"id": "VLT_PERSONAL", "type": "P", "type_description": "personal/employee"}},
			{"type": "vault-item", "id": "ITEM_PERS_1", "vault_item": {"id": "ITEM_PERS_1", "version": 1}}
		],
		"outcome": {"result": "success"}
	}`)
	dec, err = proc.Process(persUsage, observed)
	if err != nil {
		t.Fatalf("Process persUsage: %v", err)
	}
	attrs = attrMap(dec.Record.Attributes)
	if _, leaked := attrs["onepassword.item.title"]; leaked {
		t.Fatalf("personal vault item must never be enriched, got title=%q", attrs["onepassword.item.title"])
	}
	if _, leaked := attrs["onepassword.vault.name"]; leaked {
		t.Fatalf("personal vault must never be enriched, got vault.name=%q", attrs["onepassword.vault.name"])
	}

	// 3. Control-plane vault.access.grant promotes target name/email/id and scrubbed compact diff.
	grantEv := json.RawMessage(`{
		"id": "EVT_GRANT_1",
		"insert_time": "2026-12-13T09:59:58Z",
		"category": "vault",
		"action": "vault.access.grant",
		"actor": {"type": "user", "id": "U_ADMIN", "name": "Admin Example"},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO", "vault": {"id": "VLT_AUTO", "type": "U", "type_description": "user-created"}},
			{"type": "group", "id": "GRP_OPS", "group": {"id": "GRP_OPS", "name": "Platform Ops"}}
		],
		"diff": {
			"type": "group-vault-access-change",
			"old_value": {"permissions": ["view_items"]},
			"new_value": {"permissions": ["view_items", "create_items"], "note": "Bearer SUPERSECRET123456"}
		},
		"outcome": {"result": "success"}
	}`)
	dec, err = proc.Process(grantEv, observed)
	if err != nil {
		t.Fatalf("Process grantEv: %v", err)
	}
	attrs = attrMap(dec.Record.Attributes)
	if attrs["onepassword.target.type"] != "group" || attrs["onepassword.target.id"] != "GRP_OPS" || attrs["onepassword.target.name"] != "Platform Ops" {
		t.Fatalf("target attrs = type=%q id=%q name=%q", attrs["onepassword.target.type"], attrs["onepassword.target.id"], attrs["onepassword.target.name"])
	}
	if attrs["onepassword.diff.old"] != `{"permissions":["view_items"]}` {
		t.Fatalf("diff.old = %q", attrs["onepassword.diff.old"])
	}
	if !strings.Contains(attrs["onepassword.diff.new"], "[REDACTED_TOKEN]") || strings.Contains(attrs["onepassword.diff.new"], "SUPERSECRET123456") {
		t.Fatalf("diff.new should scrub bearer token, got %q", attrs["onepassword.diff.new"])
	}
}

func TestProcessorEnrichesPersonalVaultOnlyWhenOptedIn(t *testing.T) {
	cat := stubCatalog{
		vaults: map[string]VaultMeta{"VLT_PERSONAL": {Name: "Private"}},
		items:  map[string]ItemMeta{"ITEM_PERS_1": {Title: "Home Router", Category: "ROUTER", Tags: []string{"home"}}},
	}
	persUsage := json.RawMessage(`{
		"id": "EVT_PERS_OPTIN",
		"insert_time": "2026-12-13T09:59:55Z",
		"category": "vault-item-usage",
		"action": "vault-item.fill",
		"actor": {"type": "user", "id": "U_1"},
		"targets": [
			{"type": "vault", "id": "VLT_PERSONAL", "vault": {"id": "VLT_PERSONAL", "type": "P", "type_description": "personal/employee"}},
			{"type": "vault-item", "id": "ITEM_PERS_1", "vault_item": {"id": "ITEM_PERS_1", "version": 1}}
		],
		"outcome": {"result": "success"}
	}`)
	observed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	mixed := bytes.Replace(persUsage, []byte(`"targets": [`), []byte(`"targets": [{"type":"vault","vault":{"id":"SHARED","type":"U"}},`), 1)
	dec, err := NewProcessor(ProcessorConfig{Mode: "tenant", Catalog: cat}).Process(mixed, observed)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := attrMap(dec.Record.Attributes)["onepassword.item.title"]; ok {
		t.Error("a shared first target bypassed the Personal vault guard")
	}

	for _, tc := range []struct {
		name    string
		optIn   bool
		wantHit bool
	}{
		{name: "default skips personal vault", optIn: false, wantHit: false},
		{name: "opt-in enriches personal vault", optIn: true, wantHit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proc := NewProcessor(ProcessorConfig{
				Mode:                 "tenant",
				IgnoreSelfOAuth:      true,
				ActorIDMode:          "raw",
				Catalog:              cat,
				EnrichPersonalVaults: tc.optIn,
			})
			dec, err := proc.Process(persUsage, observed)
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			attrs := attrMap(dec.Record.Attributes)
			if _, ok := attrs["onepassword.vault.name"]; ok {
				t.Error("Personal vault name must never be added from the catalog")
			}
			want := map[string]string{
				"onepassword.item.title":    "Home Router",
				"onepassword.item.category": "ROUTER",
				"onepassword.item.tags":     "home",
			}
			for k, v := range want {
				got, ok := attrs[k]
				if tc.wantHit && got != v {
					t.Fatalf("%s = %q, want %q", k, got, v)
				}
				if !tc.wantHit && ok {
					t.Fatalf("%s must be absent without opt-in, got %q", k, got)
				}
			}
		})
	}
}

func TestProcessorStrictPIIOmitsFreeFormCatalogEnrichment(t *testing.T) {
	cat := stubCatalog{
		vaults: map[string]VaultMeta{
			"VLT_AUTO": {Name: "Alice Example Vault"},
		},
		items: map[string]ItemMeta{
			"ITEM_SAFE_CAT": {Title: "Alice Example Token", Category: "API_CREDENTIAL", Tags: []string{"Alice Example", "prod"}},
			"ITEM_FREE_CAT": {Title: "Alice Example Login", Category: "Alice Example", Tags: []string{"owner:Alice Example"}},
		},
	}

	proc := NewProcessor(ProcessorConfig{
		Mode:            "scoped",
		Vaults:          map[string]string{"VLT_AUTO": "automation"},
		ServiceAccounts: map[string]string{"SA_1": "agents-host"},
		IgnoreSelfOAuth: true,
		StripPII:        true,
		ActorIDMode:     "hmac",
		HMACKey:         bytes.Repeat([]byte{0x77}, 32),
		Catalog:         cat,
	})
	observed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	ev1 := json.RawMessage(`{
		"id": "EVT_STRICT_CAT_1",
		"insert_time": "2026-12-13T09:59:50Z",
		"category": "vault-item-usage",
		"action": "vault-item.concealed-field.reveal",
		"actor": {"type": "service-account", "id": "SA_1", "name": "Alice Example"},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO", "vault": {"id": "VLT_AUTO", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "ITEM_SAFE_CAT", "vault_item": {"id": "ITEM_SAFE_CAT", "version": 2}}
		],
		"outcome": {"result": "success"}
	}`)
	dec, err := proc.Process(ev1, observed)
	if err != nil {
		t.Fatalf("Process ev1: %v", err)
	}
	attrs := attrMap(dec.Record.Attributes)
	for _, forbidden := range []string{"onepassword.vault.name", "onepassword.item.title", "onepassword.item.tags"} {
		if val, ok := attrs[forbidden]; ok {
			t.Fatalf("strict StripPII must omit %s, got %q", forbidden, val)
		}
	}
	if attrs["onepassword.item.category"] != "API_CREDENTIAL" {
		t.Fatalf("strict StripPII should retain safe categorical item.category, got %q", attrs["onepassword.item.category"])
	}
	if attrs["onepassword.vault.alias"] != "automation" {
		t.Fatalf("strict StripPII should keep static vault.alias, got %q", attrs["onepassword.vault.alias"])
	}
	for _, a := range dec.Record.Attributes {
		if strings.Contains(a.Value, "Alice Example") {
			t.Fatalf("strict StripPII leaked human name in %s=%q", a.Key, a.Value)
		}
	}

	ev2 := json.RawMessage(`{
		"id": "EVT_STRICT_CAT_2",
		"insert_time": "2026-12-13T09:59:52Z",
		"category": "vault-item-usage",
		"action": "vault-item.concealed-field.reveal",
		"actor": {"type": "service-account", "id": "SA_1"},
		"targets": [
			{"type": "vault", "id": "VLT_AUTO", "vault": {"id": "VLT_AUTO", "type": "U"}},
			{"type": "vault-item", "id": "ITEM_FREE_CAT", "vault_item": {"id": "ITEM_FREE_CAT", "version": 1}}
		],
		"outcome": {"result": "success"}
	}`)
	dec2, err := proc.Process(ev2, observed)
	if err != nil {
		t.Fatalf("Process ev2: %v", err)
	}
	if dec2.Record.Attributes != nil {
		attrs2 := attrMap(dec2.Record.Attributes)
		if val, ok := attrs2["onepassword.item.category"]; ok {
			t.Fatalf("strict StripPII must reject free-form custom item.category, got %q", val)
		}
	}
}

func TestProcessorStandardOTelSIEMAttributes(t *testing.T) {
	hmacKey := bytes.Repeat([]byte{0x5a}, 32)
	observed := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	humanEvent := json.RawMessage(`{
		"id": "EVT_HUMAN_1",
		"create_time": "2026-12-24T11:59:00Z",
		"insert_time": "2026-12-24T11:59:05Z",
		"category": "vault-item-usage",
		"action": "vault-item.fill",
		"actor": {"type": "user", "id": "USR_RAW_CANARY_42", "name": "Alice Example", "email": "alice.canary@example.com"},
		"context": {
			"origin": "1Password Browser",
			"client": {"name": "1Password Extension", "version": "8.10.0"},
			"os": {"name": "macOS", "version": "15.2"},
			"device": {"id": "DEV_CANARY_1", "model": "MacBookPro18,3", "name": "alice-laptop"},
			"location": {"ip_address": "203.0.113.42", "city": "London", "region_code": "ENG", "latitude": 51.5074, "longitude": -0.1278},
			"session": {"id": "SESS_CANARY_42", "login_time": "2026-12-24T09:00:00Z"},
			"user_agent": "Mozilla/5.0 op_o_c_SECRET_TOKEN_CANARY"
		},
		"targets": [
			{"type": "vault", "id": "VLT_1", "vault": {"id": "VLT_1", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "ITEM_1", "vault_item": {"id": "ITEM_1", "version": 2}}
		],
		"outcome": {"result": "success"}
	}`)

	wantHMAC := HMACActorID(hmacKey, "USR_RAW_CANARY_42")

	// Compile-time verified OTel semconv v1.43.0 attribute keys.
	kUserID := string(otelsemconv.UserIDKey)
	kUserHash := string(otelsemconv.UserHashKey)
	kUserFullName := string(otelsemconv.UserFullNameKey)
	kUserEmail := string(otelsemconv.UserEmailKey)
	kClientAddress := string(otelsemconv.ClientAddressKey)
	kUserAgentOrig := string(otelsemconv.UserAgentOriginalKey)
	kOSName := string(otelsemconv.OSNameKey)
	kOSVersion := string(otelsemconv.OSVersionKey)
	kSessionID := string(otelsemconv.SessionIDKey)

	cases := []struct {
		name      string
		cfg       ProcessorConfig
		want      map[string]string
		forbidden []string
	}{
		{
			name: "default full mode raw human actor",
			cfg: ProcessorConfig{
				Mode:        "tenant",
				StripPII:    false,
				ActorIDMode: "raw",
			},
			want: map[string]string{
				kUserID:        "USR_RAW_CANARY_42",
				kUserFullName:  "Alice Example",
				kUserEmail:     "alice.canary@example.com",
				kClientAddress: "203.0.113.42",
				kUserAgentOrig: "Mozilla/5.0 [REDACTED_TOKEN]",
				kOSName:        "macOS",
				kOSVersion:     "15.2",
				kSessionID:     "SESS_CANARY_42",
			},
			forbidden: []string{
				kUserHash,
				string(otelsemconv.UserNameKey),
				string(otelsemconv.GeoLocationLatKey),
				string(otelsemconv.GeoLocationLonKey),
				string(otelsemconv.DeviceIDKey),
			},
		},
		{
			name: "full mode raw with emit_actor_hmac emits both user.id and user.hash",
			cfg: ProcessorConfig{
				Mode:          "tenant",
				StripPII:      false,
				ActorIDMode:   "raw",
				EmitActorHMAC: true,
				HMACKey:       hmacKey,
			},
			want: map[string]string{
				kUserID:        "USR_RAW_CANARY_42",
				kUserHash:      wantHMAC,
				kUserFullName:  "Alice Example",
				kUserEmail:     "alice.canary@example.com",
				kClientAddress: "203.0.113.42",
				kUserAgentOrig: "Mozilla/5.0 [REDACTED_TOKEN]",
				kOSName:        "macOS",
				kOSVersion:     "15.2",
				kSessionID:     "SESS_CANARY_42",
			},
		},
		{
			name: "full mode actor_id_mode hmac uses user.hash and omits user.id",
			cfg: ProcessorConfig{
				Mode:        "tenant",
				StripPII:    false,
				ActorIDMode: "hmac",
				HMACKey:     hmacKey,
			},
			want: map[string]string{
				kUserHash:      wantHMAC,
				kUserFullName:  "Alice Example",
				kUserEmail:     "alice.canary@example.com",
				kClientAddress: "203.0.113.42",
				kUserAgentOrig: "Mozilla/5.0 [REDACTED_TOKEN]",
				kOSName:        "macOS",
				kOSVersion:     "15.2",
				kSessionID:     "SESS_CANARY_42",
			},
			forbidden: []string{kUserID},
		},
		{
			name: "full mode actor_id_mode omit omits user.id and user.hash",
			cfg: ProcessorConfig{
				Mode:        "tenant",
				StripPII:    false,
				ActorIDMode: "omit",
			},
			want: map[string]string{
				kUserFullName:  "Alice Example",
				kUserEmail:     "alice.canary@example.com",
				kClientAddress: "203.0.113.42",
				kUserAgentOrig: "Mozilla/5.0 [REDACTED_TOKEN]",
				kOSName:        "macOS",
				kOSVersion:     "15.2",
				kSessionID:     "SESS_CANARY_42",
			},
			forbidden: []string{kUserID, kUserHash},
		},
		{
			name: "strip_pii default omit suppresses all PII-bearing standard attributes",
			cfg: ProcessorConfig{
				Mode:     "tenant",
				StripPII: true,
			},
			want: map[string]string{
				kOSName: "macOS",
			},
			forbidden: []string{
				kUserID,
				kUserHash,
				kUserFullName,
				kUserEmail,
				kClientAddress,
				kUserAgentOrig,
				kOSVersion,
				kSessionID,
				string(otelsemconv.GeoLocationLatKey),
				string(otelsemconv.GeoLocationLonKey),
			},
		},
		{
			name: "strip_pii with actor_id_mode hmac emits user.hash and os.name only",
			cfg: ProcessorConfig{
				Mode:        "tenant",
				StripPII:    true,
				ActorIDMode: "hmac",
				HMACKey:     hmacKey,
			},
			want: map[string]string{
				kUserHash: wantHMAC,
				kOSName:   "macOS",
			},
			forbidden: []string{
				kUserID,
				kUserFullName,
				kUserEmail,
				kClientAddress,
				kUserAgentOrig,
				kOSVersion,
				kSessionID,
			},
		},
		{
			name: "strip_pii with explicit actor_id_mode raw still omits PII-bearing standard attributes",
			cfg: ProcessorConfig{
				Mode:        "tenant",
				StripPII:    true,
				ActorIDMode: "raw",
			},
			want: map[string]string{
				kOSName: "macOS",
			},
			forbidden: []string{
				kUserID,
				kUserHash,
				kUserFullName,
				kUserEmail,
				kClientAddress,
				kUserAgentOrig,
				kOSVersion,
				kSessionID,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proc := NewProcessor(tc.cfg)
			dec, err := proc.Process(humanEvent, observed)
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if !dec.Admitted || dec.Record == nil {
				t.Fatalf("expected admitted record, got %+v", dec)
			}
			attrs := attrMap(dec.Record.Attributes)
			for k, wantVal := range tc.want {
				if got := attrs[k]; got != wantVal {
					t.Errorf("%s = %q, want %q", k, got, wantVal)
				}
			}
			for _, k := range tc.forbidden {
				if got, exists := attrs[k]; exists {
					t.Errorf("forbidden attribute %s emitted with value %q", k, got)
				}
			}
			if tc.cfg.ActorIDMode == "hmac" || tc.cfg.ActorIDMode == "omit" {
				for _, a := range dec.Record.Attributes {
					if strings.HasPrefix(a.Key, "user.") && strings.Contains(a.Value, "USR_RAW_CANARY_42") {
						t.Errorf("raw actor ID leaked into %s=%q", a.Key, a.Value)
					}
				}
			}
			if strings.Contains(attrs[kUserAgentOrig], "op_o_c_SECRET_TOKEN_CANARY") {
				t.Errorf("secret token leaked into %s=%q", kUserAgentOrig, attrs[kUserAgentOrig])
			}
		})
	}

	// Non-human actors must NEVER emit any user.* attribute, while keeping client/os/ua/session.
	nonHumanTypes := []string{"service-account", "oauth-app", "system", "unknown-bot"}
	for _, actorType := range nonHumanTypes {
		t.Run("non-human actor "+actorType+" never emits user.*", func(t *testing.T) {
			raw := json.RawMessage(fmt.Sprintf(`{
				"id": "EVT_NONHUMAN_%s",
				"create_time": "2026-12-24T11:59:00Z",
				"insert_time": "2026-12-24T11:59:05Z",
				"category": "vault-item-usage",
				"action": "vault-item.fetch",
				"actor": {"type": %q, "id": "NONHUMAN_ID_1", "name": "Automation Principal", "email": "bot@example.com"},
				"context": {
					"origin": "1Password CLI",
					"os": {"name": "Linux", "version": "6.12"},
					"location": {"ip_address": "198.51.100.20"},
					"session": {"id": "SESS_BOT_1"},
					"user_agent": "op/2.30.0"
				},
				"targets": [{"type": "vault", "id": "VLT_1", "vault": {"id": "VLT_1", "type": "U"}}],
				"outcome": {"result": "success"}
			}`, actorType, actorType))

			proc := NewProcessor(ProcessorConfig{
				Mode:          "tenant",
				StripPII:      false,
				ActorIDMode:   "raw",
				EmitActorHMAC: true,
				HMACKey:       hmacKey,
			})
			dec, err := proc.Process(raw, observed)
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			attrs := attrMap(dec.Record.Attributes)
			for _, a := range dec.Record.Attributes {
				if strings.HasPrefix(a.Key, "user.") {
					t.Errorf("non-human actor %q emitted forbidden %s=%q", actorType, a.Key, a.Value)
				}
			}
			if attrs[kClientAddress] != "198.51.100.20" {
				t.Errorf("%s = %q, want 198.51.100.20", kClientAddress, attrs[kClientAddress])
			}
			if attrs[kUserAgentOrig] != "op/2.30.0" {
				t.Errorf("%s = %q, want op/2.30.0", kUserAgentOrig, attrs[kUserAgentOrig])
			}
			if attrs[kOSName] != "Linux" || attrs[kOSVersion] != "6.12" {
				t.Errorf("os attrs = %q / %q", attrs[kOSName], attrs[kOSVersion])
			}
			if attrs[kSessionID] != "SESS_BOT_1" {
				t.Errorf("%s = %q, want SESS_BOT_1", kSessionID, attrs[kSessionID])
			}
		})
	}
}

func TestProcessorMetadataCapsAndOnePasswordPriority(t *testing.T) {
	hmacKey := bytes.Repeat([]byte{0x33}, 32)
	cat := stubCatalog{
		vaults: map[string]VaultMeta{"VLT_DENSE": {Name: "Dense Vault"}},
		items:  map[string]ItemMeta{"ITEM_DENSE": {Title: "Dense Item", Category: "API_CREDENTIAL", Tags: []string{"a", "b"}}},
	}
	proc := NewProcessor(ProcessorConfig{
		Mode:          "tenant",
		AccountAlias:  "org-dense",
		Vaults:        map[string]string{"VLT_DENSE": "dense"},
		StripPII:      false,
		ActorIDMode:   "raw",
		EmitActorHMAC: true,
		HMACKey:       hmacKey,
		Catalog:       cat,
	})
	observed := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	dense := json.RawMessage(`{
		"id": "EVT_DENSE_1",
		"create_time": "2026-12-24T11:59:00Z",
		"insert_time": "2026-12-24T11:59:05Z",
		"category": "vault-item-usage",
		"action": "vault-item.update",
		"correlation_id": "CORR_DENSE",
		"actor": {"type": "user", "id": "USR_DENSE", "name": "Dense User", "email": "dense@example.com"},
		"context": {
			"account": {"id": "ACCT_DENSE", "name": "Dense Org"},
			"origin": "1Password Web",
			"client": {"name": "web", "version": "1.2.3"},
			"os": {"name": "Linux", "version": "6.12"},
			"device": {"id": "DEV_DENSE", "model": "x86_64", "name": "dense-host"},
			"location": {"ip_address": "203.0.113.99", "city": "London", "region_code": "ENG", "latitude": 51.5, "longitude": -0.1},
			"session": {"id": "SESS_DENSE", "login_time": "2026-12-24T10:00:00Z"},
			"user_agent": "Mozilla/5.0 Dense"
		},
		"targets": [
			{"type": "vault", "id": "VLT_DENSE", "vault": {"id": "VLT_DENSE", "type": "U", "type_description": "user-created"}},
			{"type": "vault-item", "id": "ITEM_DENSE", "vault_item": {"id": "ITEM_DENSE", "version": 7}},
			{"type": "user", "id": "TGT_U", "user": {"id": "TGT_U", "name": "Target User", "email": "target@example.com"}},
			{"type": "device", "id": "TGT_D", "device": {"id": "TGT_D", "model": "iPhone"}},
			{"type": "delegated-session", "delegated_session": {"session_id": "DS1", "root_session_id": "RS1", "new_device_id": "ND1"}},
			{"type": "sign-in", "sign_in": {"stage": "verified"}},
			{"type": "api-access-token", "api_access_token": {"subject_type": "client", "subject_id": "CID_1"}}
		],
		"diff": {"type": "item-update", "old_value": {"blob": "` + strings.Repeat("x", 4096) + `"}, "new_value": {"blob": "` + strings.Repeat("y", 4096) + `"}},
		"outcome": {"result": "success", "reason": "ok"}
	}`)

	dec, err := proc.Process(dense, observed)
	if err != nil {
		t.Fatalf("Process dense: %v", err)
	}
	if len(dec.Record.Attributes) > maxMetadataEntries {
		t.Fatalf("attribute count = %d, exceeds cap %d", len(dec.Record.Attributes), maxMetadataEntries)
	}
	totalBytes := 0
	seenStandard := false
	for _, a := range dec.Record.Attributes {
		totalBytes += len(a.Key) + len(a.Value)
		if strings.HasPrefix(a.Key, "geo.") {
			t.Errorf("unexpected geo attribute emitted: %s=%q", a.Key, a.Value)
		}
		if strings.HasPrefix(a.Key, "onepassword.") {
			if seenStandard {
				t.Errorf("onepassword attribute %s appeared after standard OTel attribute", a.Key)
			}
		} else {
			seenStandard = true
		}
	}
	if totalBytes > maxMetadataBytes {
		t.Fatalf("attribute bytes = %d, exceeds cap %d", totalBytes, maxMetadataBytes)
	}
	if !seenStandard {
		t.Fatalf("expected standard OTel attributes on dense event")
	}

	// Verify attrBuilder itself strictly enforces both entry and byte caps.
	bEntries := newAttrBuilder(false)
	for i := range maxMetadataEntries + 25 {
		bEntries.add(fmt.Sprintf("k%03d", i), "v")
	}
	if len(bEntries.attrs) != maxMetadataEntries {
		t.Fatalf("attrBuilder entry cap = %d, want %d", len(bEntries.attrs), maxMetadataEntries)
	}

	bBytes := newAttrBuilder(false)
	bigVal := strings.Repeat("a", maxFullAttrLen)
	for i := range maxMetadataEntries {
		bBytes.add(fmt.Sprintf("key_%03d", i), bigVal)
	}
	if bBytes.bytes > maxMetadataBytes {
		t.Fatalf("attrBuilder byte cap = %d, exceeds %d", bBytes.bytes, maxMetadataBytes)
	}
}

func TestDecodeHeader(t *testing.T) {
	wantTS := time.Date(2026, 12, 24, 12, 34, 56, 789000000, time.UTC)

	t.Run("valid header with nested fields", func(t *testing.T) {
		raw := json.RawMessage(`{
			"id": "EVT_HDR_1",
			"insert_time": "2026-12-24T12:34:56.789Z",
			"category": "vault-item-usage",
			"actor": {"type": "service-account", "id": "SA_1"}
		}`)
		hdr, err := DecodeHeader(raw)
		if err != nil {
			t.Fatalf("DecodeHeader: %v", err)
		}
		if hdr.EventID != "EVT_HDR_1" {
			t.Fatalf("EventID = %q, want EVT_HDR_1", hdr.EventID)
		}
		if !hdr.InsertTime.Equal(wantTS) {
			t.Fatalf("InsertTime = %s, want %s", hdr.InsertTime, wantTS)
		}
	})

	t.Run("trims whitespace on id and insert_time", func(t *testing.T) {
		raw := json.RawMessage(`{"id":"  EVT_TRIM_1 \t ","insert_time":" 2026-12-24T13:34:56.789+01:00 "}`)
		hdr, err := DecodeHeader(raw)
		if err != nil {
			t.Fatalf("DecodeHeader: %v", err)
		}
		if hdr.EventID != "EVT_TRIM_1" {
			t.Fatalf("EventID = %q, want EVT_TRIM_1", hdr.EventID)
		}
		if !hdr.InsertTime.Equal(wantTS) {
			t.Fatalf("InsertTime = %s, want %s", hdr.InsertTime, wantTS)
		}
	})

	t.Run("whitespace-only id becomes empty", func(t *testing.T) {
		raw := json.RawMessage(`{"id":"   ","insert_time":"2026-12-24T12:34:56.789Z"}`)
		hdr, err := DecodeHeader(raw)
		if err != nil {
			t.Fatalf("DecodeHeader: %v", err)
		}
		if hdr.EventID != "" {
			t.Fatalf("EventID = %q, want empty", hdr.EventID)
		}
		if !hdr.InsertTime.Equal(wantTS) {
			t.Fatalf("InsertTime = %s, want %s", hdr.InsertTime, wantTS)
		}
	})

	t.Run("missing or invalid insert_time leaves zero time without error", func(t *testing.T) {
		for _, raw := range []json.RawMessage{
			json.RawMessage(`{"id":"EVT_NO_TS"}`),
			json.RawMessage(`{"id":"EVT_EMPTY_TS","insert_time":""}`),
			json.RawMessage(`{"id":"EVT_BAD_TS","insert_time":"not-a-timestamp"}`),
		} {
			hdr, err := DecodeHeader(raw)
			if err != nil {
				t.Fatalf("DecodeHeader(%s) unexpected error: %v", raw, err)
			}
			if !hdr.InsertTime.IsZero() {
				t.Fatalf("DecodeHeader(%s) InsertTime = %s, want zero", raw, hdr.InsertTime)
			}
		}
	})

	t.Run("malformed JSON or wrong field types fail", func(t *testing.T) {
		for _, raw := range []json.RawMessage{
			json.RawMessage(`{"id":`),
			json.RawMessage(`"not-an-object"`),
			json.RawMessage(`{"id":12345,"insert_time":"2026-12-24T12:34:56Z"}`),
			json.RawMessage(`{"id":"EVT_BAD_TYPE","insert_time":12345}`),
		} {
			if _, err := DecodeHeader(raw); err == nil {
				t.Fatalf("DecodeHeader(%s) expected error, got nil", raw)
			}
		}
	})
}

func TestProcessorV3MissingWireFieldsAndStrictIsolation(t *testing.T) {
	observed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	signInAndLinkedAccountRaw := json.RawMessage(`{
		"id": "EVT_V3_SIGNIN_1",
		"create_time": "2026-12-26T11:59:00Z",
		"insert_time": "2026-12-26T11:59:05Z",
		"category": "sign-in",
		"action": "sign-in.evaluate",
		"actor": {
			"type": "oauth-app",
			"id": "OAUTH_APP_SYNTH_1",
			"linked_account": {
				"domain": "example.1password.com",
				"id": "ACCT_LINKED_1",
				"name": "Example Org",
				"state": "A",
				"state_description": "active",
				"type": "B",
				"type_description": "business"
			}
		},
		"context": {"origin": "API"},
		"targets": [
			{
				"type": "sign-in",
				"id": "",
				"sign_in": {
					"stage": "mfa",
					"firewall_rule_type": "ip-allowlist",
					"firewall_rule_value": "203.0.113.0/24"
				}
			}
		],
		"outcome": {"result": "failure", "reason": "firewall-blocked"}
	}`)

	deviceTargetRaw := json.RawMessage(`{
		"id": "EVT_V3_DEVICE_1",
		"create_time": "2026-12-26T11:59:10Z",
		"insert_time": "2026-12-26T11:59:15Z",
		"category": "device",
		"action": "device.update",
		"actor": {"type": "user", "id": "USR_SYNTH_1", "name": "Synthetic User"},
		"context": {"origin": "Admin Console"},
		"targets": [
			{
				"type": "device",
				"id": "DEV_TGT_1",
				"device": {
					"id": "DEV_TGT_1",
					"model": "Workstation1,1",
					"name": "workstation-alpha"
				}
			}
		],
		"outcome": {"result": "success"}
	}`)

	t.Run("full mode retains linked_account descriptions, sign_in firewall fields, and device target name", func(t *testing.T) {
		proc := NewProcessor(ProcessorConfig{
			Mode:            "tenant",
			IgnoreSelfOAuth: true,
			StripPII:        false,
			ActorIDMode:     "raw",
		})

		decSignIn, err := proc.Process(signInAndLinkedAccountRaw, observed)
		if err != nil {
			t.Fatalf("Process signInAndLinkedAccountRaw: %v", err)
		}
		if !decSignIn.Admitted || decSignIn.Record == nil {
			t.Fatalf("expected admitted sign-in event, got %+v", decSignIn)
		}

		var bodySignIn map[string]any
		if err := json.Unmarshal([]byte(decSignIn.Record.Body), &bodySignIn); err != nil {
			t.Fatalf("unmarshal full sign-in body: %v", err)
		}
		actor, _ := bodySignIn["actor"].(map[string]any)
		linked, _ := actor["linked_account"].(map[string]any)
		if linked["state_description"] != "active" {
			t.Errorf("actor.linked_account.state_description = %v, want %q", linked["state_description"], "active")
		}
		if linked["type_description"] != "business" {
			t.Errorf("actor.linked_account.type_description = %v, want %q", linked["type_description"], "business")
		}

		targets, _ := bodySignIn["targets"].([]any)
		if len(targets) != 1 {
			t.Fatalf("targets length = %d, want 1", len(targets))
		}
		firstTarget, _ := targets[0].(map[string]any)
		signIn, _ := firstTarget["sign_in"].(map[string]any)
		if signIn["firewall_rule_type"] != "ip-allowlist" {
			t.Errorf("targets[0].sign_in.firewall_rule_type = %v, want %q", signIn["firewall_rule_type"], "ip-allowlist")
		}
		if signIn["firewall_rule_value"] != "203.0.113.0/24" {
			t.Errorf("targets[0].sign_in.firewall_rule_value = %v, want %q", signIn["firewall_rule_value"], "203.0.113.0/24")
		}

		decDevice, err := proc.Process(deviceTargetRaw, observed)
		if err != nil {
			t.Fatalf("Process deviceTargetRaw: %v", err)
		}
		if !decDevice.Admitted || decDevice.Record == nil {
			t.Fatalf("expected admitted device event, got %+v", decDevice)
		}

		var bodyDevice map[string]any
		if err := json.Unmarshal([]byte(decDevice.Record.Body), &bodyDevice); err != nil {
			t.Fatalf("unmarshal full device body: %v", err)
		}
		devTargets, _ := bodyDevice["targets"].([]any)
		if len(devTargets) != 1 {
			t.Fatalf("device targets length = %d, want 1", len(devTargets))
		}
		devTarget0, _ := devTargets[0].(map[string]any)
		devObj, _ := devTarget0["device"].(map[string]any)
		if devObj["name"] != "workstation-alpha" {
			t.Errorf("targets[0].device.name = %v, want %q", devObj["name"], "workstation-alpha")
		}

		attrs := attrMap(decDevice.Record.Attributes)
		if attrs["onepassword.target.name"] != "workstation-alpha" {
			t.Errorf("onepassword.target.name = %q, want %q", attrs["onepassword.target.name"], "workstation-alpha")
		}
		if attrs["onepassword.target.device_model"] != "Workstation1,1" {
			t.Errorf("onepassword.target.device_model = %q, want %q", attrs["onepassword.target.device_model"], "Workstation1,1")
		}
	})

	t.Run("strict mode omits firewall_rule_type, firewall_rule_value, linked_account, and device name while keeping sign_in stage", func(t *testing.T) {
		proc := NewProcessor(ProcessorConfig{
			Mode:            "tenant",
			IgnoreSelfOAuth: true,
			StripPII:        true,
			ActorIDMode:     "omit",
		})

		for _, tc := range []struct {
			name     string
			raw      json.RawMessage
			wantAttr map[string]string
			canaries []string
		}{
			{
				name: "sign-in firewall rule values stripped",
				raw:  signInAndLinkedAccountRaw,
				wantAttr: map[string]string{
					"onepassword.sign_in.stage": "mfa",
				},
				canaries: []string{
					"ip-allowlist",
					"203.0.113.0/24",
					"firewall_rule_type",
					"firewall_rule_value",
					"example.1password.com",
					"Example Org",
					"ACCT_LINKED_1",
				},
			},
			{
				name: "device target name and model stripped",
				raw:  deviceTargetRaw,
				canaries: []string{
					"workstation-alpha",
					"Workstation1,1",
					"DEV_TGT_1",
					"Synthetic User",
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dec, err := proc.Process(tc.raw, observed)
				if err != nil {
					t.Fatalf("Process: %v", err)
				}
				if !dec.Admitted || dec.Record == nil {
					t.Fatalf("expected admitted event, got %+v", dec)
				}
				attrs := attrMap(dec.Record.Attributes)
				for k, wantVal := range tc.wantAttr {
					if attrs[k] != wantVal {
						t.Errorf("%s = %q, want %q", k, attrs[k], wantVal)
					}
				}
				var dump strings.Builder
				dump.WriteString(dec.Record.Body)
				for _, a := range dec.Record.Attributes {
					dump.WriteString(" ")
					dump.WriteString(a.Key)
					dump.WriteString("=")
					dump.WriteString(a.Value)
				}
				out := dump.String()
				for _, c := range tc.canaries {
					if strings.Contains(out, c) {
						t.Errorf("strict mode leaked canary %q in %s", c, out)
					}
				}
			})
		}
	})
}

func TestProcessorStrictRetainsNestedTargetIDs(t *testing.T) {
	proc := NewProcessor(ProcessorConfig{StripPII: true})
	observed := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// Use the wrong JSON type for excluded fields so decoding them as strings,
	// even if they are later redacted, would reject an otherwise usable event.
	for _, tc := range []struct {
		name   string
		target string
		wantID string
	}{
		{
			name:   "group",
			target: `{"type":"group","group":{"id":"GROUP_SYNTH_1","name":["CANARY_GROUP_NAME"]}}`,
			wantID: "GROUP_SYNTH_1",
		},
		{
			name:   "account",
			target: `{"type":"account","account":{"id":"ACCOUNT_SYNTH_1","name":["CANARY_ACCOUNT_NAME"],"domain":["CANARY_ACCOUNT_DOMAIN"]}}`,
			wantID: "ACCOUNT_SYNTH_1",
		},
		{
			name:   "oauth-application",
			target: `{"type":"oauth-application","oauth_application":{"id":"OAUTH_APP_SYNTH_1","name":["CANARY_OAUTH_NAME"]}}`,
			wantID: "OAUTH_APP_SYNTH_1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(fmt.Sprintf(`{
				"id": "EVT_TARGET_SYNTH_1",
				"insert_time": "2026-12-26T11:59:05Z",
				"targets": [%s],
				"outcome": {"result": "success"}
			}`, tc.target))
			dec, err := proc.Process(raw, observed)
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			if !dec.Admitted || dec.Record == nil {
				t.Fatalf("expected admitted event, got %+v", dec)
			}
			if got := attrMap(dec.Record.Attributes)["onepassword.target.id"]; got != tc.wantID {
				t.Errorf("onepassword.target.id = %q, want %q", got, tc.wantID)
			}
			if strings.Contains(dec.Record.Body, "CANARY_") {
				t.Error("strict mode leaked a target canary in the log body")
			}
			for _, attr := range dec.Record.Attributes {
				if strings.Contains(attr.Value, "CANARY_") {
					t.Errorf("strict mode leaked a target canary in %s", attr.Key)
				}
			}
		})
	}
}

func collectStructJSONTags(t reflect.Type, parentPath string, out map[string]map[string]struct{}) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	if out[parentPath] == nil {
		out[parentPath] = make(map[string]struct{})
	}
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			if f.Anonymous {
				collectStructJSONTags(f.Type, parentPath, out)
				continue
			}
			name = f.Name
		}
		out[parentPath][name] = struct{}{}

		childPath := name
		if parentPath != "" {
			childPath = parentPath + "." + name
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch ft.Kind() {
		case reflect.Slice:
			if ft.Elem().Kind() == reflect.Uint8 {
				continue
			}
			elem := ft.Elem()
			for elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			if elem.Kind() == reflect.Struct {
				collectStructJSONTags(elem, childPath+"[]", out)
			}
		case reflect.Struct:
			if ft != reflect.TypeFor[time.Time]() {
				collectStructJSONTags(ft, childPath, out)
			}
		}
	}
}

func TestFullEventJSONTagsMatchKnownFieldKeys(t *testing.T) {
	actual := make(map[string]map[string]struct{})
	collectStructJSONTags(reflect.TypeFor[FullEvent](), "", actual)

	known := onepassword.KnownFieldKeysByParent()
	if len(known) == 0 {
		t.Fatal("KnownFieldKeysByParent returned empty map")
	}
	for parent, wantKeys := range known {
		gotKeys, ok := actual[parent]
		if !ok {
			t.Errorf("knownFieldKeysByParent parent %q has no matching struct in FullEvent", parent)
			continue
		}
		for _, key := range wantKeys {
			if _, exists := gotKeys[key]; !exists {
				t.Errorf("knownFieldKeysByParent[%q] key %q has no matching JSON tag in FullEvent", parent, key)
			}
		}
	}

	// Strict structural decode must keep targets[].sign_in limited to stage so
	// firewall rule values are never decoded into Go memory when strip_pii is enabled.
	strictTags := make(map[string]map[string]struct{})
	collectStructJSONTags(reflect.TypeFor[strictRawEvent](), "", strictTags)
	strictSignInKeys := strictTags["targets[].sign_in"]
	if len(strictSignInKeys) != 1 {
		t.Fatalf("strictRawEvent targets[].sign_in JSON tags = %v, want only stage", strictSignInKeys)
	}
	if _, ok := strictSignInKeys["stage"]; !ok {
		t.Fatalf("strictRawEvent targets[].sign_in missing stage tag: %v", strictSignInKeys)
	}
}
