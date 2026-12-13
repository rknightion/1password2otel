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
	attrs2 := attrMap(dec2.Record.Attributes)
	if val, ok := attrs2["onepassword.item.category"]; ok {
		t.Fatalf("strict StripPII must reject free-form custom item.category, got %q", val)
	}
}
