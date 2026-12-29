package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rknightion/1password2otel/internal/eventcategory"
)

const (
	// EventNameAudit is the OTLP LogRecord EventName for 1Password audit events.
	EventNameAudit = "onepassword.audit.event"

	// Severity values matching OTLP SeverityNumber enum.
	SeverityInfo  int32 = 9
	SeverityWarn  int32 = 13
	SeverityError int32 = 17

	// Loki structured metadata defensive caps (below Loki's 64 KiB / 128-entry hard limits).
	maxMetadataBytes   = 60 * 1024
	maxMetadataEntries = 100

	maxStrictAttrLen = 256
	maxFullAttrLen   = 1024
	maxStrictBodyLen = 512
	maxFullBodyLen   = 128 * 1024

	maxPastClamp   = time.Hour
	maxFutureClamp = 5 * time.Minute
)

var (
	secretTokenPattern = regexp.MustCompile(`(?i)\b(?:op_o_c_[A-Za-z0-9._-]+|ops_[A-Za-z0-9._-]+|Bearer\s+[A-Za-z0-9._+/=-]{8,})`)
	emailPattern       = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ipv4Pattern        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Pattern        = regexp.MustCompile(`\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b`)
)

// ProcessorConfig controls scope filtering, redaction, and HMAC correlation.
type ProcessorConfig struct {
	Mode                   string
	AccountAlias           string
	ClientID               string
	Vaults                 map[string]string
	ServiceAccounts        map[string]string
	IncludeSALifecycle     bool
	ControlPlaneCategories []string
	IgnoreSelfOAuth        bool
	StripPII               bool
	ActorIDMode            string // "raw" | "hmac" | "omit"
	EmitActorHMAC          bool
	HMACKey                []byte
	Catalog                Catalog
	// EnrichPersonalVaults allows catalog enrichment of events in
	// Personal/Employee vaults (vault.type "P"), which is skipped by default.
	EnrichPersonalVaults bool
}

// Processor decodes, filters, redacts, and converts raw Events API v3 JSON
// objects into OTLP-ready LogRecords.
type Processor struct {
	cfg             ProcessorConfig
	clientID        string
	controlPlaneSet map[string]struct{}
}

// NewProcessor constructs a Processor from validated configuration.
func NewProcessor(cfg ProcessorConfig) *Processor {
	cp := make(map[string]struct{}, len(cfg.ControlPlaneCategories))
	for _, cat := range cfg.ControlPlaneCategories {
		cp[strings.ToLower(strings.TrimSpace(cat))] = struct{}{}
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "tenant"
	}
	cfg.Mode = mode
	if cfg.ActorIDMode == "" {
		if cfg.StripPII {
			cfg.ActorIDMode = "omit"
		} else {
			cfg.ActorIDMode = "raw"
		}
	}
	return &Processor{
		cfg:             cfg,
		clientID:        strings.TrimSpace(cfg.ClientID),
		controlPlaneSet: cp,
	}
}

// EventHeader holds the event identity and insertion timestamp extracted before
// full event decoding and projection.
type EventHeader struct {
	EventID    string
	InsertTime time.Time
}

// DecodeHeader extracts the event ID and insertion timestamp from one raw
// Events API v3 JSON record so callers can check deduplication state before
// full decoding and projection.
func DecodeHeader(raw json.RawMessage) (EventHeader, error) {
	var wire struct {
		ID         string `json:"id"`
		InsertTime string `json:"insert_time"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return EventHeader{}, fmt.Errorf("events: decode event header: %w", err)
	}
	insertTime, _ := parseRFC3339(wire.InsertTime)
	return EventHeader{
		EventID:    strings.TrimSpace(wire.ID),
		InsertTime: insertTime,
	}, nil
}

// Process decodes one raw Events API v3 JSON record, applies scope and privacy
// rules, and returns either an exclusion decision or a ready-to-export LogRecord.
func (p *Processor) Process(raw json.RawMessage, observedAt time.Time) (Decision, error) {
	ev, err := p.decode(raw)
	if err != nil {
		return Decision{}, err
	}

	insertTime, hasInsert := parseRFC3339(ev.InsertTime)
	createTime, hasCreate := parseRFC3339(ev.CreateTime)

	cat, kind := eventcategory.Classify(ev.Category)
	metricCat := cat
	if kind == eventcategory.Unknown {
		metricCat = "other"
	}
	eval := p.evaluateScope(ev, cat, kind)
	if !eval.admitted {
		return Decision{
			EventID:    strings.TrimSpace(ev.ID),
			InsertTime: insertTime,
			MetricCat:  metricCat,
			Admitted:   false,
			DropReason: eval.dropReason,
		}, nil
	}

	rec := p.project(ev, eval, metricCat, insertTime, hasInsert, createTime, hasCreate, observedAt.UTC())
	return Decision{
		EventID:    rec.EventID,
		InsertTime: insertTime,
		MetricCat:  metricCat,
		Admitted:   true,
		Record:     rec,
	}, nil
}

func (p *Processor) decode(raw json.RawMessage) (*FullEvent, error) {
	if !p.cfg.StripPII {
		var ev FullEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, fmt.Errorf("events: decode full event: %w", err)
		}
		return &ev, nil
	}

	// Strict structural decode: disallowed PII and diff values are never decoded into Go memory.
	var sev strictRawEvent
	if err := json.Unmarshal(raw, &sev); err != nil {
		return nil, fmt.Errorf("events: decode strict event: %w", err)
	}

	ev := &FullEvent{
		ID:            sev.ID,
		CreateTime:    sev.CreateTime,
		InsertTime:    sev.InsertTime,
		Category:      sev.Category,
		Action:        sev.Action,
		CorrelationID: sev.CorrelationID,
		Actor: FullActor{
			Type: sev.Actor.Type,
			ID:   sev.Actor.ID,
		},
		Context: FullContext{
			Origin: sev.Context.Origin,
		},
		Outcome: sev.Outcome,
	}
	if sev.Context.Client != nil {
		ev.Context.Client = &ContextClient{Name: sev.Context.Client.Name}
	}
	if sev.Context.OS != nil {
		ev.Context.OS = &ContextOS{Name: sev.Context.OS.Name}
	}
	if sev.Diff != nil {
		ev.Diff = &FullDiff{Type: sev.Diff.Type}
	}
	if len(sev.Targets) > 0 {
		ev.Targets = make([]Target, 0, len(sev.Targets))
		for _, st := range sev.Targets {
			t := Target{
				Type:      st.Type,
				ID:        st.ID,
				Vault:     st.Vault,
				VaultItem: st.VaultItem,
			}
			if st.Group != nil {
				t.Group = &GroupTarget{ID: st.Group.ID}
			}
			if st.Account != nil {
				t.Account = &AccountTarget{ID: st.Account.ID}
			}
			if st.SignIn != nil {
				t.SignIn = &SignInTarget{Stage: st.SignIn.Stage}
			}
			if st.OAuthApplication != nil {
				t.OAuthApplication = &OAuthAppTarget{ID: st.OAuthApplication.ID}
			}
			if st.APIAccessToken != nil {
				t.APIAccessToken = &APIAccessTokenTarget{
					SubjectID:   st.APIAccessToken.SubjectID,
					SubjectType: st.APIAccessToken.SubjectType,
				}
			}
			if st.ServiceAccount != nil {
				t.ServiceAccount = &ServiceAccountTarget{ID: st.ServiceAccount.ID}
			}
			ev.Targets = append(ev.Targets, t)
		}
	}
	return ev, nil
}

func (p *Processor) project(
	ev *FullEvent,
	eval scopeEval,
	metricCat string,
	insertTime time.Time,
	hasInsert bool,
	createTime time.Time,
	hasCreate bool,
	observedAt time.Time,
) *LogRecord {
	actionGroup := NormalizeActionGroup(ev.Action)
	actorType := NormalizeActorType(ev.Actor.Type)
	outcome := NormalizeOutcome(ev.Outcome.Result)

	ts, clamped := clampTimestamp(insertTime, hasInsert, observedAt)
	sevNum, sevText := severityForOutcome(outcome)

	// Extract primary item, sign-in stage, and non-vault target metadata.
	var itemID string
	var itemVersion int
	var signInStage string
	var primaryTargetType string
	var primaryTargetID string
	var primaryTargetName string
	var primaryTargetEmail string
	var primaryTargetDeviceModel string
	var delegatedSessionID string
	var delegatedRootSessionID string
	var delegatedNewDeviceID string
	var tokenSubjectType string
	var tokenSubjectID string
	for _, t := range ev.Targets {
		tt := strings.ToLower(strings.TrimSpace(t.Type))
		if tt != "vault" && primaryTargetType == "" && tt != "" {
			primaryTargetType = tt
			primaryTargetID = extractTargetID(t, p.cfg.StripPII)
			primaryTargetName = extractTargetName(t, p.cfg.StripPII)
		}
		if t.VaultItem != nil {
			if itemID == "" {
				itemID = strings.TrimSpace(t.VaultItem.ID)
				itemVersion = t.VaultItem.Version
			}
		} else if tt == "vault-item" && itemID == "" {
			itemID = strings.TrimSpace(t.ID)
		}
		if t.SignIn != nil && signInStage == "" {
			signInStage = strings.TrimSpace(t.SignIn.Stage)
		}
		if !p.cfg.StripPII {
			if t.User != nil && primaryTargetEmail == "" {
				primaryTargetEmail = strings.TrimSpace(t.User.Email)
			}
			if t.Device != nil && primaryTargetDeviceModel == "" {
				primaryTargetDeviceModel = strings.TrimSpace(t.Device.Model)
			}
			if t.DelegatedSession != nil && delegatedSessionID == "" {
				delegatedSessionID = strings.TrimSpace(t.DelegatedSession.SessionID)
				delegatedRootSessionID = strings.TrimSpace(t.DelegatedSession.RootSessionID)
				delegatedNewDeviceID = strings.TrimSpace(t.DelegatedSession.NewDeviceID)
			}
		}
		if t.APIAccessToken != nil && tokenSubjectType == "" {
			tokenSubjectType = strings.TrimSpace(t.APIAccessToken.SubjectType)
			tokenSubjectID = strings.TrimSpace(t.APIAccessToken.SubjectID)
		}
	}

	b := newAttrBuilder(p.cfg.StripPII)
	b.add("onepassword.event.id", ev.ID)
	b.add("onepassword.category", ev.Category)
	b.add("onepassword.action", ev.Action)
	b.add("onepassword.action_group", actionGroup)
	b.add("onepassword.actor.type", actorType)
	b.add("onepassword.outcome.result", outcome)
	b.add("onepassword.outcome.reason", ev.Outcome.Reason)
	b.add("onepassword.create_time", ev.CreateTime)
	b.add("onepassword.insert_time", ev.InsertTime)
	if clamped {
		b.add("onepassword.timestamp_clamped", "true")
	}
	if p.cfg.AccountAlias != "" {
		b.add("onepassword.account.alias", p.cfg.AccountAlias)
	}
	b.add("onepassword.correlation_id", ev.CorrelationID)

	// Actor ID and Day-1 keyed HMAC-SHA256 correlation.
	actorID := strings.TrimSpace(ev.Actor.ID)
	var actorHMAC string
	if actorID != "" {
		if len(p.cfg.HMACKey) > 0 && (p.cfg.ActorIDMode == "hmac" || p.cfg.EmitActorHMAC) {
			actorHMAC = HMACActorID(p.cfg.HMACKey, actorID)
		}
		if p.cfg.StripPII {
			// In strip_pii mode, raw actor.id is allowed only for allowlisted service accounts
			// (or if operator explicitly chose actor_id_mode=raw).
			switch {
			case eval.actorInAllowlist:
				b.add("onepassword.actor.id", actorID)
			case p.cfg.ActorIDMode == "raw":
				b.add("onepassword.actor.id", actorID)
			case p.cfg.ActorIDMode == "hmac" && actorHMAC != "":
				b.add("onepassword.actor.id", actorHMAC)
			}
		} else {
			switch p.cfg.ActorIDMode {
			case "raw":
				b.add("onepassword.actor.id", actorID)
			case "hmac":
				if actorHMAC != "" {
					b.add("onepassword.actor.id", actorHMAC)
				}
			case "omit":
				if eval.actorInAllowlist {
					b.add("onepassword.actor.id", actorID)
				}
			}
		}
		if p.cfg.EmitActorHMAC && actorHMAC != "" {
			b.add("onepassword.actor.hmac", actorHMAC)
		}
	}
	if eval.principalAlias != "" {
		b.add("onepassword.principal.alias", eval.principalAlias)
	}

	// Vault, item, and target structural attributes.
	if eval.primaryVaultID != "" {
		b.add("onepassword.vault.id", eval.primaryVaultID)
	}
	if eval.primaryVaultType != "" {
		b.add("onepassword.vault.type", eval.primaryVaultType)
	}
	if eval.primaryVaultDesc != "" {
		b.add("onepassword.vault.type_description", eval.primaryVaultDesc)
	}
	if eval.vaultAlias != "" {
		b.add("onepassword.vault.alias", eval.vaultAlias)
	}

	// Optional non-secret vault and item metadata enrichment (log metadata only;
	// out-of-scope vaults are never enriched, and Personal/Employee vaults only
	// when EnrichPersonalVaults is set).
	// In privacy.strip_pii mode, free-form catalog strings (vault names, item
	// titles, tags) are omitted because they may contain human names; only known
	// categorical item categories are retained.
	canEnrich := p.cfg.Catalog != nil && !eval.vaultOutOfScope && (p.cfg.EnrichPersonalVaults || !eval.hasPersonalVault)
	if canEnrich && !eval.hasPersonalVault && !p.cfg.StripPII && eval.primaryVaultID != "" {
		if vMeta, ok := p.cfg.Catalog.LookupVault(eval.primaryVaultID); ok {
			b.add("onepassword.vault.name", vMeta.Name)
		}
	}
	if itemID != "" {
		if eval.vaultOutOfScope && p.cfg.StripPII {
			b.add("onepassword.item.id", "out_of_scope")
		} else {
			b.add("onepassword.item.id", itemID)
			if itemVersion > 0 {
				b.add("onepassword.item.version", strconv.Itoa(itemVersion))
			}
			if canEnrich {
				if iMeta, ok := p.cfg.Catalog.LookupItem(itemID); ok {
					if p.cfg.StripPII {
						b.add("onepassword.item.category", strictItemCategory(iMeta.Category))
					} else {
						b.add("onepassword.item.title", iMeta.Title)
						b.add("onepassword.item.category", iMeta.Category)
						if len(iMeta.Tags) > 0 {
							b.add("onepassword.item.tags", strings.Join(iMeta.Tags, ","))
						}
					}
				}
			}
		}
	}
	if primaryTargetType != "" {
		b.add("onepassword.target.type", primaryTargetType)
	}
	if primaryTargetID != "" && primaryTargetType != "vault-item" {
		b.add("onepassword.target.id", primaryTargetID)
	}
	if primaryTargetName != "" {
		b.add("onepassword.target.name", primaryTargetName)
	}
	if primaryTargetEmail != "" {
		b.add("onepassword.target.email", primaryTargetEmail)
	}
	if primaryTargetDeviceModel != "" {
		b.add("onepassword.target.device_model", primaryTargetDeviceModel)
	}
	if delegatedSessionID != "" {
		b.add("onepassword.delegated_session.id", delegatedSessionID)
	}
	if delegatedRootSessionID != "" {
		b.add("onepassword.delegated_session.root_session_id", delegatedRootSessionID)
	}
	if delegatedNewDeviceID != "" {
		b.add("onepassword.delegated_session.new_device_id", delegatedNewDeviceID)
	}
	if tokenSubjectType != "" {
		b.add("onepassword.token.subject_type", tokenSubjectType)
	}
	if tokenSubjectID != "" {
		b.add("onepassword.token.subject_id", tokenSubjectID)
	}
	if len(ev.Targets) > 1 {
		b.add("onepassword.target.count", strconv.Itoa(len(ev.Targets)))
	}
	if signInStage != "" {
		b.add("onepassword.sign_in.stage", signInStage)
	}

	// Structural context attributes (safe in both modes).
	b.add("onepassword.context.origin", ev.Context.Origin)
	if ev.Context.Client != nil {
		b.add("onepassword.client.name", ev.Context.Client.Name)
	}
	if ev.Context.OS != nil {
		b.add("onepassword.os.name", ev.Context.OS.Name)
	}
	if ev.Diff != nil {
		b.add("onepassword.diff.type", ev.Diff.Type)
		if !p.cfg.StripPII {
			b.add("onepassword.diff.old", compactJSONString(ev.Diff.OldValue))
			b.add("onepassword.diff.new", compactJSONString(ev.Diff.NewValue))
		}
	}

	// Full-data SIEM attributes (default when privacy.strip_pii == false).
	if !p.cfg.StripPII {
		b.add("onepassword.actor.name", ev.Actor.Name)
		b.add("onepassword.actor.email", ev.Actor.Email)
		if ev.Context.Account != nil {
			b.add("onepassword.account.id", ev.Context.Account.ID)
			b.add("onepassword.account.name", ev.Context.Account.Name)
		}
		if ev.Context.Client != nil {
			b.add("onepassword.client.version", ev.Context.Client.Version)
		}
		if ev.Context.OS != nil {
			b.add("onepassword.os.version", ev.Context.OS.Version)
		}
		if ev.Context.Device != nil {
			b.add("onepassword.device.id", ev.Context.Device.ID)
			b.add("onepassword.device.model", ev.Context.Device.Model)
			b.add("onepassword.device.name", ev.Context.Device.Name)
		}
		if ev.Context.Location != nil {
			b.add("onepassword.location.ip_address", ev.Context.Location.IPAddress)
			b.add("onepassword.location.city", ev.Context.Location.City)
			b.add("onepassword.location.region_code", ev.Context.Location.RegionCode)
			if ev.Context.Location.Latitude != nil {
				b.add("onepassword.location.latitude", strconv.FormatFloat(*ev.Context.Location.Latitude, 'f', 6, 64))
			}
			if ev.Context.Location.Longitude != nil {
				b.add("onepassword.location.longitude", strconv.FormatFloat(*ev.Context.Location.Longitude, 'f', 6, 64))
			}
		}
		if ev.Context.Session != nil {
			b.add("onepassword.session.id", ev.Context.Session.ID)
			b.add("onepassword.session.login_time", ev.Context.Session.LoginTime)
		}
		b.add("onepassword.user_agent", ev.Context.UserAgent)
	}

	// Standard OpenTelemetry Semantic Conventions (v1.43.0) SIEM attributes,
	// emitted by default beside onepassword.* while obeying existing privacy
	// settings and structured metadata caps.
	addStandardOTelAttrs(b, ev, actorType, actorID, actorHMAC, p.cfg)

	var body string
	if p.cfg.StripPII {
		body = buildStrictBody(ev, outcome, actorType, eval)
	} else {
		body = buildFullJSONBody(ev, eval)
	}

	// Automation usage metric applies to item_read / item_write by a service account
	// or against a configured automation vault.
	isAuto := (actionGroup == "item_read" || actionGroup == "item_write") &&
		(actorType == "service_account" || eval.vaultAlias != "" || eval.principalAlias != "")
	vaultAliasMetric := eval.vaultAlias
	if vaultAliasMetric == "" {
		vaultAliasMetric = "other"
	}
	principalAliasMetric := eval.principalAlias
	if principalAliasMetric == "" {
		principalAliasMetric = "other"
	}

	return &LogRecord{
		EventID:         strings.TrimSpace(ev.ID),
		Timestamp:       ts,
		ObservedTime:    observedAt,
		EventName:       EventNameAudit,
		SeverityNumber:  sevNum,
		SeverityText:    sevText,
		Body:            body,
		Attributes:      b.attrs,
		Category:        metricCat,
		ActionGroup:     actionGroup,
		ActorType:       actorType,
		Outcome:         outcome,
		VaultAlias:      vaultAliasMetric,
		PrincipalAlias:  principalAliasMetric,
		IsAutomationUse: isAuto,
		InsertTime:      insertTime,
		CreateTime:      createTime,
		HasCreateTime:   hasCreate,
		HasInsertTime:   hasInsert,
	}
}

func addStandardOTelAttrs(b *attrBuilder, ev *FullEvent, actorType, actorID, actorHMAC string, cfg ProcessorConfig) {
	// user.* attributes apply strictly to human actors, never service accounts,
	// OAuth applications, or system actors.
	if actorType == "user" {
		if !cfg.StripPII {
			if actorID != "" && cfg.ActorIDMode == "raw" {
				b.add("user.id", actorID)
			}
			b.add("user.full_name", ev.Actor.Name)
			b.add("user.email", ev.Actor.Email)
		}
		if actorHMAC != "" && (cfg.ActorIDMode == "hmac" || cfg.EmitActorHMAC) {
			b.add("user.hash", actorHMAC)
		}
	}

	if ev.Context.OS != nil {
		b.add("os.name", ev.Context.OS.Name)
		if !cfg.StripPII {
			b.add("os.version", ev.Context.OS.Version)
		}
	}

	if !cfg.StripPII {
		if ev.Context.Location != nil {
			b.add("client.address", ev.Context.Location.IPAddress)
		}
		b.add("user_agent.original", ev.Context.UserAgent)
		if ev.Context.Session != nil {
			b.add("session.id", ev.Context.Session.ID)
		}
	}
}

func buildStrictBody(ev *FullEvent, outcome, actorType string, eval scopeEval) string {
	var parts []string
	parts = append(parts, scrubString(ev.Action, true, 128))
	parts = append(parts, "outcome="+outcome)
	parts = append(parts, "actor_type="+actorType)
	if eval.vaultAlias != "" {
		parts = append(parts, "vault="+eval.vaultAlias)
	}
	if eval.principalAlias != "" {
		parts = append(parts, "principal="+eval.principalAlias)
	}
	if ev.Outcome.Reason != "" {
		parts = append(parts, "reason="+scrubString(ev.Outcome.Reason, true, 96))
	}
	out := strings.Join(parts, " ")
	if len(out) > maxStrictBodyLen {
		out = out[:maxStrictBodyLen]
	}
	return out
}

func buildFullJSONBody(ev *FullEvent, eval scopeEval) string {
	// Copy event and redact out-of-scope vault IDs when scoped mode is combined with strip_pii=false.
	cp := *ev
	if eval.vaultOutOfScope && len(ev.Targets) > 0 {
		redactedTargets := make([]Target, len(ev.Targets))
		copy(redactedTargets, ev.Targets)
		for i := range redactedTargets {
			if strings.EqualFold(redactedTargets[i].Type, "vault") {
				redactedTargets[i].ID = "out_of_scope"
				if redactedTargets[i].Vault != nil {
					v := *redactedTargets[i].Vault
					v.ID = "out_of_scope"
					redactedTargets[i].Vault = &v
				}
			}
		}
		cp.Targets = redactedTargets
	}

	raw, err := json.Marshal(cp)
	if err != nil {
		return scrubString(ev.Action, false, maxStrictBodyLen)
	}
	cleaned := secretTokenPattern.ReplaceAllString(string(raw), "[REDACTED_TOKEN]")
	if len(cleaned) > maxFullBodyLen {
		// Fall back to compact metadata JSON if a diff payload exceeds 128 KiB.
		cp.Diff = nil
		if ev.Diff != nil {
			cp.Diff = &FullDiff{Type: ev.Diff.Type}
		}
		if compact, cErr := json.Marshal(cp); cErr == nil {
			cleaned = secretTokenPattern.ReplaceAllString(string(compact), "[REDACTED_TOKEN]")
		}
		if len(cleaned) > maxFullBodyLen {
			cleaned = cleaned[:maxFullBodyLen]
		}
	}
	return cleaned
}

type attrBuilder struct {
	stripPII bool
	attrs    []Attr
	bytes    int
}

func newAttrBuilder(stripPII bool) *attrBuilder {
	return &attrBuilder{
		stripPII: stripPII,
		attrs:    make([]Attr, 0, 24),
	}
}

func (b *attrBuilder) add(key, raw string) {
	if len(b.attrs) >= maxMetadataEntries {
		return
	}
	maxLen := maxFullAttrLen
	if b.stripPII {
		maxLen = maxStrictAttrLen
	}
	val := scrubString(raw, b.stripPII, maxLen)
	if val == "" {
		return
	}
	cost := len(key) + len(val)
	if b.bytes+cost > maxMetadataBytes {
		return
	}
	b.attrs = append(b.attrs, Attr{Key: key, Value: val})
	b.bytes += cost
}

func scrubString(s string, stripPII bool, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	cleaned := secretTokenPattern.ReplaceAllString(trimmed, "[REDACTED_TOKEN]")
	if stripPII {
		cleaned = emailPattern.ReplaceAllString(cleaned, "[REDACTED_EMAIL]")
		cleaned = ipv4Pattern.ReplaceAllString(cleaned, "[REDACTED_IP]")
		cleaned = ipv6Pattern.ReplaceAllString(cleaned, "[REDACTED_IP]")
	}
	if len(cleaned) > maxLen {
		cleaned = cleaned[:maxLen]
	}
	return cleaned
}

func clampTimestamp(insertTime time.Time, hasInsert bool, observedAt time.Time) (time.Time, bool) {
	if !hasInsert {
		return observedAt, true
	}
	minAllowed := observedAt.Add(-maxPastClamp)
	maxAllowed := observedAt.Add(maxFutureClamp)
	if insertTime.Before(minAllowed) {
		return minAllowed, true
	}
	if insertTime.After(maxAllowed) {
		return maxAllowed, true
	}
	return insertTime, false
}

func severityForOutcome(outcome string) (int32, string) {
	switch outcome {
	case "failure":
		return SeverityError, "ERROR"
	case "timeout", "report", "unknown":
		return SeverityWarn, "WARN"
	default:
		return SeverityInfo, "INFO"
	}
}

func parseRFC3339(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func extractTargetID(t Target, stripPII bool) string {
	tt := strings.ToLower(strings.TrimSpace(t.Type))
	if stripPII {
		switch tt {
		case "user", "device", "delegated-session":
			return ""
		}
	}
	switch {
	case t.ServiceAccount != nil && strings.TrimSpace(t.ServiceAccount.ID) != "":
		return strings.TrimSpace(t.ServiceAccount.ID)
	case t.OAuthApplication != nil && strings.TrimSpace(t.OAuthApplication.ID) != "":
		return strings.TrimSpace(t.OAuthApplication.ID)
	case t.Group != nil && strings.TrimSpace(t.Group.ID) != "":
		return strings.TrimSpace(t.Group.ID)
	case t.User != nil && !stripPII && strings.TrimSpace(t.User.ID) != "":
		return strings.TrimSpace(t.User.ID)
	case t.Device != nil && !stripPII && strings.TrimSpace(t.Device.ID) != "":
		return strings.TrimSpace(t.Device.ID)
	case t.Account != nil && strings.TrimSpace(t.Account.ID) != "":
		return strings.TrimSpace(t.Account.ID)
	case t.DelegatedSession != nil && !stripPII && strings.TrimSpace(t.DelegatedSession.SessionID) != "":
		return strings.TrimSpace(t.DelegatedSession.SessionID)
	case t.APIAccessToken != nil && strings.TrimSpace(t.APIAccessToken.SubjectID) != "":
		return strings.TrimSpace(t.APIAccessToken.SubjectID)
	case t.VaultItem != nil && strings.TrimSpace(t.VaultItem.ID) != "":
		return strings.TrimSpace(t.VaultItem.ID)
	default:
		return strings.TrimSpace(t.ID)
	}
}

func extractTargetName(t Target, stripPII bool) string {
	if stripPII {
		return ""
	}
	switch {
	case t.ServiceAccount != nil && strings.TrimSpace(t.ServiceAccount.Name) != "":
		return strings.TrimSpace(t.ServiceAccount.Name)
	case t.OAuthApplication != nil && strings.TrimSpace(t.OAuthApplication.Name) != "":
		return strings.TrimSpace(t.OAuthApplication.Name)
	case t.Group != nil && strings.TrimSpace(t.Group.Name) != "":
		return strings.TrimSpace(t.Group.Name)
	case t.Report != nil && strings.TrimSpace(t.Report.Name) != "":
		return strings.TrimSpace(t.Report.Name)
	case t.User != nil && strings.TrimSpace(t.User.Name) != "":
		return strings.TrimSpace(t.User.Name)
	case t.Device != nil && strings.TrimSpace(t.Device.Name) != "":
		return strings.TrimSpace(t.Device.Name)
	case t.Account != nil && strings.TrimSpace(t.Account.Name) != "":
		return strings.TrimSpace(t.Account.Name)
	default:
		return ""
	}
}

// knownStrictItemCategories lists bounded 1Password item categories (normalised
// by stripping underscores, hyphens, and spaces and lowercasing) permitted in
// privacy.strip_pii mode.
var knownStrictItemCategories = map[string]struct{}{
	"login":                {},
	"securenote":           {},
	"creditcard":           {},
	"cryptowallet":         {},
	"identity":             {},
	"password":             {},
	"document":             {},
	"apicredential":        {},
	"apicredentials":       {},
	"bankaccount":          {},
	"database":             {},
	"driverlicense":        {},
	"email":                {},
	"emailaccount":         {},
	"medicalrecord":        {},
	"membership":           {},
	"outdoorlicense":       {},
	"passport":             {},
	"rewards":              {},
	"rewardprogram":        {},
	"router":               {},
	"wirelessrouter":       {},
	"server":               {},
	"sshkey":               {},
	"socialsecuritynumber": {},
	"softwarelicense":      {},
	"person":               {},
	"custom":               {},
	"unsupported":          {},
}

func strictItemCategory(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if r == '_' || r == '-' || r == ' ' {
			continue
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	if _, ok := knownStrictItemCategories[b.String()]; ok {
		return trimmed
	}
	return ""
}

func compactJSONString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return string(trimmed)
	}
	return buf.String()
}
