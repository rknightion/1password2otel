---
description: OTLP log structured metadata, Grafana Schema V2 dashboard, Prometheus alert rules, quiet-account diagnostics, and LogQL queries for 1password2otel.
---

# Observability

`1password2otel` ships a generated [Grafana Schema V2 dashboard](https://github.com/rknightion/1password2otel/blob/main/dashboards/1password2otel.json) (`grafana/build_dashboard.py`), [Prometheus alert rules](https://github.com/rknightion/1password2otel/blob/main/alerts/rules/1password2otel.yaml) with `promtool` unit tests, and Weaver-generated [metric documentation](telemetry.md).

## OTLP log schema and Loki safety

Every audit event is exported as an OTLP `LogRecord` with `event_name="onepassword.audit.event"`. `TimeUnixNano` is set to server-side `insert_time` clamped to `[observed_time - 1h, observed_time + 5m]` (marking `onepassword.timestamp_clamped="true"` when clamped) while preserving exact `onepassword.create_time` and `onepassword.insert_time` attributes. Structured metadata is capped defensively at `61440` bytes and `100` entries per record; the JSON log body is capped at `131072` bytes (falling back to compact metadata if a `diff` payload exceeds that limit).

| Attribute group | Attributes | Emitted when |
| --- | --- | --- |
| Core event | `onepassword.event.id`, `onepassword.category`, `onepassword.action`, `onepassword.action_group`, `onepassword.outcome.result`, `onepassword.outcome.reason`, `onepassword.create_time`, `onepassword.insert_time`, `onepassword.correlation_id`, `onepassword.account.alias`, `onepassword.timestamp_clamped` | Always |
| Actor and correlation | `onepassword.actor.type`, `onepassword.actor.id`, `onepassword.actor.hmac`, `onepassword.principal.alias` | Always (`actor.id` / `actor.hmac` governed by `privacy.actor_id_mode` and `privacy.emit_actor_hmac`) |
| Vault and item structure | `onepassword.vault.id`, `onepassword.vault.type`, `onepassword.vault.type_description`, `onepassword.vault.alias`, `onepassword.item.id`, `onepassword.item.version` | Always (`item.id` replaced with `"out_of_scope"` when `strip_pii: true` and vault is out of scope) |
| Targets and context | `onepassword.target.type`, `onepassword.target.id`, `onepassword.target.count`, `onepassword.sign_in.stage`, `onepassword.token.subject_type`, `onepassword.token.subject_id`, `onepassword.context.origin`, `onepassword.client.name`, `onepassword.os.name`, `onepassword.diff.type` | Always (user/device/delegated-session target IDs omitted when `strip_pii: true`) |
| Full SIEM and control-plane detail | `onepassword.actor.{name,email}`, `onepassword.account.{id,name}`, `onepassword.client.version`, `onepassword.os.version`, `onepassword.device.{id,model,name}`, `onepassword.location.{ip_address,city,region_code,latitude,longitude}`, `onepassword.session.{id,login_time}`, `onepassword.user_agent`, `onepassword.target.{name,email,device_model}`, `onepassword.delegated_session.{id,root_session_id,new_device_id}`, `onepassword.diff.{old,new}` | `privacy.strip_pii: false` (default) |
| Optional catalog enrichment | `onepassword.vault.name`, `onepassword.item.title`, `onepassword.item.category`, `onepassword.item.tags` | `enrichment.mode: catalog_file` or `sdk` on in-scope vaults. Personal and Employee events require [explicit opt-in](configuration.md#personal-and-employee-items) and omit the catalog vault name (only known `onepassword.item.category` values when `privacy.strip_pii: true`) |

## Dashboard overview

The generated dashboard (`1Password Events API v3 (1password2otel)`) uses Prometheus and Loki variables (`region`, `actor_type`, `vault_alias`, `principal_alias`) across three tabs:

- **Pipeline Health**: Poller liveness, poll freshness, stream catch-up state, ingestion and client sync lag, upstream HTTP request and OAuth token refresh rates, rate-limit headroom, and OTLP export drops.
- **Credentials & Security**: Automation vault and service-account item read/write proxies, excluded events by reason, and Loki audit log explorers for credential accesses (displaying enriched item titles, categories, versions, and device names), vault/SA/OAuth/policy changes (displaying target names/IDs and diff types), and failures/timeouts.
- **SIEM & Activity**: Actor, client, geolocation, and vault operation breakdowns alongside a sign-in and session log explorer.

## Alert rules

Alert rules live in [alerts/rules/1password2otel.yaml](https://github.com/rknightion/1password2otel/blob/main/alerts/rules/1password2otel.yaml) and are verified with `promtool test rules` (`just alerts-check`):

| Alert | Severity | Group | Fires when |
| --- | --- | --- | --- |
| `OnePassword2OTelPollerSilent` | `critical` | `1password2otel-pipeline` | `onepassword2otel_build_info` is absent for `15m` |
| `OnePassword2OTelPollStale` | `critical` | `1password2otel-pipeline` | Time since last HTTP 200 poll (or process start time on cold start) exceeds `600s` for `10m` |
| `OnePassword2OTelAuthFailure` | `critical` | `1password2otel-pipeline` | Unrecovered OAuth `invalid_client` or HTTP `401`/`403` responses occur for `5m` (excludes routine `expired_token_retry`) |
| `OnePassword2OTelExportDropped` | `warning` | `1password2otel-pipeline` | OTLP `PartialSuccess` or HTTP `400`/`413` poison-record drops occur for `5m` while polls are fresh |
| `OnePassword2OTelIngestionLagHigh` | `warning` | `1password2otel-pipeline` | `stream_caught_up == 0` or `event_ingest_lag_seconds` p95 exceeds `300s` for `15m` |
| `OnePassword2OTelUnclassifiedDrops` | `warning` | `1password2otel-security` | `scoped` mode drops `unclassified` events for `15m` while polls are fresh |
| `OnePassword2OTelPrivilegeOrServiceAccountChange` | `warning` | `1password2otel-security` | Any `vault_access`, `service_account`, or `oauth_admin` event is emitted while polls are fresh |

## Quiet account vs broken pipeline

| State | `time() - poll_last_success` | `stream_caught_up` | `export_requests{result="error"}` | `time() - checkpoint_timestamp` | Diagnosis |
| --- | --- | --- | --- | --- | --- |
| Quiet account (healthy) | `< 2 * interval` | `1` | `0` | Hours or days | Healthy - API and OAuth OK, zero new events |
| Active account (healthy) | `< 2 * interval` | `1` | `0` | `< 2 * interval` | Healthy |
| Upstream API / OAuth broken | Climbs (`> 600s`) | `0` or `1` | `0` | Climbs | Check `poll_requests_total` and `oauth_token_refresh_total` |
| Downstream OTLP broken | Climbs (`> 600s`) | `0` | Increasing | Climbs | Check `export_requests_total{signal="logs",result="error"}` |
| Process or metrics stopped | Absent | Absent | Absent | Absent | `OnePassword2OTelPollerSilent` fires |

## Key LogQL queries

Recent automation credential accesses (with optional `onepassword_item_title` enrichment):

```logql
{service_name="1password2otel"}
  | event_name="onepassword.audit.event"
  | onepassword_category="vault-item-usage"
```

Vault access, Service Account, OAuth, and policy changes:

```logql
{service_name="1password2otel"}
  | event_name="onepassword.audit.event"
  | onepassword_category=~"^(vault|vault-item|service-account|oauth-app|policy|group|user)$"
  | onepassword_action=~".*\\.(create|delete|update|grant|revoke|export|purge|rename)$"
```

Failed or timed-out actions and sign-ins:

```logql
{service_name="1password2otel"}
  | event_name="onepassword.audit.event"
  | onepassword_outcome_result=~"^(failure|timeout)$"
```

## Service-account quota note

1Password exposes no Events API or OAuth endpoint for Service Account rate limits (10,000 reads/hour and 1,000 writes/hour per token; 50,000 requests/24h per account). `1password2otel` derives lower-bound read/write proxies from `onepassword2otel_automation_usage_total` alongside its own Events API `onepassword2otel_ratelimit_remaining` headroom.
