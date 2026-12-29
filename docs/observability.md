---
description: OTLP log structured metadata, Grafana Schema V2 dashboard, Prometheus alert rules, quiet-account diagnostics, and LogQL queries for 1password2otel.
kind: reference
reader: operator
---

# Observability

`1password2otel` ships a generated [Grafana Schema V2 dashboard](https://github.com/rknightion/1password2otel/blob/main/dashboards/1password2otel.json) (`grafana/build_dashboard.py`), [Prometheus alert rules](https://github.com/rknightion/1password2otel/blob/main/alerts/rules/1password2otel.yaml) with `promtool` unit tests, and Weaver-generated [metric documentation](telemetry.md).

## OTLP log schema and Loki safety

Every audit event is exported as an OTLP `LogRecord` with `event_name="onepassword.audit.event"`. `TimeUnixNano` is set to server-side `insert_time` clamped to `[observed_time - 1h, observed_time + 5m]`. If `insert_time` is missing or invalid, it uses `observed_time` instead. In either case, `onepassword.timestamp_clamped="true"` marks an adjusted timestamp; the attribute is omitted when no adjustment is needed. The original `onepassword.create_time` and `onepassword.insert_time` attributes are included when present. Structured metadata is capped defensively at `61440` bytes and `100` entries per record; the JSON log body is capped at `131072` bytes (falling back to compact metadata if a `diff` payload exceeds that limit).

| Attribute group | Attributes | Emitted when |
| --- | --- | --- |
| Core event | `onepassword.event.id`, `onepassword.category`, `onepassword.action`, `onepassword.action_group`, `onepassword.outcome.result`, `onepassword.outcome.reason`, `onepassword.create_time`, `onepassword.insert_time`, `onepassword.correlation_id`, `onepassword.account.alias`, `onepassword.timestamp_clamped` | When present or configured; `onepassword.timestamp_clamped` only when the timestamp is adjusted |
| Actor and correlation | `onepassword.actor.type`, `onepassword.actor.id`, `onepassword.actor.hmac`, `onepassword.principal.alias` | Always (`actor.id` / `actor.hmac` governed by `privacy.actor_id_mode` and `privacy.emit_actor_hmac`) |
| Vault and item structure | `onepassword.vault.id`, `onepassword.vault.type`, `onepassword.vault.type_description`, `onepassword.vault.alias`, `onepassword.item.id`, `onepassword.item.version` | Always (`item.id` replaced with `"out_of_scope"` when `strip_pii: true` and vault is out of scope) |
| Targets and context | `onepassword.target.type`, `onepassword.target.id`, `onepassword.target.count`, `onepassword.sign_in.stage`, `onepassword.token.subject_type`, `onepassword.token.subject_id`, `onepassword.context.origin`, `onepassword.client.name`, `onepassword.os.name`, `onepassword.diff.type` | When present; `onepassword.target.count` when there is more than one target |
| Full SIEM and control-plane detail | `onepassword.actor.{name,email}`, `onepassword.account.{id,name}`, `onepassword.client.version`, `onepassword.os.version`, `onepassword.device.{id,model,name}`, `onepassword.location.{ip_address,city,region_code,latitude,longitude}`, `onepassword.session.{id,login_time}`, `onepassword.user_agent`, `onepassword.target.{name,email,device_model}`, `onepassword.delegated_session.{id,root_session_id,new_device_id}`, `onepassword.diff.{old,new}` | `privacy.strip_pii: false` (default) |
| Optional catalog enrichment | `onepassword.vault.name`, `onepassword.item.title`, `onepassword.item.category`, `onepassword.item.tags` | `enrichment.mode: catalog_file` or `sdk` on in-scope vaults. Personal and Employee events require [explicit opt-in](configuration.md#personal-and-employee-items) and omit the catalog vault name (only known `onepassword.item.category` values when `privacy.strip_pii: true`) |

`onepassword.target.id` identifies the first non-vault target when it has an ID, except for vault items, which use `onepassword.item.id`. With `privacy.strip_pii: true`, nested group, account and OAuth application IDs are retained, while user, device and delegated-session target IDs are omitted.

### Standard OpenTelemetry SIEM attributes

Alongside `onepassword.*`, OTLP log records include standard OpenTelemetry Semantic Conventions (`v1.43.0`) attributes by default when the source fields are present and privacy settings permit them. Standard attributes are appended after `onepassword.*` inside the same `61440`-byte and `100`-entry structured metadata caps, so they can be omitted when the caps are reached. They are never added as metric labels.

| Standard attribute | 1Password source | Actor scope | Emitted when |
| --- | --- | --- | --- |
| `user.id` | `actor.id` | Human actors only (`actor.type == "user"`) | `privacy.strip_pii: false` and `privacy.actor_id_mode: raw` |
| `user.hash` | Keyed HMAC-SHA256 of `actor.id` (`h1:<32-hex>`) | Human actors only (`actor.type == "user"`) | `privacy.actor_id_mode: hmac` or `privacy.emit_actor_hmac: true` (with an HMAC key; safe in both `strip_pii` modes) |
| `user.full_name` | `actor.name` | Human actors only (`actor.type == "user"`) | `privacy.strip_pii: false` |
| `user.email` | `actor.email` | Human actors only (`actor.type == "user"`) | `privacy.strip_pii: false` |
| `client.address` | `context.location.ip_address` | Any actor where present | `privacy.strip_pii: false` |
| `user_agent.original` | `context.user_agent` (tokens redacted) | Any actor where present | `privacy.strip_pii: false` |
| `os.name` | `context.os.name` | Any actor where present | Both `strip_pii` modes |
| `os.version` | `context.os.version` | Any actor where present | `privacy.strip_pii: false` |
| `session.id` | `context.session.id` | Any actor where present | `privacy.strip_pii: false` |

- `user.*` attributes are never emitted for `service-account`, `oauth-app`, `system`, or unknown actors.
- `actor.name` maps to `user.full_name` rather than `user.name` because 1Password carries the person's display name rather than a short login username.
- When `privacy.strip_pii: true`, none of the PII-bearing standard attributes (`user.id`, `user.full_name`, `user.email`, `client.address`, `user_agent.original`, `os.version`, `session.id`) are emitted; only non-PII `os.name` and (when HMAC is configured for a human actor) `user.hash` remain.
- When `privacy.actor_id_mode` is `hmac` or `omit`, `user.id` is omitted so no raw actor identifier appears in `user.*`.
- Numeric geolocation attributes (`geo.location.lat`, `geo.location.lon`) and opt-in `device.id` are not emitted as standard attributes; coarse location and device fields remain under `onepassword.*`.

## Export recovery

If OTLP export fails, the poller leaves the scan watermark in place and retries unfinished records on a later poll. It saves deduplication entries for event IDs in completed requests, including partially acknowledged requests and permanently rejected records, so those records are not retried on the overlap scan. Records in requests that did not complete remain eligible for retry.

A non-empty HTTP `2xx` response that cannot be decoded as an OTLP protobuf response is an export error. Check that the logs endpoint returns an OTLP/HTTP protobuf response. The backend may already have accepted the records, so retrying them can create duplicates.

An OTLP partial success reports the number rejected, but not their identities. The poller logs a warning, counts the rejected records in `onepassword2otel.export.dropped`, records per-record emission, automation usage, and lag metrics for every record in that request so privilege changes are not missed, and does not retry any record in that request. HTTP `400` and `413` responses cause the poller to split a batch until it isolates and drops a rejected record. To recover dropped events, correct the backend problem and use [backfill](configuration.md#cli-reference); backfill can also send events the backend already accepted.

## Dashboard overview

The generated dashboard (`1Password Events API v3 (1password2otel)`) uses Prometheus and Loki variables (`region`, `actor_type`, `vault_alias`, `principal_alias`) across three tabs:

- **Pipeline Health**: Poller liveness, poll freshness, collection duration and errors by collector, stream catch-up state, ingestion and client sync lag, upstream HTTP request and OAuth token refresh rates, rate-limit headroom, and OTLP export drops.
- **Credentials & Security**: Automation vault and service-account item read/write proxies, excluded events by reason, and Loki audit log explorers for credential accesses (displaying enriched item titles, categories, versions, and device names), vault/SA/OAuth/policy changes (displaying target names/IDs and diff types), and failures/timeouts.
- **SIEM & Activity**: Actor, client, geolocation, and vault operation breakdowns alongside a sign-in and session log explorer.

## Alert rules

Alert rules live in [alerts/rules/1password2otel.yaml](https://github.com/rknightion/1password2otel/blob/main/alerts/rules/1password2otel.yaml) and are verified with `promtool test rules` (`just alerts-check`):

| Alert | Severity | Group | Fires when |
| --- | --- | --- | --- |
| `OnePassword2OTelPollerSilent` | `critical` | `1password2otel-pipeline` | `onepassword2otel_build_info` is absent for `15m` |
| `OnePassword2OTelPollStale` | `critical` | `1password2otel-pipeline` | Time since the last successful poll (or that instance's process start time before its first success) exceeds `600s` for `10m`, matched by `job` and `instance` |
| `OnePassword2OTelAuthFailure` | `critical` | `1password2otel-pipeline` | Unrecovered OAuth `invalid_client` or HTTP `401`/`403` responses occur for `5m` (excludes routine `expired_token_retry`) |
| `OnePassword2OTelExportDropped` | `warning` | `1password2otel-pipeline` | OTLP `PartialSuccess` or HTTP `400`/`413` poison-record drops occur for `5m` while polls are fresh |
| `OnePassword2OTelIngestionLagHigh` | `warning` | `1password2otel-pipeline` | `stream_caught_up == 0` or `event_ingest_lag_seconds` p95 exceeds `300s` for `15m` |
| `OnePassword2OTelUnclassifiedDrops` | `warning` | `1password2otel-security` | `scoped` mode drops `unclassified` events for `15m` while polls are fresh |
| `OnePassword2OTelPrivilegeOrServiceAccountChange` | `warning` | `1password2otel-security` | Any `vault_access`, `service_account`, or `oauth_admin` event is emitted while polls are fresh |

## Collector metrics

Three metrics use the names every exporter shares, with the attribute `io.m7kni.exporter.collector.name`:

- `io.m7kni.exporter.collector.last_success.timestamp` is absent until the collector's first success.
- `io.m7kni.exporter.collector.duration` records completed collections, with `error.type` when they fail. Collections cut short by shutdown are not recorded as failures.
- `io.m7kni.exporter.collector.errors` counts failed collections and skipped malformed records.

The collectors are `audit_events` (the poll cycle), `metadata_sdk` and `metadata_catalog_file` (the enrichment refreshes, when configured). All three metrics also carry `region`. Other exporters report the same names, so queries join on `job` and `instance` to `onepassword2otel_process_start_time_seconds`.

For audit collection failures, `error.type` is the upstream HTTP status code when available, `timeout` for a timeout, or `_OTHER` for another error. A skipped malformed audit record has `error.type="decode"`; it does not fail the collection. Metadata refresh errors use `timeout` or `_OTHER`.

### Upgrading from 0.2.0

Update custom dashboards and alerts to use the new names and labels below, and replace the supplied dashboard and alert rules with the current versions. The old metric names stop being emitted, so queries using them stop receiving new data. Select `io_m7kni_exporter_collector_name="audit_events"` in Prometheus queries that should cover only the poll cycle. Successful duration records have no `error_type` label; failed records have one instead of `result="error"`. The checkpoint format is unchanged, so an existing checkpoint can be reused.

| Old OTLP name | New OTLP name | Old Prometheus name | New Prometheus name |
| --- | --- | --- | --- |
| `onepassword2otel.poll.last_success.timestamp` | `io.m7kni.exporter.collector.last_success.timestamp` | `onepassword2otel_poll_last_success_timestamp_seconds` | `io_m7kni_exporter_collector_last_success_timestamp_seconds` |
| `onepassword2otel.poll.duration` | `io.m7kni.exporter.collector.duration` | `onepassword2otel_poll_duration_seconds` | `io_m7kni_exporter_collector_duration_seconds` |
| attribute `result` on the duration | attribute `error.type`, only on failure | label `result` | label `error_type` |
| none | `io.m7kni.exporter.collector.errors` | none | `io_m7kni_exporter_collector_errors_total` |

## Quiet account vs broken pipeline

| State | `time() - last_success` | `stream_caught_up` | `export_requests{result="error"}` | `time() - checkpoint_timestamp` | Diagnosis |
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
