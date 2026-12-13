# Observability

`1password2otel` ships a generated [Grafana Schema V2 dashboard](https://github.com/rknightion/1password2otel/blob/main/dashboards/1password2otel.json) (`grafana/build_dashboard.py`), [Prometheus alert rules](https://github.com/rknightion/1password2otel/blob/main/alerts/rules/1password2otel.yaml) with `promtool` unit tests, and Weaver-generated [metric documentation](telemetry.md).

## Quiet account vs broken pipeline

| State | `time() - poll_last_success` | `stream_caught_up` | `export_requests{result="error"}` | `time() - checkpoint_timestamp` | Diagnosis |
| --- | --- | --- | --- | --- | --- |
| Quiet account (healthy) | `< 2 * interval` | `1` | `0` | Hours or days | Healthy - API and OAuth OK, zero new events |
| Active account (healthy) | `< 2 * interval` | `1` | `0` | `< 2 * interval` | Healthy |
| Upstream API / OAuth broken | Climbs (`> 600s`) | `0` or `1` | `0` | Climbs | Check `poll_requests_total` and `oauth_token_refresh_total` |
| Downstream OTLP broken | Climbs (`> 600s`) | `0` | Increasing | Climbs | Check `export_requests_total{signal="logs",result="error"}` |
| Process or metrics stopped | Absent | Absent | Absent | Absent | `OnePassword2OTelPollerSilent` fires |

## Key LogQL queries

Recent automation credential accesses:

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

When `enrichment.mode` is set to `catalog_file` or `sdk`, Loki structured metadata also carries `onepassword_item_title`, `onepassword_item_category`, `onepassword_item_tags`, and `onepassword_vault_name` for non-Personal vaults when `privacy.strip_pii` is `false` (under `privacy.strip_pii: true`, free-form catalog fields are omitted and only known categorical `onepassword_item_category` values are emitted). Control-plane mutations promote `onepassword_target_id`, `onepassword_target_name`, `onepassword_diff_type`, `onepassword_diff_old`, and `onepassword_diff_new` when `privacy.strip_pii` is `false`.

## Service-account quota note

1Password exposes no Events API or OAuth endpoint for Service Account rate limits (10,000 reads/hour and 1,000 writes/hour per token; 50,000 requests/24h per account). `1password2otel` stays strictly read-only (`audit-events.view`) and derives lower-bound read/write proxies from `onepassword2otel_automation_usage_total` alongside its own Events API `onepassword2otel_ratelimit_remaining` headroom.
