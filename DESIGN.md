# 1password2otel design

## Why

An operator running automation against a 1Password Business or Enterprise account needs auditable visibility into who accessed or modified credentials, which host service-account identity was used, whether sign-ins and control-plane actions succeeded, and whether the audit feed itself is complete and current. A quiet account must never look broken, and a broken pipeline must never look quiet.

## Decision

Build a single static Go binary (`CGO_ENABLED=0`) polling the **1Password Events API v3** (`GET /v3/accounts/{account}/audit-events`) with read-only **OAuth 2.0 client credentials** (`audit-events.view`). Run a single active instance guarded by `flock`.

Collect **all available Events API v3 data by default** (`scope.mode: tenant`, `privacy.strip_pii: false`) into OTLP logs and structured metadata while keeping metrics strictly low-cardinality. Support opt-in vault/service-account scoping (`scope.mode: scoped`), opt-in PII stripping (`privacy.strip_pii: true`), and **Day-1 keyed HMAC-SHA256 actor correlation** (`privacy.actor_id_mode: hmac` backed by a 32-byte secret key file).

Export structured logs and operational metrics directly over **OTLP/HTTP protobuf** using **synchronous export-before-checkpoint-commit** so local disk stores only a tiny atomic checkpoint (`scan_watermark`, `last_event_insert_time`, `client_fingerprint`, and salted overlap deduplication hashes) and zero audit event payloads. Support authenticated direct OTLP endpoints (for end-to-end Loki 200 ACK durability) as well as unauthenticated local collectors.

Status: Phase 0 bootstrap and EU wire-shape probe complete; Phase 1 poller implementation next.

## Context and alternatives

The [upstream API evidence](docs/sources.md) pins the OpenAPI 3.1.0 specifications (`events-api-v3_2026-12-01.yaml` and `1password-oauth-api_v1_2026-10-05.yaml`). Events API v3 reached General Availability on 1 December 2026; v3 beta ends on 31 December 2026, and legacy Events API v1/v2 bearer-token endpoints stop working on 30 June 2027. Build v3-only with zero legacy bearer-token compatibility code.

- **OpenTelemetry Collector / Grafana Alloy**: Neither `opentelemetry-collector-contrib` nor `grafana/alloy` ships a 1Password Events API receiver or generic OAuth2 cursor poller with overlap deduplication and schema-aware privacy controls. Building a custom Collector distribution via OCB adds maintenance overhead for a single source.
- **Third-party shippers (`timescale/helr`, `1Password/events-api-{elastic,splunk,generic}`)**: Emit NDJSON, Beats, or Splunk formats rather than OTLP protobuf + OTel metrics, and target legacy v1/v2 bearer tokens.
- **Local disk outbox vs synchronous checkpoint**: Because 1Password retains an immutable 120-day replayable stream, a local disk outbox and quarantine bucket add backup, privacy, and memory-mapped OOM risks without net durability gain. Synchronous export-before-checkpoint uses 1Password's 120-day retention as the durable upstream buffer and keeps audit records off local disk.
- **Service-account quota scraping**: 1Password exposes no OAuth or Events API endpoint for Service Account rate limits (10,000 reads/h, 1,000 writes/h per SA token; 50,000 req/24h per account). Reading `op service-account ratelimit` requires either a live `OP_SERVICE_ACCOUNT_TOKEN` (granting vault `read_items` access) or interactive admin login. Keep `1password2otel` strictly read-only (`audit-events.view`), expose its own Events API `RateLimit-*` headroom, and derive lower-bound read/write proxies from `vault-item-usage` events.

## Boundaries

Keep CLI startup in `cmd/1password2otel`, composition in `internal/app`, strict YAML/secret loading in `internal/config`, file safety in `internal/safefile`, and 1Password HTTP/OAuth/schema code isolated in `internal/onepassword`.

1. **Regional OAuth & transport**: `region` (`eu`, `us`, `ca`, `ent`) is required with no default. OAuth (`POST /v1/oauth/token`) and Events API calls share the same regional host. Cache 15-minute bearer tokens in memory with singleflight proactive refresh (90s before expiry). Handle 1Password's empty-body `403` (and `401`) expiry quirk with a single token refresh and retry (`status_class="expired_token_retry"`); treat JSON `403 permission_denied` and non-JSON `403` as non-retryable auth/WAF errors with backoff. Skip `/v1/oauth/introspect` and shutdown `/v1/oauth/revoke`.
2. **Time-sliced polling & quiet-account advancement**: `start_time` and `end_time` filter strictly exclusively on server-side `insert_time` (nanosecond RFC 3339 precision). Separate `scan_watermark` (query cursor) from `last_event_insert_time` (activity recency). Advance `scan_watermark` safely on empty polls using `server_time - late_index_margin` (`2m`) so quiet periods move forward cleanly without triggering 24-hour dedup replay loops. On backlogs > 1 hour, step in bounded `[slice_start, slice_end]` slices (`end_time` set, halving adaptively on `max_pages` or `page_token` `400` expiry) and advance `scan_watermark` across all raw events only after `next_page_token == ""` completes cleanly. Anchor dedup eviction strictly to `scan_watermark - overlap` and hash both allowed and excluded event IDs over the overlap window so overlap re-scans count each event once.
3. **Full-data default with opt-in scope & privacy controls**:
   - Default (`scope.mode: tenant`, `privacy.strip_pii: false`): emit all available 1Password event fields (actor details, location/IP, device, client, OS, user agent, session, targets, and diff) into OTLP logs while enforcing Loki metadata byte/entry bounds (max 60 KiB metadata bytes, <=100 metadata entries; rich variable objects such as `diff` stay structured in the JSON log body when needed).
   - Opt-in `scope.mode: scoped`: ordered 6-step fail-closed filter (self-OAuth noise matching `actor.type == "oauth-app" && action == "api-access-token.api.create" && actor.id == client_id` -> Personal/Employee vault hard deny when any target has `vault.type == "P"` -> `scope.vaults` / `scope.service_accounts` match across `targets[].vault.id` and `actor.type == "service-account"` -> optional service-account lifecycle -> `scope.control_plane_categories` -> drop `unclassified`), counting every exclusion in `events.excluded`.
   - Opt-in `privacy.strip_pii: true`: structurally discards names, emails, IPs, coordinates, device names, user agents, session IDs, and `diff` values in memory.
   - Day-1 keyed HMAC-SHA256 (`privacy.actor_id_mode: raw | hmac | omit`, secret key file >=32 bytes mode `0400`): produces `"h1:" + hex(hmac_sha256(key, "actor:" + id)[:16])`.
4. **Synchronous OTLP export & Loki safety**:
   - Thin direct OTLP/HTTP protobuf log exporter (`go.opentelemetry.io/proto/otlp`, <=128-record batches). Decode `ExportLogsServiceResponse.PartialSuccess`: if `rejected_log_records > 0`, count `export.dropped{reason="partial_rejection"}`, log one sanitised WARN, record batch IDs in dedup, and continue without head-of-line blocking. On HTTP `400`/`413` (zero records accepted), binary-split down to size 1 to isolate and drop only the poison record (`reason="rejected_record"`). On transient `5xx`/`429`/timeout, abort the slice without advancing `scan_watermark` and retry on the next tick.
   - Set OTLP `LogRecord.TimeUnixNano` to server-side `insert_time` clamped to `[observed_time - 1h, observed_time + 5m]` (marking `onepassword.timestamp_clamped="true"` when clamped) while always preserving exact `onepassword.create_time` and `onepassword.insert_time` attributes.
   - Metrics use stock OTel Go SDK (`sdk/metric` + `otlpmetrichttp` `PeriodicReader`), omitting `service.version` from the Metrics Resource (published on `onepassword2otel.build_info` instead) to prevent rolling-deploy series doubling.
5. **Single-instance state & lifecycle**: Exclusive `flock` on `checkpoint.lock` beside atomic `checkpoint.json` (`0600`, bound to `sha256(region + ":" + client_id)[:16]`). Corrupt state or client mismatch fails startup loudly. Serve loopback `/healthz` for container `healthcheck`. Keep per-job host attribution (`op-helper`) cleanly outside `1password2otel` as an optional host-side emitter joining on `onepassword.{actor,vault,item}.id`.

## Proposed configuration

Strict `go.yaml.in/yaml/v4` (`WithKnownFields()`, `WithUniqueKeys()`). Secrets resolve once at startup from `*_file` XOR `*_env` via `internal/safefile` (regular file, 64 KiB cap). Standard `OTEL_EXPORTER_OTLP_*` env vars are supported with explicit YAML taking precedence.

```yaml
onepassword:
  region: eu                        # Required: eu | us | ca | ent
  account_id: "-"                   # "-" or pinned 26-char account ID
  account_alias: "org-prod"         # Optional low-cardinality static alias
  oauth:
    client_id_file: /run/secrets/op_oauth_client_id
    client_secret_file: /run/secrets/op_oauth_client_secret

polling:
  interval: 60s
  initial_lookback: 1h              # Clamped <= 120d
  overlap: 5m

scope:
  mode: tenant                      # tenant (default) | scoped
  # vaults: { "<VAULT_ID>": "automation" }           # Opt-in allowlist + aliases (<=32)
  # service_accounts: { "<SA_ID>": "host-a-sa" }     # Opt-in allowlist + aliases (<=32)
  # include_service_account_lifecycle: true
  # control_plane_categories: ["oauth-app", "policy", "sign-in"]
  ignore_self_oauth_tokens: true

privacy:
  strip_pii: false                  # false (default: full SIEM logs) | true (opt-in minimal allowlist)
  actor_id_mode: raw                # raw | hmac | omit
  # emit_actor_hmac: true           # Optional: emit onepassword.actor.hmac alongside raw actor.id
  # hmac_key_file: /run/secrets/op_hmac_key          # Secret >= 32 bytes (required for hmac)

state:
  directory: /var/lib/1password2otel

otlp:
  endpoint: https://otlp-gateway.example/otlp
  compression: gzip
  timeout: 15s
  auth:
    basic_username_file: /run/secrets/otlp_user      # XOR basic_username_env
    basic_password_file: /run/secrets/otlp_password  # XOR basic_password_env

admin:
  listen: 127.0.0.1:8080            # Loopback /healthz only
```

## Signal contract

Manage signals with OpenTelemetry Weaver (`telemetry/registry/` -> `internal/telemetry/semconv/` and `docs/telemetry.md`). Metrics carry only closed enums and configured aliases (<=32); never PII, emails, IPs, or raw entity IDs.

- **Liveness & freshness**: `onepassword2otel.build_info`, `onepassword2otel.process.start_time`, `onepassword2otel.poll.last_success.timestamp` (updates on 0-event quiet polls), `onepassword2otel.checkpoint.timestamp` (activity recency only), `onepassword2otel.stream.caught_up`.
- **Upstream & auth**: `onepassword2otel.poll.requests{endpoint,status_class}`, `onepassword2otel.poll.duration`, `onepassword2otel.ratelimit.remaining`, `onepassword2otel.oauth.token.refresh{result}`, `onepassword2otel.pagination.resets`, `onepassword2otel.retention.gaps`.
- **Events & lag**: `onepassword2otel.events.fetched{category}`, `onepassword2otel.events.emitted{category,action_group,actor_type,outcome}`, `onepassword2otel.automation.usage{vault_alias,principal_alias,action_group}`, `onepassword2otel.events.excluded{reason,category}`, `onepassword2otel.event.ingest_lag` (explicit buckets including `300s`), `onepassword2otel.event.client_sync_lag`.
- **Export health**: `onepassword2otel.export.requests{signal,result}`, `onepassword2otel.export.dropped{signal,reason}`.

Alert first on `PollerSilent`, `PollStale` (with `process_start_time_seconds` cold-start fallback), `AuthFailure` (excluding self-recovered `expired_token_retry`), `ExportDropped`, and `IngestionLagHigh`. Use first-seen counter tolerance and collector-freshness gating on domain and drop alerts.

## Phased delivery and proof

1. **Phase 0 (current)**: Bootstrap repo, CI (`rknightion/.github@v1.49.1`), docs, and read-only `1password2otel check --live --dump-redacted-schema` probe CLI with fake-HTTP tests. Run one approved read-only EU probe to settle the wire-shape questions in [docs/sources.md](docs/sources.md) before locking Phase 1 enums.
2. **Phase 1**: Full config loader, HMAC-SHA256 Day-1 support, time-sliced poller, atomic `checkpoint.json`, full-data + opt-in privacy/scoping pipeline, synchronous OTLP/HTTP protobuf log & metric exporters, Weaver registry, and compiled-binary fault/canary proof tests.
3. **Phase 2**: Multi-arch distroless image, `cmd/genconfig` schema export, Compose/systemd manifests, Grafana v2 dashboard + `promtool`-verified alert rules, and bounded live EU proof.
4. **Phase 3**: `backfill --since --before` CLI and optional Credential Broker / Machine Identity dashboard panels.
