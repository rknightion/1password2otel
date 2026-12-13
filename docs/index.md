---
description: Standalone Go poller for the 1Password Business Events API v3 exporting OpenTelemetry logs, optional item metadata, and low-cardinality metrics over OTLP.
---

# 1password2otel

`1password2otel` is a standalone static Go poller (`CGO_ENABLED=0`) for the 1Password Business and Enterprise Events API v3 (`/v3/accounts/{account}/audit-events`). It exports structured audit events as OpenTelemetry logs and low-cardinality operational telemetry as OpenTelemetry metrics over OTLP/HTTP protobuf.

## Why a dedicated poller

- **Durable at-least-once delivery**: Persists an exclusive `flock`-protected checkpoint (`checkpoint.json`) only after the OTLP log backend acknowledges every batch, with a bounded salted deduplication set across overlapping poll windows and zero raw audit payloads stored on local disk.
- **Deterministic privacy and scoping**: Defaults to full tenant SIEM visibility (including target metadata and scrubbed control-plane `diff` values) while suppressing its own 15-minute OAuth token noise (`ignore_self_oauth_tokens: true`). Supports opt-in fail-closed vault and service-account scoping, structural PII stripping at decode time, and keyed HMAC-SHA256 actor correlation (`h1:<32-hex>`).
- **Optional non-secret item and vault enrichment**: Resolves encrypted 1Password item and vault IDs into human-readable titles, categories, tags, and vault names in log structured metadata (never in metric labels, and always excluding Personal/Employee vaults) via either a hot-reloaded read-only `catalog_file` or the built-in pure-Go 1Password SDK (`enrichment.mode: sdk`).
- **Quiet account vs broken pipeline**: Tracks `poll_last_success_timestamp_seconds` and `stream_caught_up` separately from `checkpoint_timestamp_seconds`, so a quiet account never pages as a broken feed.
- **Low-cardinality metrics**: Omits `service.version` from the Metrics Resource (publishing it via `onepassword2otel.build_info`) and maps Service Accounts and vaults to bounded static aliases (capped at 32 entries).

## Quick start

1. Create a read-only 1Password OAuth application with scope `audit-events.view` in your 1Password region (`eu`, `us`, `ca`, or `ent`).
2. Store credentials in mode-`0400` secret files (or environment variables) and write a strict YAML config based on [Configuration](configuration.md) and [docs/config.example.yaml](https://github.com/rknightion/1password2otel/blob/main/docs/config.example.yaml).
3. Validate configuration and run a read-only connectivity probe without touching checkpoint state:

```sh
1password2otel check --config /etc/1password2otel/config.yaml --live
```

4. Start the poller (or run the signed multi-arch distroless container `ghcr.io/rknightion/1password2otel:main` as UID `65532` using [deploy/compose/docker-compose.yaml](https://github.com/rknightion/1password2otel/blob/main/deploy/compose/docker-compose.yaml) or [deploy/systemd/1password2otel.service](https://github.com/rknightion/1password2otel/blob/main/deploy/systemd/1password2otel.service)):

```sh
1password2otel --config /etc/1password2otel/config.yaml
```

5. Replay a bounded historical window (up to 120 days) without modifying `checkpoint.json` using `1password2otel backfill`.

## Further reading

- [Configuration and CLI reference](configuration.md)
- [Observability, log metadata, dashboard, and alerts](observability.md)
- [Generated OpenTelemetry metric schema](telemetry.md)
- [1Password Events API v3 wire contract and evidence](sources.md)
