# 1password2otel

`1password2otel` is a standalone Go poller for the 1Password Business Events API v3 (`/v3/accounts/-/audit-events`). It exports structured audit events as OpenTelemetry logs and low-cardinality operational telemetry as OpenTelemetry metrics over OTLP/HTTP protobuf.

## Why a dedicated poller

- **Durable at-least-once delivery**: Persists an exclusive `flock`-protected checkpoint (`checkpoint.json`) only after the OTLP log backend acknowledges every batch, with a bounded salted deduplication set across overlapping poll windows.
- **Deterministic privacy and scoping**: Defaults to full tenant SIEM visibility while suppressing its own 15-minute OAuth token noise (`ignore_self_oauth_tokens: true`), and supports fail-closed scoped vault/service-account filtering, structural PII stripping at decode time, and keyed HMAC-SHA256 actor correlation (`h1:<32-hex>`).
- **Quiet account vs broken pipeline**: Tracks `poll_last_success_timestamp_seconds` and `stream_caught_up` separately from `checkpoint_timestamp_seconds`, so a quiet account never pages as a broken feed.
- **Low-cardinality metrics**: Strips `service.version` from the Metrics Resource (publishing it via `onepassword2otel.build_info`) and maps Service Accounts and vaults to bounded static aliases.

## Quick start

1. Create a read-only 1Password OAuth application with scope `audit-events.view` in your 1Password region (`eu`, `us`, `ca`, or `ent`).
2. Store credentials in mode-`0400` secret files (or environment variables) and write a strict YAML config based on [Configuration](configuration.md).
3. Validate configuration and run a read-only connectivity probe without touching checkpoint state:

```sh
1password2otel check --config /etc/1password2otel/config.yaml --live
```

4. Start the poller (or run the signed distroless container `ghcr.io/rknightion/1password2otel:main` as UID `65532`):

```sh
1password2otel --config /etc/1password2otel/config.yaml
```

## Further reading

- [Configuration and CLI reference](configuration.md)
- [Observability, dashboard, alerts, and LogQL](observability.md)
- [Generated OpenTelemetry metric schema](telemetry.md)
- [1Password Events API v3 wire contract and evidence](sources.md)
