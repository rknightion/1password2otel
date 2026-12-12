# 1password2otel

Standalone OpenTelemetry poller for the [1Password Events API v3](https://www.1password.dev/events-api/v3).

Collects 1Password Business and Enterprise audit events (item usage, service accounts, sign-in attempts, vault permissions, admin changes, and workload brokering) via OAuth 2.0 client credentials and exports structured OpenTelemetry logs and low-cardinality operational metrics over OTLP/HTTP protobuf.

## Status

Phase 0 repository bootstrap and read-only wire-shape probe CLI (`1password2otel check --live --dump-redacted-schema`). See [DESIGN.md](DESIGN.md) for the architecture and [docs/sources.md](docs/sources.md) for the pinned upstream API contracts.

## Quick start (Phase 0 live probe)

Verify read-only OAuth credentials (`audit-events.view`) and inspect the redacted structural schema of your account's Events API v3 responses without printing any names, emails, IPs, IDs, tokens, or change values:

```sh
just build
./bin/1password2otel check --live \
  --region eu \
  --client-id-file /path/to/client_id \
  --client-secret-file /path/to/client_secret \
  --dump-redacted-schema
```

## Development

Run the local verification gate:

```sh
just check
```
