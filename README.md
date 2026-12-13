# 1password2otel

Standalone Go OpenTelemetry poller for the **1Password Events API v3**. Polls `GET /v3/accounts/{account}/audit-events` over read-only OAuth 2.0 client credentials (`audit-events.view`), enforces single-instance atomic checkpointing with zero audit payloads stored on local disk, and exports structured audit logs and low-cardinality operational metrics over OTLP/HTTP protobuf.

Documentation site: [m7kni.io/1password2otel](https://m7kni.io/1password2otel/) | Container image: `ghcr.io/rknightion/1password2otel:main`

## Features

- **Events API v3 and OAuth 2.0 only**: Regional endpoints (`eu`, `us`, `ca`, `ent`), in-memory 15-minute bearer token caching with proactive refresh, and single-retry recovery for 1Password's empty-body `403` token-expiry quirk.
- **Full-data default with opt-in scope and privacy controls**: Captures all Events API v3 fields in OTLP logs by default (`scope.mode: tenant`, `privacy.strip_pii: false`) with opt-in fail-closed vault/service-account scoping (`scope.mode: scoped`), opt-in structural PII stripping (`privacy.strip_pii: true`), and Day-1 keyed HMAC-SHA256 actor correlation (`h1:<32-hex>`). Operational metrics stay strictly low-cardinality in every mode.
- **Optional non-secret item and vault enrichment**: Resolves `onepassword.item.id` and `onepassword.vault.id` into human-readable item titles, categories, tags, and vault names on OTLP logs (never in metric labels, and always excluding Personal/Employee vaults) via either a hot-reloaded read-only `catalog_file` (zero vault keys in the poller) or the built-in pure-Go 1Password SDK overview refresher (`enrichment.mode: sdk`).
- **Synchronous durability without local payload storage**: Export-before-checkpoint over 1Password's 120-day replayable stream, exclusive `flock` ownership, atomic `checkpoint.json` (`scan_watermark`, `last_event_insert_time`, `client_fingerprint`, salted overlap dedup hashes), time-sliced catch-up with adaptive halving, OTLP `PartialSuccess` accounting, HTTP `400`/`413` binary-split poison isolation, and bounded `backfill` replay.
- **Built-in observability**: Weaver-managed semantic conventions (`telemetry/registry/`), Grafana Schema V2 dashboard (`dashboards/1password2otel.json`), Prometheus alert rules with `promtool` unit tests (`alerts/rules/`), and loopback `/healthz`.

## Quick start

```bash
just build </dev/null
./bin/1password2otel check --config /etc/1password2otel/config.yaml --live
./bin/1password2otel --config /etc/1password2otel/config.yaml
```

See:
- [DESIGN.md](DESIGN.md) - architecture, package boundaries, and durability invariants
- [docs/sources.md](docs/sources.md) - pinned OpenAPI specs and verified EU wire contract
- [docs/configuration.md](docs/configuration.md) and [docs/config.example.yaml](docs/config.example.yaml) - YAML schema, secret references, enrichment modes, and CLI reference
- [docs/telemetry.md](docs/telemetry.md) and [docs/observability.md](docs/observability.md) - generated metrics catalogue, log metadata, dashboard, and alert rules
- [deploy/compose/docker-compose.yaml](deploy/compose/docker-compose.yaml) and [deploy/systemd/1password2otel.service](deploy/systemd/1password2otel.service) - reference deployments
