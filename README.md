# 1password2otel - OpenTelemetry exporter for 1Password Events API v3

[![Documentation](https://img.shields.io/badge/docs-m7kni.io-003f40)](https://m7kni.io/1password2otel/)
[![CI](https://github.com/rknightion/1password2otel/actions/workflows/ci.yml/badge.svg)](https://github.com/rknightion/1password2otel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rknightion/1password2otel)](https://github.com/rknightion/1password2otel/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/rknightion/1password2otel/badge)](https://scorecard.dev/viewer/?uri=github.com/rknightion/1password2otel)
[![Licence: Apache-2.0](https://img.shields.io/github/license/rknightion/1password2otel)](LICENSE)

`1password2otel` collects audit logs from the **1Password Business and Enterprise
Events API v3** and sends them to your observability or SIEM backend. It runs as a
single Go binary and authenticates with read-only OAuth 2.0 client credentials
(`audit-events.view`). It saves its checkpoint on disk and keeps audit payloads out
of local state.

Configure an **OTLP/HTTP protobuf** endpoint to receive structured logs and
operational metrics. You can send through an OpenTelemetry Collector or Grafana
Alloy, or use the OTLP endpoints of your backend for each signal. See the
[configuration guide](docs/configuration.md#otlp-transport) and the
[Grafana dashboard and alert rules](docs/observability.md).

Targets Events API v3 only (no legacy v1/v2 bearer-token endpoints) and never reads secret values from 1Password vaults.

## Architecture

```mermaid
flowchart LR
    OP["1Password Events API v3 (OAuth 2.0)"] -->|"GET /v3/accounts/.../audit-events"| POLLER["1password2otel (Go binary)"]
    CAT["Optional metadata catalog (JSON file or 1Password SDK overviews)"] -.->|"item titles, categories, vault names"| POLLER
    POLLER <-->|"flock + atomic checkpoint.json (no payloads)"| STATE["Local state directory"]
    POLLER -->|"OTLP/HTTP protobuf logs"| LOGS["Grafana Loki / OTLP Collector / SIEM"]
    POLLER -->|"OTLP/HTTP protobuf metrics"| METRICS["OTLP metrics endpoint / Collector"]
```

## Quick start

1. Create a read-only 1Password OAuth application with scope `audit-events.view` in your 1Password region (`eu`, `us`, `ca`, or `ent`).
2. Copy [docs/config.example.yaml](docs/config.example.yaml) to `config.yaml` and supply credentials via mode-`0400` secret files or environment variables.
3. Validate configuration and run a read-only connectivity check without writing checkpoint state, then start polling.

### Container image

Signed multi-arch distroless images (`linux/amd64`, `linux/arm64`) are published to GHCR at `ghcr.io/rknightion/1password2otel:latest` (or pin a version from [Releases](https://github.com/rknightion/1password2otel/releases) without the leading `v`; `:main` tracks development builds). See [deploy/compose/docker-compose.yaml](deploy/compose/docker-compose.yaml) for a hardened non-root (`65532:65532`) Compose stack.

```sh
docker run --rm \
  -v "$PWD/config.yaml:/etc/1password2otel/config.yaml:ro" \
  -v "$PWD/secrets:/run/secrets:ro" \
  ghcr.io/rknightion/1password2otel:latest \
  check --config /etc/1password2otel/config.yaml --live
```

### Static binary or source

Prebuilt reproducible Linux `amd64` and `arm64` tarballs with SHA-256 checksums, SPDX/CycloneDX SBOMs, and keyless Cosign signatures are available on [Releases](https://github.com/rknightion/1password2otel/releases). To build locally from source:

```sh
just build </dev/null
./bin/1password2otel check --config /etc/1password2otel/config.yaml --live
./bin/1password2otel --config /etc/1password2otel/config.yaml
```

Replay a bounded historical window (up to 120 days) without modifying `checkpoint.json`:

```sh
./bin/1password2otel backfill --config /etc/1password2otel/config.yaml \
  --since 2026-12-01T00:00:00Z --before 2026-12-02T00:00:00Z
```

## Features

- **Events API v3 and OAuth 2.0 only** - Regional endpoints (`eu`, `us`, `ca`, `ent`), in-memory 15-minute bearer token caching with proactive refresh, and single-retry recovery for 1Password's empty-body `403` token-expiry behaviour.
- **Full-data default with opt-in scope and privacy controls** - Captures all Events API v3 fields in OTLP logs by default (`scope.mode: tenant`, `privacy.strip_pii: false`) while suppressing its own 15-minute OAuth token exchanges. Supports opt-in fail-closed vault and service-account scoping (`scope.mode: scoped`), opt-in structural PII stripping (`privacy.strip_pii: true`), and Day-1 keyed HMAC-SHA256 actor correlation (`h1:<32-hex>`). Operational metrics stay strictly low-cardinality in every mode.
- **Optional item and vault metadata enrichment** - Adds item titles, categories, tags, and shared vault names to logs only via a hot-reloaded read-only JSON catalog (`catalog_file`), the pure-Go 1Password SDK (`sdk`, overview listing only), or both. Personal and Employee item enrichment requires an explicit opt-in.
- **Synchronous durability without local payload storage** - Export-before-checkpoint over 1Password's 120-day replayable stream, exclusive `flock` ownership, atomic `checkpoint.json` (`scan_watermark`, `last_event_insert_time`, `client_fingerprint`, salted overlap dedup hashes), time-sliced catch-up with adaptive halving, OTLP `PartialSuccess` accounting, HTTP `400`/`413` binary-split poison isolation, and bounded `backfill` replay.
- **Built-in observability** - Weaver-managed semantic conventions (`telemetry/registry/`), generated Grafana Schema V2 dashboard (`dashboards/1password2otel.json`), Prometheus alert rules with `promtool` unit tests (`alerts/rules/`), quiet-account vs broken-pipeline health separation, and loopback `/healthz`.

## Documentation

Full documentation is published at [m7kni.io/1password2otel](https://m7kni.io/1password2otel/). Key repository references:

| Guide | Covers |
| --- | --- |
| [docs/configuration.md](docs/configuration.md) | YAML schema, secret references, scope/privacy modes, metadata enrichment, and CLI reference |
| [docs/config.example.yaml](docs/config.example.yaml) | Complete synthetic configuration template |
| [docs/macos-export.md](docs/macos-export.md) | Scheduled Personal vault catalogue export from a Mac |
| [docs/observability.md](docs/observability.md) | OTLP log structured metadata, Grafana Schema V2 dashboard, Prometheus alert rules, and LogQL queries |
| [docs/telemetry.md](docs/telemetry.md) | Weaver-generated OpenTelemetry metrics catalogue |
| [docs/sources.md](docs/sources.md) | Pinned OpenAPI specifications and verified Events API v3 wire contract |
| [DESIGN.md](DESIGN.md) | Architecture, package boundaries, and durability invariants |
| [deploy/compose/docker-compose.yaml](deploy/compose/docker-compose.yaml) | Hardened Docker Compose deployment |
| [deploy/systemd/1password2otel.service](deploy/systemd/1password2otel.service) | Hardened systemd unit |
| [deploy/macos/](deploy/macos/) | Scheduled macOS helper for exporting Personal vault item metadata |
