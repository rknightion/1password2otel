# Configuration

`1password2otel` loads a single YAML file parsed strictly with `go.yaml.in/yaml/v4` (`WithKnownFields` and `WithUniqueKeys`). Unknown fields, duplicate keys, and inline secrets are rejected at startup.

See [docs/config.example.yaml](config.example.yaml) for a complete synthetic template.

## Secret references

Every credential uses `*_file` XOR `*_env` (specifying both fails validation). File paths are read via `internal/safefile` (regular file check, 64 KiB cap).

- `onepassword.oauth.client_id_file` / `client_id_env` (required)
- `onepassword.oauth.client_secret_file` / `client_secret_env` (required)
- `privacy.hmac_key_file` / `hmac_key_env` (required when `actor_id_mode: hmac` or `emit_actor_hmac: true`; must be at least 32 bytes; raw binary 32-byte keys from `openssl rand 32` are preserved verbatim)
- `otlp.auth.basic_username_*` + `basic_password_*` XOR `otlp.auth.bearer_token_*` (optional; omit for unauthenticated local collectors)

## Environment precedence

Standard OpenTelemetry environment variables are honoured when the corresponding YAML key is unset. Explicit YAML values always win:

- `OTEL_EXPORTER_OTLP_ENDPOINT` -> base URL for `/v1/logs` and `/v1/metrics`
- `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` / `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` -> per-signal overrides
- `OTEL_EXPORTER_OTLP_HEADERS` -> merged under `otlp.headers` (cannot carry `Authorization` in YAML; use `otlp.auth`)
- `OTEL_RESOURCE_ATTRIBUTES` -> attached to OTLP Resources (`service.version` is always stripped from the Metrics Resource and pinned to the binary version on the Logs Resource)

## Scope and privacy modes

- **Default (`scope.mode: tenant`, `privacy.strip_pii: false`)**: Emits all 1Password Events API v3 events and fields into OTLP logs while suppressing the poller's own 15-minute `api-access-token.api.create` exchanges (`ignore_self_oauth_tokens: true`). Operational metrics remain strictly low-cardinality with zero PII.
- **Opt-in scoped mode (`scope.mode: scoped`)**: Fail-closed 6-step filter requiring at least one entry in `scope.vaults` or `scope.service_accounts` (each capped at 32 static aliases). Events touching Personal/Employee vaults (`vault.type == "P"`) are hard-denied.
- **Opt-in PII stripping (`privacy.strip_pii: true`)**: Structurally omits human names, emails, IP addresses, geolocation, device names, user agents, session IDs, and `diff` values at JSON decode time, paired with a defence-in-depth egress scrubber.
- **Keyed HMAC-SHA256 correlation**: Setting `privacy.actor_id_mode: hmac` or `privacy.emit_actor_hmac: true` produces versioned digests (`"h1:" + hex(hmac_sha256(key, "actor:" + id)[:16])`) for stable cross-event correlation.

## CLI reference

- `1password2otel --config <path>` - run the continuous poller daemon.
- `1password2otel check --config <path> [--live] [--dump-redacted-schema]` - validate config/secrets offline, or run a read-only live API probe without touching `checkpoint.lock`.
- `1password2otel healthcheck --config <path>` - probe loopback `admin.listen/healthz` (for container `HEALTHCHECK`).
- `1password2otel backfill --config <path> --since <RFC3339> --before <RFC3339>` - replay a bounded historical window using an ephemeral in-memory dedup set without modifying `checkpoint.json`.
- `1password2otel --version` - print build metadata.
