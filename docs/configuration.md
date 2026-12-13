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

## Optional item and vault metadata enrichment

1Password Events API v3 omits item titles, categories, tags, and vault names because they are client-side end-to-end encrypted. `1password2otel` supports two opt-in enrichment modes under `enrichment:` (default `mode: none`). Enriched metadata is emitted on OTLP log structured metadata only (`onepassword.item.title`, `onepassword.item.category`, `onepassword.item.tags`, `onepassword.vault.name`), never in Prometheus metric labels, and Personal/Employee vaults (`vault.type == "P"`) are always excluded. When `privacy.strip_pii` is `true`, free-form catalog strings (`onepassword.item.title`, `onepassword.item.tags`, `onepassword.vault.name`) are omitted and only known categorical `onepassword.item.category` values are retained:

- **`enrichment.mode: catalog_file`** (least privilege - zero vault keys inside `1password2otel`): Hot-reloads a read-only JSON file (`enrichment.catalog_file`, default `refresh_interval: 5m`) whenever its mtime or size changes. Accepts either the canonical `{"version":1,"vaults":{...},"items":{...}}` object format or raw JSON arrays emitted by `op item list --format json` / `agent-cred list`. Secret field arrays are structurally ignored, and `retain_deleted: true` (default) preserves historical ID-to-title mappings across item deletions.
- **`enrichment.mode: sdk`** (self-contained): Uses the official pure-Go 1Password Go SDK (`enrichment.service_account_token_file` XOR `service_account_token_env`, default `refresh_interval: 15m`) to call `Vaults.List` and `Items.List` overviews only (never `Items.Get` or `Secrets.Resolve`). An optional `enrichment.vaults` list restricts listing to specific vault IDs. Note that 1Password Service Accounts have no metadata-only permission, so `read_items` on the selected vaults is required by 1Password.

## CLI reference

- `1password2otel --config <path>` - run the continuous poller daemon.
- `1password2otel check --config <path> [--live] [--dump-redacted-schema]` - validate config/secrets offline, or run a read-only live API probe without touching `checkpoint.lock`.
- `1password2otel healthcheck --config <path>` - probe loopback `admin.listen/healthz` (for container `HEALTHCHECK`).
- `1password2otel backfill --config <path> --since <RFC3339> --before <RFC3339>` - replay a bounded historical window using an ephemeral in-memory dedup set without modifying `checkpoint.json`.
- `1password2otel --version` - print build metadata.
