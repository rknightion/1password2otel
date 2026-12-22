---
description: Strict YAML schema, secret references, scope and privacy modes, item metadata enrichment, deployment manifests, and CLI reference for 1password2otel.
---

# Configuration

`1password2otel` loads a single YAML file (up to `262144` bytes) parsed strictly with `go.yaml.in/yaml/v4` (`WithKnownFields` and `WithUniqueKeys`). Unknown fields, duplicate keys, and inline secrets fail startup.

See [docs/config.example.yaml](https://github.com/rknightion/1password2otel/blob/main/docs/config.example.yaml) for a complete synthetic template.

## Secret references

Every credential uses `*_file` XOR `*_env` (specifying both fails validation). Secret files are read via `internal/safefile` (regular file check, `65536`-byte cap):

- `onepassword.oauth.client_id_file` / `client_id_env` (required)
- `onepassword.oauth.client_secret_file` / `client_secret_env` (required)
- `privacy.hmac_key_file` / `hmac_key_env` (required when `actor_id_mode: hmac` or `emit_actor_hmac: true`; must be at least 32 bytes; raw 32-byte binary keys from `openssl rand 32` are preserved verbatim while trailing CR/LF is stripped from printable ASCII keys)
- `enrichment.service_account_token_file` / `service_account_token_env` (required when `enrichment.mode: sdk`)
- `otlp.auth.basic_username_*` + `basic_password_*` XOR `otlp.auth.bearer_token_*` (optional; omit for unauthenticated local collectors)

## Settings reference

| Key | Default | Bounds / values | Purpose |
| --- | --- | --- | --- |
| `onepassword.region` | Required | `eu`, `us`, `ca`, `ent` | Regional Events API v3 and OAuth host (no default) |
| `onepassword.base_url` | From `region` | HTTPS URL (HTTP on loopback only) | Optional API base URL override |
| `onepassword.account_id` | `"-"` | `"-"` or 26-char account ID | Account path parameter |
| `onepassword.account_alias` | Empty | Up to 64 chars | Optional static alias emitted on log metadata |
| `polling.interval` | `60s` | `5s` to `24h` | Delay between poll cycles |
| `polling.initial_lookback` | `1h` | `1m` to `120d` (`2880h`) | Cold-start lookback when `checkpoint.json` does not exist |
| `polling.overlap` | `5m` | `0s` to `1h` | Overlap window re-scanned behind `scan_watermark` |
| `polling.late_index_margin` | `2m` | `0s` to `30m` | Safety margin behind server time on empty-poll cursor advancement |
| `polling.max_page_size` | `1000` | `1` to `1000` | Events requested per API page |
| `polling.max_pages_per_slice` | `50` | `1` to `500` | Page cap before adaptively halving a catch-up slice |
| `polling.catchup_slice_duration` | `1h` | `1m` to `24h` | Slice width used when backlog exceeds one slice |
| `polling.request_timeout` | `30s` | `2s` to `5m` | Per-request timeout for 1Password HTTP calls |
| `scope.mode` | `tenant` | `tenant`, `scoped` | Emit all events (`tenant`) or fail-closed allowlist (`scoped`) |
| `scope.vaults` | Empty | Up to 32 `vault_id: alias` entries | Static vault aliases for metrics/logs (and allowlist in `scoped` mode) |
| `scope.service_accounts` | Empty | Up to 32 `sa_id: alias` entries | Static service-account aliases (and allowlist in `scoped` mode) |
| `scope.include_service_account_lifecycle` | `true` | Boolean | Include service-account lifecycle events in `scoped` mode |
| `scope.control_plane_categories` | Empty | Documented v3 categories | Additional control-plane categories allowed in `scoped` mode |
| `scope.ignore_self_oauth_tokens` | `true` | Boolean | Suppress the poller's own 15-minute `api-access-token.api.create` events |
| `privacy.strip_pii` | `false` | Boolean | Structurally discard PII, `diff` values, and free-form catalog strings |
| `privacy.actor_id_mode` | `raw` (`omit` if `strip_pii: true`) | `raw`, `hmac`, `omit` | Format of `onepassword.actor.id` |
| `privacy.emit_actor_hmac` | `false` | Boolean | Also emit `onepassword.actor.hmac` (`h1:<32-hex>`) |
| `enrichment.mode` | `none` | `none`, `catalog_file`, `sdk` | Optional non-secret vault and item metadata lookup |
| `enrichment.catalog_file` | Empty | Regular JSON file (max `16777216` bytes) | Required in `catalog_file` mode, optional in `sdk` mode |
| `enrichment.include_personal_vaults` | `false` | `true`, `false` | Allow Personal and Employee item metadata in tenant mode. Requires a catalog file |
| `enrichment.vaults` | Empty | List of vault IDs | Optional vault allowlist when `enrichment.mode: sdk` |
| `enrichment.refresh_interval` | `5m` (`catalog_file`), `15m` (`sdk`) | `10s` to `24h` (`catalog_file`); `1m` to `24h` (`sdk`) | Background catalog refresh interval |
| `enrichment.retain_deleted` | `true` | Boolean | Retain historical ID-to-title entries across catalog refreshes |
| `state.directory` | `/var/lib/1password2otel` | Writable directory | Holds `checkpoint.lock` and atomic `checkpoint.json` |
| `state.max_dedup_entries` | `250000` | `1000` to `1000000` | Cap on salted overlap deduplication hashes in `checkpoint.json` |
| `otlp.endpoint` | From env | HTTP/HTTPS URL | Base OTLP endpoint (`/v1/logs` and `/v1/metrics` appended) |
| `otlp.logs_endpoint` / `metrics_endpoint` | From `otlp.endpoint` | HTTP/HTTPS URL | Optional per-signal OTLP overrides |
| `otlp.compression` | `gzip` | `gzip`, `none` | HTTP request compression |
| `otlp.timeout` | `15s` | `1s` to `5m` | Per-batch OTLP HTTP export timeout |
| `otlp.batch_size` | `128` | `1` to `512` | Maximum log records per OTLP batch |
| `otlp.metrics_interval` | `30s` | `5s` to `15m` | Periodic metric push interval |
| `otlp.headers` | Empty | `key: value` map | Extra OTLP headers (`Authorization` is rejected; use `otlp.auth`) |
| `admin.listen` | `127.0.0.1:8080` | Loopback `host:port` or `"disabled"` | Loopback-only `/healthz` listener |

## OTLP transport

When `otlp.auth` is set, or an OTLP headers environment variable supplies `Authorization`, the endpoints that receive it must use `https`. Plain `http` is then accepted only for `localhost` and loopback addresses. Without authentication, `http` works with any host, including with other headers such as a tenant ID.

## Redirects

The OAuth, Events API and OTLP clients do not follow HTTP redirects. A `3xx` response is reported as a failed request, so set `otlp.endpoint` or the per-signal endpoints to the final URL.

## Environment precedence

Standard OpenTelemetry environment variables are honoured when the corresponding YAML key is unset. Explicit YAML values always win:

- `OTEL_EXPORTER_OTLP_ENDPOINT` -> base URL for `/v1/logs` and `/v1/metrics`
- `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` / `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` -> per-signal overrides
- `OTEL_EXPORTER_OTLP_HEADERS` -> merged under `otlp.headers`
- `OTEL_RESOURCE_ATTRIBUTES` -> attached to OTLP Resources (`service.version` is always stripped from the Metrics Resource and pinned to the binary version on the Logs Resource)

`OTEL_EXPORTER_OTLP_CERTIFICATE`, `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`, `OTEL_EXPORTER_OTLP_CLIENT_KEY` and their `OTEL_EXPORTER_OTLP_METRICS_` variants apply to metrics export only. Log export uses the system trust store (or `SSL_CERT_FILE`) and sends no client certificate.

## Scope and privacy modes

- **Default (`scope.mode: tenant`, `privacy.strip_pii: false`)**: Emits all 1Password Events API v3 events and fields into OTLP logs while suppressing the poller's own 15-minute `api-access-token.api.create` exchanges (`ignore_self_oauth_tokens: true`). Operational metrics remain strictly low-cardinality with zero PII.
- **Opt-in scoped mode (`scope.mode: scoped`)**: Fail-closed 6-step filter requiring at least one entry in `scope.vaults` or `scope.service_accounts`. Events touching Personal/Employee vaults (`vault.type == "P"`) are hard-denied, and unmatched events are dropped as `unclassified` and counted in `onepassword2otel_events_excluded_total`.
- **Opt-in PII stripping (`privacy.strip_pii: true`)**: Structurally omits human names, emails, IP addresses, geolocation, device names, user agents, session IDs, target names/emails/models, and `diff` values at JSON decode time, paired with a defence-in-depth egress scrubber. Setting `privacy.strip_pii: true` drops PII from logs irreversibly; you cannot recover stripped fields from Loki later.
- **Keyed HMAC-SHA256 correlation**: Setting `privacy.actor_id_mode: hmac` or `privacy.emit_actor_hmac: true` produces versioned digests (`"h1:" + hex(hmac_sha256(key, "actor:" + id)[:16])`) for stable cross-event correlation without exposing raw user IDs.

## Optional item and vault metadata enrichment

1Password Events API v3 omits item titles, categories, tags, and vault names because they are client-side end-to-end encrypted. `1password2otel` supports two opt-in enrichment modes under `enrichment:` (default `mode: none`). Enriched metadata is emitted on OTLP log structured metadata only (`onepassword.item.title`, `onepassword.item.category`, `onepassword.item.tags`, `onepassword.vault.name`), never in Prometheus metric labels. Out-of-scope vaults are always excluded. Personal and Employee vaults are excluded by default. When `privacy.strip_pii` is `true`, free-form catalog strings (`onepassword.item.title`, `onepassword.item.tags`, `onepassword.vault.name`) are omitted and only known categorical `onepassword.item.category` values are retained.

On transient catalog refresh errors, both modes retain the last successfully loaded metadata in memory (stale-while-revalidate) and log a warning rather than halting audit polling.

- **`enrichment.mode: catalog_file`** (least privilege - zero vault keys inside `1password2otel`): Hot-reloads a read-only JSON file (`enrichment.catalog_file`, max `16777216` bytes, default `refresh_interval: 5m`) whenever its mtime or size changes. Accepts either the canonical `{"version":1,"vaults":{...},"items":{...}}` object format or raw JSON arrays emitted by `op item list --format json` or `agent-cred list`. Secret field arrays are structurally ignored, and `retain_deleted: true` (default) preserves historical ID-to-title mappings across item deletions. In Docker or Podman, bind-mount the parent directory (`./catalog:/etc/1password2otel/catalog:ro`) rather than a single file so atomic renames on the host trigger hot-reload without stale inodes.
- **`enrichment.mode: sdk`** (self-contained): Uses the official pure-Go (`wazero`) 1Password Go SDK (`enrichment.service_account_token_file` XOR `service_account_token_env`, default `refresh_interval: 15m`) to call `Vaults.List` and `Items.List` overviews only (never `Items.Get` or `Secrets.Resolve`). An optional `enrichment.vaults` list restricts listing to specific vault IDs.

!!! warning "1Password Service Account permission scope"
    1Password Service Accounts have no metadata-only permission: listing item overviews requires `Read Items` on the selected vaults, which also allows reading secret values with that token. Use a dedicated read-only Service Account scoped only to the vaults you want resolved (Service Accounts cannot access Personal/Employee vaults), or use `enrichment.mode: catalog_file` to keep vault decryption keys outside `1password2otel`.

### Personal and Employee items

!!! warning "Log access"
    Titles and tags can reveal financial accounts, names and other personal details to anyone who can read your logs. Turning enrichment off leaves existing logs in place until your backend removes them.

In tenant mode, set `include_personal_vaults` to allow item title, category and tags on events with a Personal or Employee vault target (`P`). The poller omits the catalog vault name even if the file contains it. With `privacy.strip_pii: true`, only known categories remain. Scoped mode still drops the whole event.

Use this configuration to combine shared vaults from the SDK with a file from your signed-in account.

```yaml
enrichment:
  mode: sdk
  service_account_token_file: /run/secrets/op_sa_token
  catalog_file: /etc/1password2otel/catalog/personal.json
  include_personal_vaults: true
  retain_deleted: false
```

Both sources refresh independently at the SDK interval. The SDK wins when both sources have the same ID. The `vaults` list only limits SDK reads. Include only the items you intend to expose in the file. To use a file alone, set `mode: catalog_file` and remove the token setting.

#### Schedule the export on macOS

Use the signed-in desktop account that owns the Personal vault. The Mac sends only item IDs, titles, categories and tags. The SSH user replaces `personal.json` atomically after checking the transfer size. If the export fails before replacement, the poller keeps reading the previous file.

1. Install `jq` and GNU Coreutils (`timeout`) and sign in to the [1Password CLI](https://www.1password.dev/cli/reference) with desktop app integration. Configure an SSH alias with a trusted host key and batch authentication.
2. Create a directory on the remote host that the SSH user can write to. The SSH user must be able to set the file's group to a group that the poller belongs to. Only give trusted readers membership of that group. The script sets file permissions to `0440`. Give the poller access to the directory and mount it read-only at `/etc/1password2otel/catalog`.
3. Copy `export-personal.zsh` and `refresh.command` from the [macOS example](https://github.com/rknightion/1password2otel/tree/main/deploy/macos) into a private directory outside your checkout. Run `chmod 700 export-personal.zsh refresh.command` there. Create `settings.json` beside them with mode `0600`. Replace the example values, including the numeric group ID. Keep credentials out of this file.

    ```json
    {
      "account": "ACCOUNT_SELECTOR",
      "vault_id": "VAULT_ID",
      "ssh_alias": "SSH_ALIAS",
      "remote_dir": "/srv/1password2otel/catalog",
      "remote_group": 65532
    }
    ```

4. Run `./refresh.command` and approve the desktop prompt if requested. Check `last-export` beside the script for the UTC completion time and `success` or `failure`. If it reports failure, check your account selection and SSH permissions, then retry manually. Run `1password2otel check --config <path>` in the poller environment. The offline check reads the file and reports counts without contacting the SDK. A live check sums both sources and can count an ID twice.
5. Copy `local.1password2otel.export.plist` into `~/Library/LaunchAgents/`. Set the absolute path to `refresh.command` in your copy. The export times out after three minutes. The template opens Terminal in the background daily at noon local time while you are logged in. It does not run at login. To launch directly without Terminal, leave only the absolute script path in the `ProgramArguments` array. Desktop approval may still be required.
6. Run `launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.1password2otel.export.plist`. To stop the job or unload an existing copy before replacing it, run `launchctl bootout "gui/$(id -u)/local.1password2otel.export"`.

For a manual export using the CLI's current account, run `./export-personal.zsh VAULT_ID SSH_ALIAS`. This form ignores `settings.json` and writes `~/1password2otel/catalog/personal.json` with mode `0600` on the remote host. The directory must already exist and the poller must have read access as the same user.

## Deployment

Reference manifests are maintained in the repository:

- Docker Compose (distroless, read-only rootfs, UID `65532`, dropped capabilities): [deploy/compose/docker-compose.yaml](https://github.com/rknightion/1password2otel/blob/main/deploy/compose/docker-compose.yaml)
- Hardened systemd unit: [deploy/systemd/1password2otel.service](https://github.com/rknightion/1password2otel/blob/main/deploy/systemd/1password2otel.service)

## CLI reference

- `1password2otel --config <path>` - run the continuous poller daemon.
- `1password2otel check --config <path> [--live] [--lookback <dur>] [--max-page-size <n>] [--dump-redacted-schema]` - validate config, secrets, and initial catalog load offline, or run a read-only live API probe without touching `checkpoint.lock`.
- `1password2otel check --live --region <eu|us|ca|ent> [--client-id-file <path>] [--client-secret-file <path>] [--account <id>] [--base-url <url>] [--timeout <dur>] [--lookback <dur>] [--max-page-size <n>] [--dump-redacted-schema]` - flag-only read-only API probe without a YAML config file (falls back to `OP_OAUTH_CLIENT_ID` and `OP_OAUTH_CLIENT_SECRET`).
  - `--base-url` has no default, so the URL comes from `--region`. When set, it replaces the region URL and `--region` is not needed. It must use HTTPS, or HTTP on loopback only.
  - `--timeout` is the HTTP request timeout. It defaults to `30s` and must be positive.
  - With `--config`, `check` ignores both flags. Use `onepassword.base_url` to override the URL there.
- `1password2otel healthcheck --config <path>` (or `--listen <host:port>`) - probe loopback `/healthz` for container `HEALTHCHECK`.
- `1password2otel backfill --config <path> --since <RFC3339> --before <RFC3339>` - replay a bounded historical window using an ephemeral in-memory dedup set without modifying `checkpoint.json`.
- `1password2otel --version` - print build version, commit, and build date.
