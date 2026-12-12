# 1Password Events API v3 evidence

Verified 12 December 2026 from official 1Password documentation and OpenAPI 3.1.0 specifications. No live tenant queries have been executed yet.

## Pinned specifications and documentation

- **Events API v3 OpenAPI 3.1.0**: `https://www.1password.dev/static/files/events-api/events-api-v3_2026-12-01.yaml`
- **OAuth API v1 OpenAPI 3.1.0**: `https://www.1password.dev/static/files/users-api/1password-oauth-api_v1_2026-10-05.yaml`
- **Get started & reference**: `https://www.1password.dev/events-api/v3/get-started`, `https://www.1password.dev/events-api/v3/reference/retrieve-audit-events`
- **Conventions & OAuth**: `https://www.1password.dev/events-api/v3/conventions`, `https://www.1password.dev/events-api/v3/manage-integrations`, `https://www.1password.dev/users-api/conventions`
- **Availability, catalogue & migration**: `https://www.1password.dev/events-api/v3/data-availability`, `https://www.1password.dev/events-api/v3/audit-events`, `https://www.1password.dev/events-api/v3/migrate-from-v2`, `https://www.1password.dev/events-api/v3/changelog`
- **Security & Service Account limits**: `https://support.1password.com/events-reporting/`, `https://support.1password.com/events-reporting-security/`, `https://www.1password.dev/service-accounts/rate-limits`

## Verified API contracts

### Lifecycle and deprecations

- Events API v3 GA: **1 December 2026**.
- Events API v3 Beta (`events.1password.*/api/v3/auditevents`) EOL: **31 December 2026**.
- Legacy Events API v1/v2 bearer-token endpoints (`events.1password.*/api/v{1,2}/*`) EOL: **30 June 2027**.

### Regional base URLs

Use the same base URL for OAuth token exchange (`POST /v1/oauth/token`) and audit events (`GET /v3/accounts/{account}/audit-events`). No trailing slash on paths.

| Region | Base URL |
| --- | --- |
| `eu` | `https://api.1password.eu` |
| `us` | `https://api.1password.com` |
| `ca` | `https://api.1password.ca` |
| `ent` | `https://api.ent.1password.com` |

### OAuth 2.0 client credentials

- Grant: `grant_type=client_credentials` (`Content-Type: application/x-www-form-urlencoded`).
- Client auth: HTTP Basic `Authorization: Basic base64(client_id:client_secret)` (recommended; never send both Basic header and form credentials).
- Scope: `audit-events.view` (immutable per OAuth application; read-only; tenant-wide visibility across all vaults and categories).
- Token TTL: 15 minutes (`expires_in: 900`), opaque bearer token (`op_o_c_...`), `Cache-Control: no-store`, no refresh token.
- **Expired-token quirk**: An expired access token can return `403 Forbidden` with an empty body as well as `401 Unauthorized`. Real scope/account failures return `403` with JSON `{"code": "permission_denied", ...}`.

### Query parameters, retention, and rate limits

- `start_time` / `end_time`: RFC 3339 (up to 9 fractional digits), strictly exclusive (`start_time < insert_time < end_time`), filtering on `insert_time` (not `create_time`).
- `max_page_size`: `0..1000` (0 or omitted defaults to 100).
- `page_token`: opaque continuation token from `next_page_token` (empty on final page). Sending `start_time` or `end_time` alongside `page_token`, or sending an empty `page_token=`, returns `400 Bad Request`.
- Retention: **120 days** (`start_time` older than 120 days is clamped by the server).
- Events API rate limits (account-wide across v3 integrations): **600 req/min** and **30,000 req/hour**, reported via `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (Unix seconds), and `429` + `Retry-After` (seconds).
- OAuth API rate limits (shared across `/token`, `/introspect`, `/revoke`): **60 req/min** and **3,600 req/hour** per OAuth app; **600 req/min** and **36,000 req/hour** per account (`429` `slow_down` + `Retry-After`).
- Vault and item titles are client-side end-to-end encrypted and are not returned by the Events API.

## Open questions for Phase 0 live probe

Run `1password2otel check --live --dump-redacted-schema` against a real account (with explicit owner approval) to confirm these six undocumented wire details before locking Phase 1 decoders and Weaver enums:

1. Exact `actor.type` wire string for Service Accounts (`Actor.type` is typed only as `string` in OpenAPI).
2. Exact `targets[]` layout on `vault-item-usage` events (separate `{type: "vault", id}` target vs nested `vault_item.vault_id`).
3. Exact `vault.type` code for Employee / Personal vaults (shared user-created vaults use `"U"`).
4. Upstream result sort order across pages and observed `page_token` behaviour.
5. Whether `POST /v1/oauth/token` emits `api-access-token.api.create` on each 15-minute exchange and which field carries `client_id`.
6. Empirical confirmation of whether denied/throttled Service Account item reads emit any v3 audit event.
