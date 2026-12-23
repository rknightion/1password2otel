---
description: Pinned 1Password Events API v3 and OAuth v1 OpenAPI specifications, regional endpoints, rate limits, and verified EU wire-shape evidence.
kind: reference
reader: contributor
---

# 1Password Events API v3 evidence

Verified 12 December 2026 from official 1Password documentation, OpenAPI 3.1.0 specifications, and a read-only schema probe against `https://api.1password.eu`.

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

## Verified wire contract (EU read-only probe, 12 December 2026)

Confirmed via `1password2otel check --live --region eu --dump-redacted-schema` against `https://api.1password.eu`:

1. **`actor.type` values**: Observed `"user"`, `"service-account"`, and `"oauth-app"`.
   - `"user"` and `"service-account"` carry `actor.{id, type, name, email}` and full `context.{account, client, device, location, origin, os, session, user_agent}`.
   - `"oauth-app"` carries `actor.{id, type, linked_account}` (no `name`/`email`) and a minimal `context.{account, location, origin}` (with `location.ip_address` only; no `client`, `device`, `os`, `session`, or `user_agent`).
2. **`vault-item-usage` target layout**: Events carry two separate `targets[]` entries - `{type: "vault", vault: {id, type, type_description}}` and `{type: "vault-item", vault_item: {id, version}}`. `vault_item` does not nest `vault_id`.
3. **`targets[].vault.type` and `type_description` codes**:
   - `"E"` - `"everyone"` (shared Everyone vault)
   - `"G"` - `"generated-passwords"`
   - `"P"` - `"personal/employee"` (personal/Employee vault; hard-denied by `scope.mode: scoped`)
   - `"S"` - `"system"`
   - `"U"` - `"user-created"` (user-created shared vault)
4. **Result sort order**: The probe reported `ascending` for the page it inspected. The [CLI reference](configuration.md#cli-reference) explains how the current probe classifies order; an ascending result can include equal timestamps.
5. **Self-OAuth token events**: Each `POST /v1/oauth/token` call emits an audit event with `category: "access-token"`, `action: "api-access-token.api.create"`, `context.origin: "API Token Service"`, `actor.type: "oauth-app"`, `actor.id == <oauth_client_id>`, and target `{type: "api-access-token", api_access_token: {subject_type: "client", subject_id: <oauth_client_id>, token_hash: <64-char sha256 hex>}}`. Self-OAuth filtering matches deterministically on `actor.type == "oauth-app"`, `action == "api-access-token.api.create"`, and `actor.id == configured client_id`.
6. **Additional observed target types**: `account` (`domain`, `id`, `name`, `state`, `state_description`, `type`, `type_description` - e.g. state `"A"`/`"active"`, `"R"`/`"registered"`; type `"B"`/`"business"`), `delegated-session`, `device`, `group`, `oauth-application`, `report`, `sign-in`, `user`.

## Remaining empirical check

- Denied or rate-limited Service Account item reads were not observed during the read-only probe; verify whether failed Service Account reads emit `outcome.result: "failure"` events if a denial occurs in production or during an approved test.
