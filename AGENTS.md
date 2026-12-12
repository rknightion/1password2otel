# 1password2otel

Read [DESIGN.md](DESIGN.md) and [docs/sources.md](docs/sources.md) before changing API transport, privacy filtering, or telemetry contracts.

Keep examples, tests, and fixtures strictly synthetic. Never commit credentials, OAuth tokens, real account/vault/item IDs, email addresses, hostnames, or public IP addresses in any tracked file, commit, issue, or pull request. Live API checks require explicit owner approval.

Keep 1Password wire types and HTTP transport isolated inside `internal/onepassword`. Keep file-reading guards in `internal/safefile`.

## Task interface

Run `just check` before submitting a change (with stdin from `/dev/null`). Keep formatting and module tidiness current as packages are added.
