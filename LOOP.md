# Loop: 1password2otel
tier: guarded
tracker: github
landing: pr
gate: just check
ci-required: ci-success
ci-budget: 17m
guarded-paths: .github/privacy/**, .github/workflows/publish.yml, .github/workflows/release.yml, .github/workflows/release-please.yml, .github/workflows/auto-rc.yml, .github/workflows/grafana-sync.yml, internal/config/**, internal/onepassword/oauth.go, internal/safefile/**, deploy/**, LOOP.md

Public repository: keep examples and fixtures synthetic. Never commit credentials, tokens,
organisation or account IDs, emails, hostnames or internal identifiers in any tracked file, issue
or pull request. Run `just` with stdin from `/dev/null`.

## Queue

- Never queue a `needs-triage` or `needs-owner` issue, or Renovate's Dependency Dashboard.

## Credentials

- Hosted CI runs credential-free against local `httptest` fixtures and local receivers.
- Never call live 1Password hosts without explicit owner approval. Keep credentials outside the
  repository.

## Traps

- Keep 1Password API types, OAuth client, and wire parsing inside `internal/onepassword`.
- Keep metrics strictly low-cardinality (zero PII, emails, IPs, or raw entity IDs on metric points).
- Do not place `.go` files inside gitignored `codex/`; save Go scratch notes as `.go.txt`.
