# Loop: 1password2otel
tier: guarded
tracker: github
landing: pr
gate: just check
ci-required: ci-success
ci-budget: 5m
guarded-paths: .github/workflows/**, .github/actions/**, .github/privacy/**, internal/config/**, deploy/**, justfile, LOOP.md, .release-please-manifest.json, release-please-config.json

Public repository: keep examples and fixtures synthetic. Never commit credentials, tokens,
organisation or account IDs, emails, hostnames or internal identifiers in any tracked file, issue
or pull request. Run `just` with stdin from `/dev/null`.

## Queue

- The queue is open issues labelled `ready` (`gh issue list --state open --label ready`).
- Never queue a `needs-triage` or `needs-owner` issue, or Renovate's Dependency Dashboard.
- Only the root writes issues and labels using `gh`; a lane returns the status and AC ticks it
  wants.

## Credentials

- Hosted CI runs credential-free against local `httptest` fixtures and local receivers.
- Never call live 1Password hosts without explicit owner approval. Keep credentials outside the
  repository.

## Traps

- Keep 1Password API types, OAuth client, and wire parsing inside `internal/onepassword`.
- Keep metrics strictly low-cardinality (zero PII, emails, IPs, or raw entity IDs on metric points).
- Do not place `.go` files inside gitignored `codex/`; save Go scratch notes as `.go.txt`.
