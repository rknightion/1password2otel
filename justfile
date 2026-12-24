set shell := ["bash", "-euo", "pipefail", "-c"]

import 'semconv.just'

tools_dir := justfile_directory() + "/.tools"

# Keep this aligned with .github/workflows/ci.yml.
# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2
golangci_lint_version := "v2.16.0"
golangci_lint_dir := tools_dir + "/golangci-lint-" + golangci_lint_version

# Keep this aligned with the vulnerability job in .github/workflows/ci.yml.
# renovate: datasource=go depName=golang.org/x/vuln
govulncheck_version := "v1.11.0"

# renovate: datasource=docker depName=prom/prometheus
promtool_version := "v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"

# List available tasks.
default:
    @just --list </dev/null

# Install pinned tools and download Go dependencies.
setup: _install-golangci-lint
    go mod download
    uv sync --locked

# Install the pinned golangci-lint binary when PATH does not already provide the exact version.
[private]
_install-golangci-lint:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v golangci-lint >/dev/null 2>&1; then
        ver="$(golangci-lint version --short 2>/dev/null || true)"
        if [ "v${ver#v}" = "{{ golangci_lint_version }}" ]; then
            exit 0
        fi
    fi
    mkdir -p "{{ golangci_lint_dir }}"
    test -x "{{ golangci_lint_dir }}/golangci-lint" || GOBIN="{{ golangci_lint_dir }}" go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@{{ golangci_lint_version }}"

# Format Go files, Python files, and this justfile in place.
[group('dev')]
fmt:
    find . -name '*.go' -not -path './.tools/*' -not -path './codex/*' -not -path './vendor/*' -exec gofmt -w {} +
    uv run --locked ruff format
    just --fmt </dev/null

# Check formatting without changing files.
[group('check')]
[no-exit-message]
fmt-check: go-fmt-check python-fmt-check

[no-exit-message]
[private]
go-fmt-check:
    files="$(find . -name '*.go' -not -path './.tools/*' -not -path './codex/*' -not -path './vendor/*' -exec gofmt -l {} +)"; test -z "$files" || { echo "Go files require formatting:"; echo "$files"; exit 1; }
    just --fmt --check </dev/null

[no-exit-message]
[private]
python-fmt-check:
    uv run --locked ruff format --check

# Check Go packages with go vet and golangci-lint, and Python files with Ruff.
[group('check')]
[no-exit-message]
lint: go-lint python-lint

[no-exit-message]
[private]
go-lint: _install-golangci-lint
    #!/usr/bin/env bash
    set -euo pipefail
    pkgs=()
    while IFS= read -r dir; do
        pkgs+=("$dir")
    done < <(find . -name '*.go' -not -path './.tools/*' -not -path './codex/*' -not -path './vendor/*' -exec dirname {} + | sort -u)
    if [ ${#pkgs[@]} -ne 0 ]; then
        go vet "${pkgs[@]}"
    fi
    linter=""
    if command -v golangci-lint >/dev/null 2>&1; then
        ver="$(golangci-lint version --short 2>/dev/null || true)"
        if [ "v${ver#v}" = "{{ golangci_lint_version }}" ]; then
            linter="golangci-lint"
        fi
    fi
    if [ -z "$linter" ]; then
        linter="{{ golangci_lint_dir }}/golangci-lint"
    fi
    "$linter" run ./...

[no-exit-message]
[private]
python-lint:
    uv run --locked ruff check

# Type-check Python files with ty.
[group('check')]
[no-exit-message]
typecheck:
    uv run --locked ty check

# Build the local binary.
[group('build')]
build:
    go build -trimpath -o bin/1password2otel ./cmd/1password2otel

[private]
_build-linux arch:
    mkdir -p dist
    version="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"; \
    commit="${COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo none)}"; \
    if [ -n "${DATE:-}" ]; then \
        build_date="$DATE"; \
    elif [ -n "${SOURCE_DATE_EPOCH:-}" ]; then \
        build_date="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"; \
    else \
        build_date="$(TZ=UTC0 git show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD 2>/dev/null || echo 1970-01-01T00:00:00Z)"; \
    fi; \
    CGO_ENABLED=0 GOOS=linux GOARCH="{{ arch }}" GOWORK=off \
        go build -trimpath -buildvcs=false \
        -ldflags="-s -w -X main.version=${version} -X main.commit=${commit} -X main.date=${build_date}" \
        -o "dist/1password2otel-linux-{{ arch }}" ./cmd/1password2otel

# Build a reproducible static Linux amd64 binary into dist/.
[group('build')]
build-linux-amd64: (_build-linux "amd64")

# Build a reproducible static Linux arm64 binary into dist/.
[group('build')]
build-linux-arm64: (_build-linux "arm64")

# Build reproducible static Linux amd64 and arm64 binaries into dist/.
[group('build')]
build-static: build-linux-amd64 build-linux-arm64
    (cd dist && sha256sum 1password2otel-linux-amd64 1password2otel-linux-arm64 > SHA256SUMS)

# Run Python tests with pytest.
[group('check')]
[no-exit-message]
python-test:
    uv run --locked python -B -m pytest

[no-exit-message]
[private]
go-test: build test-race
    ./bin/1password2otel --version | grep -Ex '1password2otel .+'
    ./bin/1password2otel --help

# Run race-enabled Go tests, exercise the CLI, and run Python tests.
[group('check')]
[no-exit-message]
test: go-test python-test

# Run Go tests with the race detector.
[group('check')]
[no-exit-message]
test-race:
    pkgs=(); while IFS= read -r dir; do pkgs+=("$dir"); done < <(find . -name '*.go' -not -path './.tools/*' -not -path './codex/*' -not -path './vendor/*' -exec dirname {} + | sort -u); [ ${#pkgs[@]} -eq 0 ] || CGO_ENABLED=1 go test -race "${pkgs[@]}"

# Verify module checksums and ensure go.mod and go.sum are tidy.
[group('check')]
[no-exit-message]
mod-verify:
    go mod verify
    go mod tidy -diff

# Scan dependencies for known vulnerabilities.
[group('check')]
[no-exit-message]
vuln:
    go run golang.org/x/vuln/cmd/govulncheck@{{ govulncheck_version }} ./...

# Regenerate Grafana Schema V2 dashboards from grafana/build_dashboard.py.
[group('gen')]
grafana:
    uv run --locked python grafana/build_dashboard.py

# Fail if committed Grafana Schema V2 dashboards drifted from grafana/build_dashboard.py.
[group('check')]
[no-exit-message]
grafana-check:
    uv run --locked python -B grafana/build_dashboard.py --check

# Run promtool unit tests for Prometheus alert rules when promtool is installed.
[group('check')]
[no-exit-message]
alerts-check:
    promtool test rules alerts/rules/1password2otel_test.yaml

# Run the alert suite in the pinned Prometheus image (requires Docker).
[group('check')]
alerts-ci:
    docker run --rm --entrypoint /bin/promtool -v "{{ justfile_directory() }}/alerts:/alerts:ro" -w /alerts prom/prometheus:{{ promtool_version }} test rules rules/1password2otel_test.yaml

# Remove build output and downloaded tools.
[group('build')]
clean:
    rm -rf bin dist "{{ tools_dir }}"

# Run the Go slice of the gate, also run by hosted CI.
[group('check')]
[no-exit-message]
go-check: go-fmt-check go-lint go-test mod-verify

# Run the Python slice of the gate, also run by hosted CI.
[group('check')]
[no-exit-message]
python-check: python-fmt-check python-lint typecheck python-test grafana-check

# Run the local gate.
[group('check')]
check: fmt-check lint typecheck test mod-verify grafana-check

# Run the full CI superset (semconv-check requires a Docker daemon for otel/weaver).
[group('check')]
ci: check semconv-check alerts-ci
