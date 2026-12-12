# OpenTelemetry Weaver recipes for 1password2otel.

# renovate: datasource=docker depName=otel/weaver
weaver_version := "v0.29.0@sha256:b54cbea7eab65797a68523244dfe91b075dcdca5da08138725c4380450b1f9ee"
weaver_image := "otel/weaver:" + weaver_version
weaver := 'docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "' + justfile_directory() + ':/src" -w /src/telemetry "' + weaver_image + '"'

# Check the telemetry registry and regenerate internal/telemetry/semconv and docs/telemetry.md.
[group('gen')]
semconv:
    mkdir -p "{{ justfile_directory() }}/internal/telemetry/semconv" "{{ justfile_directory() }}/docs"
    {{ weaver }} registry check -r registry
    {{ weaver }} registry generate -r registry -t templates go /src/internal/telemetry/semconv
    {{ weaver }} registry generate -r registry -t templates markdown /src/docs
    gofmt -w "{{ justfile_directory() }}/internal/telemetry/semconv"

# Fail if the telemetry registry is invalid or the generated Go code or Markdown docs drifted.
[group('check')]
semconv-check:
    #!/usr/bin/env bash
    set -euo pipefail
    tools_dir="{{ justfile_directory() }}/.tools"
    mkdir -p "$tools_dir"
    out=$(mktemp -d "${tools_dir}/semconv-check.XXXXXX")
    trap 'rm -rf "$out"' EXIT
    rel="/src/.tools/$(basename "$out")"
    {{ weaver }} registry check -r registry
    {{ weaver }} registry generate -r registry -t templates go "${rel}/go"
    {{ weaver }} registry generate -r registry -t templates markdown "${rel}/markdown"
    gofmt -w "$out/go"
    diff -ru "{{ justfile_directory() }}/internal/telemetry/semconv" "$out/go"
    diff -u "{{ justfile_directory() }}/docs/telemetry.md" "$out/markdown/telemetry.md"
    echo "semconv: generated files are current"
