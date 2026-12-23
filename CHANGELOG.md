# Changelog

## [0.3.0](https://github.com/rknightion/1password2otel/compare/v0.2.0...v0.3.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* use the shared exporter names from the Weaver registry ([#86](https://github.com/rknightion/1password2otel/issues/86))

### Features

* use the shared exporter names from the Weaver registry ([#86](https://github.com/rknightion/1password2otel/issues/86)) ([5c6cd66](https://github.com/rknightion/1password2otel/commit/5c6cd667fff2178395e87b5d5d2caf341960bc8e))

## [0.2.0](https://github.com/rknightion/1password2otel/compare/v0.1.0...v0.2.0) (2026-12-21)


### ⚠ BREAKING CHANGES

* tighten transport settings for API and OTLP requests ([#65](https://github.com/rknightion/1password2otel/issues/65))

### Bug Fixes

* tighten transport settings for API and OTLP requests ([#65](https://github.com/rknightion/1password2otel/issues/65)) ([bf1e6c9](https://github.com/rknightion/1password2otel/commit/bf1e6c96651c39e3075cedd715cd1930ae41dba3))

## [0.1.0](https://github.com/rknightion/1password2otel/compare/v0.1.0...v0.1.0) (2026-12-13)


### Features

* add distroless image, GHCR publish/release workflows, Grafana V2 dashboard, and alert rules ([#7](https://github.com/rknightion/1password2otel/issues/7)) ([3ecc3e2](https://github.com/rknightion/1password2otel/commit/3ecc3e23a7386642a8377968be51034420b25a3f))
* add opt-in item/vault metadata enrichment and promote target and diff attributes ([#11](https://github.com/rknightion/1password2otel/issues/11)) ([a0bcfe9](https://github.com/rknightion/1password2otel/commit/a0bcfe903bc02c28b28f2bae0d9fc922fd91e9b7))
* add strict config loader, flock checkpoint store, and event processor ([#3](https://github.com/rknightion/1password2otel/issues/3)) ([20a0bfb](https://github.com/rknightion/1password2otel/commit/20a0bfb5b5e807b8a53f61a6980c7627d65aec93))
* add Weaver semconv, OTLP exporters, time-sliced poller, and full CLI ([#5](https://github.com/rknightion/1password2otel/issues/5)) ([6bc9f6a](https://github.com/rknightion/1password2otel/commit/6bc9f6ac561bdd7822c7ecb7a97ad31387b85287))
* allow opt-in Personal item enrichment alongside the SDK ([#13](https://github.com/rknightion/1password2otel/issues/13)) ([e9424f5](https://github.com/rknightion/1password2otel/commit/e9424f562368f029b492f79e9913e6ee09afe078))
* bootstrap 1password2otel repo, design docs, CI and live probe CLI ([#1](https://github.com/rknightion/1password2otel/issues/1)) ([a337d82](https://github.com/rknightion/1password2otel/commit/a337d820d583832021a2ef3d4367be7343b7fb20))
* **grafana:** add SIEM breakdown tab, actor_type filter, OAuth/poll duration panels, and formatted Loki logs ([#8](https://github.com/rknightion/1password2otel/issues/8)) ([4625246](https://github.com/rknightion/1password2otel/commit/4625246a0b736de024caa24514f174d064a19d75))
* schedule daily macOS catalogue exports with account selection ([#15](https://github.com/rknightion/1password2otel/issues/15)) ([0f0ba66](https://github.com/rknightion/1password2otel/commit/0f0ba667faaf08e26f5220c9e7180c266e2e7485))


### Bug Fixes

* keep the SDK client alive across catalogue refreshes ([#14](https://github.com/rknightion/1password2otel/issues/14)) ([e56977e](https://github.com/rknightion/1password2otel/commit/e56977e59e79377f8d70a013010627d4749e06c2))


### Continuous Integration

* automate release pull requests and publish tested candidates ([#16](https://github.com/rknightion/1password2otel/issues/16)) ([c2952fa](https://github.com/rknightion/1password2otel/commit/c2952fa9c4114c653f649e6345dd35432cc3650f))
