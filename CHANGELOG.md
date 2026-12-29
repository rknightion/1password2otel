# Changelog

## [0.4.3](https://github.com/rknightion/1password2otel/compare/v0.4.2...v0.4.3) (2026-12-29)


### Bug Fixes

* retain nested target IDs in strict event processing ([#197](https://github.com/rknightion/1password2otel/issues/197)) ([40e3c46](https://github.com/rknightion/1password2otel/commit/40e3c4616206f5a891e854ec9d77ac9e41df6c3c))

## [0.4.2](https://github.com/rknightion/1password2otel/compare/v0.4.1...v0.4.2) (2026-12-26)


### Bug Fixes

* **events:** retain v3 linked account, device name, and sign-in firewall fields with strict isolation ([#170](https://github.com/rknightion/1password2otel/issues/170)) ([4d498ce](https://github.com/rknightion/1password2otel/commit/4d498cefd8363142c1262aeffd63378c0f13e9d9))

## [0.4.1](https://github.com/rknightion/1password2otel/compare/v0.4.0...v0.4.1) (2026-12-25)


### Bug Fixes

* **poller:** log and surface checkpoint save failure after export error ([#157](https://github.com/rknightion/1password2otel/issues/157)) ([945b3cc](https://github.com/rknightion/1password2otel/commit/945b3cc43b1881382d4fd8cb454c150d6abac4d7))
* **telemetry:** fail fast on invalid OTLP metrics TLS environment variables ([#160](https://github.com/rknightion/1password2otel/issues/160)) ([9949399](https://github.com/rknightion/1password2otel/commit/9949399b8d31aa974951ac75b88f6f034a1d7459))


### Performance

* **poller:** deduplicate events by header before full projection ([#162](https://github.com/rknightion/1password2otel/issues/162)) ([3cea67b](https://github.com/rknightion/1password2otel/commit/3cea67b293ea522eb7254154bdf359411a2a4343))


### Refactoring

* remove unused SortedFieldPaths and LogRecord.TimestampClamped ([#156](https://github.com/rknightion/1password2otel/issues/156)) ([5871789](https://github.com/rknightion/1password2otel/commit/587178982f03e345ae12820c05ea9ce464da9aa0))

## [0.4.0](https://github.com/rknightion/1password2otel/compare/v0.3.2...v0.4.0) (2026-12-24)


### Features

* **backfill:** add --dry-run preview mode and proactive rate-limit pacing ([#147](https://github.com/rknightion/1password2otel/issues/147)) ([fca7c3a](https://github.com/rknightion/1password2otel/commit/fca7c3a904bf1d956ac6aebc2d8483db9700a401))
* **check:** verify state, checkpoint, and OTLP logs in live preflight ([#150](https://github.com/rknightion/1password2otel/issues/150)) ([0c15a19](https://github.com/rknightion/1password2otel/commit/0c15a191e959aa43a27676f1361b0f594fb73d69))
* **events:** emit standard OpenTelemetry SIEM attributes by default ([#141](https://github.com/rknightion/1password2otel/issues/141)) ([d01ed2b](https://github.com/rknightion/1password2otel/commit/d01ed2bcf3479cf69637cdafbb061767dc568137))
* **otlp:** support OTLP TLS and mTLS environment variables for logs ([#143](https://github.com/rknightion/1password2otel/issues/143)) ([fbbd1db](https://github.com/rknightion/1password2otel/commit/fbbd1dbc00bf6f1e9b144154704c10ae7b11da44))


### Bug Fixes

* **schema:** restrict redacted schema probe to documented vocabularies ([#145](https://github.com/rknightion/1password2otel/issues/145)) ([73e5137](https://github.com/rknightion/1password2otel/commit/73e5137e910a54b448a83fa82816a2d12e206473))


### Performance

* **checkpoint:** write compact JSON and skip redundant last-page save ([#138](https://github.com/rknightion/1password2otel/issues/138)) ([5625dd6](https://github.com/rknightion/1password2otel/commit/5625dd6b8ff29a4bd4f5e6ef5a839a93f8f5e10e))

## [0.3.2](https://github.com/rknightion/1password2otel/compare/v0.3.1...v0.3.2) (2026-12-24)


### Bug Fixes

* **otlp:** fail and retry unreadable non-empty 2xx logs responses ([#125](https://github.com/rknightion/1password2otel/issues/125)) ([1f30ada](https://github.com/rknightion/1password2otel/commit/1f30ada398d1c45ec05a59ca0e3aebe8c683e768))
* **poller:** log and count audit event decode errors during backfill ([#133](https://github.com/rknightion/1password2otel/issues/133)) ([a5ff656](https://github.com/rknightion/1password2otel/commit/a5ff656e717807ddd2c48b6abb8fa0dbe0d8ed22))
* **poller:** record per-record metrics for all records in partially rejected OTLP batches ([#130](https://github.com/rknightion/1password2otel/issues/130)) ([2da2787](https://github.com/rknightion/1password2otel/commit/2da27874201567784ad82365539d7cd7c1d056c4))
* **schema:** validate observed enum values and field keys in redacted probe ([#127](https://github.com/rknightion/1password2otel/issues/127)) ([27737c4](https://github.com/rknightion/1password2otel/commit/27737c4169bdcee11ecdec3b64461763dcc14329))

## [0.3.1](https://github.com/rknightion/1password2otel/compare/v0.3.0...v0.3.1) (2026-12-23)


### Bug Fixes

* **alerts:** match the stale poll fallback by instance ([#98](https://github.com/rknightion/1password2otel/issues/98)) ([ffb31e3](https://github.com/rknightion/1password2otel/commit/ffb31e3f4af03996ef4fe58e7775888a63f50176))
* **backfill:** exclude the upper time bound ([#109](https://github.com/rknightion/1password2otel/issues/109)) ([bd05a5b](https://github.com/rknightion/1password2otel/commit/bd05a5bd5edfa0d2f63eb8fae4e07af4e566ef5a))
* **check:** compare schema timestamps by instant ([#116](https://github.com/rknightion/1password2otel/issues/116)) ([6d391cf](https://github.com/rknightion/1password2otel/commit/6d391cf25195a0cc132c977644b98747e172941e))
* **poller:** checkpoint partial acknowledgements per request ([#101](https://github.com/rknightion/1password2otel/issues/101)) ([f5c71fd](https://github.com/rknightion/1password2otel/commit/f5c71fd2ca34fe5bcf7cbbc45a6aa917ad29ad8b))
* **poller:** try the minimum slice after a refused continuation ([#103](https://github.com/rknightion/1password2otel/issues/103)) ([6f97f0a](https://github.com/rknightion/1password2otel/commit/6f97f0a5d2f32d79fa97505c518e1b4eaa4a7147))


### Refactoring

* **catalog:** remove unused refresh bookkeeping ([#118](https://github.com/rknightion/1password2otel/issues/118)) ([9cf81de](https://github.com/rknightion/1password2otel/commit/9cf81de57ab526f7b763540d5e9a9ee63e037615))
* **check:** share the live Events API probe ([#105](https://github.com/rknightion/1password2otel/issues/105)) ([d4d30f5](https://github.com/rknightion/1password2otel/commit/d4d30f5d1ae4d28674f0d7a902825ca70ac4a085))
* **config:** share OTLP endpoint precedence ([#113](https://github.com/rknightion/1password2otel/issues/113)) ([356a545](https://github.com/rknightion/1password2otel/commit/356a545f862fd7b2fda87a09ab2b85d16633f706))
* **events:** classify audit categories in one place ([#111](https://github.com/rknightion/1password2otel/issues/111)) ([faaaf59](https://github.com/rknightion/1password2otel/commit/faaaf5985083372cb4fac943240e1fd82e1e8864))
* **grafana:** declare panels with their placements ([#119](https://github.com/rknightion/1password2otel/issues/119)) ([5af192d](https://github.com/rknightion/1password2otel/commit/5af192dbdddf96f88d7f642896f5a78244d47b68))
* **grafana:** share the panel envelope ([#97](https://github.com/rknightion/1password2otel/issues/97)) ([43b8100](https://github.com/rknightion/1password2otel/commit/43b81001ce98c4847df296132141f40c84275a52))
* remove unused internal state and methods ([#112](https://github.com/rknightion/1password2otel/issues/112)) ([7f2f2b1](https://github.com/rknightion/1password2otel/commit/7f2f2b1ad406909f2ae6fe87d4cf2be749adca31))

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
