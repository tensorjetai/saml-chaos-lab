# Changelog

All notable changes to SAML Chaos Lab are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.4] - 2026-12-10

### Added

- SP identity, TLS, port, and config CLI flags for the browser runner
  (`saml-chaos-lab test --sp-entity-id`, TLS/profile controls, `--port`).
- Launch documentation: SECURITY.md, CHANGELOG.md, CONTRIBUTING.md.

### Changed

- SAML-SIG-001 hardened against the abuse-corpus variants found in review.
- Dependabot grouping + Prettier ignores for CI-managed files.

## [0.1.3] - 2026-11-18

### Fixed

- Browser runner bypasses CSP when replaying the ACS form, captures ACS rejections, and supports `accept_or_reject` expectations.

### Added

- `--sign-mode`, `--failure-url`, unsolicited route, and a loopback probe endpoint.

## [0.1.2] - 2026-11-16

### Added

- npm OIDC Trusted Publishing workflow and release scripts.

### Fixed

- Clean proxy teardown and obfuscation-safe replay form in the browser runner.

## [0.1.1] - 2026-11-13

### Changed

- Version alignment across the open-core workspace.

## [0.1.0] - 2026-11-13

### Added

- Initial public Apache-2.0 open-core release: ephemeral signed SAML 2.0 IdP, headless-Chromium ACS fault injection, 6 baseline scenarios (`SAML-BASE-001`, `TIME-001`, `AUD-001`, `DEST-001`, `ISS-001`, `SIG-001`), IdP metadata export, GitHub Action (`action.yml`), and fail-closed target-safety guards.

[0.1.3]: https://github.com/tensorjetai/saml-chaos-lab/releases/tag/v0.1.3
