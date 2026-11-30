# Contributing to SAML Chaos Lab

SAML Chaos Lab spins up a signed, ephemeral SAML 2.0 IdP locally, drives a real Chromium browser through a Service Provider's SSO flow, and injects tampered assertions into the ACS. Two properties to protect: **determinism** (same input and version, same scenario outcomes) and **fail-closed targeting** (the tool must never be able to point at a host it wasn't authorized for).

## Before you start

- Requirements: Node.js 22+, pnpm 10+, and Playwright Chromium: `npx playwright install chromium`.
- Install: `pnpm install --frozen-lockfile`
- Read [`docs/safety-policy.md`](docs/safety-policy.md), [`docs/limitations.md`](docs/limitations.md), and [`docs/sp-configuration.md`](docs/sp-configuration.md).

## Local loop

```bash
pnpm build            # build the CLI bundle + tsc --noEmit
pnpm test             # unit, conformance, integration, abuse suites
pnpm lint             # prettier --check
pnpm test:e2e         # end-to-end against the bundled test SP
```

The bundled SP under `fixtures/` is the sandbox for manual runs — see [`docs/quickstart.md`](docs/quickstart.md).

## Adding or changing a scenario

1. Scenarios live in `packages/scenarios`; assertion mutation in `packages/saml-core`.
2. Every scenario needs conformance coverage: a run where the SP must reject, and the expected report shape.
3. New mutators must not weaken the target-safety guards in `packages/target-safety`. Changes there need a written note on why the guard still fails closed; abuse-suite tests cover SSRF and rebinding shapes.
4. Keep the open-core/commercial boundary: this repo ships the 6 baseline scenarios. Extended catalogs (XSW 1–10, cert rollover, dual-parser differentials) belong to the commercial distribution and are not accepted here.

False positives and inconclusive browser outcomes on real SP stacks (`node-saml`, `ruby-saml`, `samlify`, `gosaml2`, `python3-saml`) are the most useful issues you can file. Include the SP library + version and sanitized endpoints (staging or loopback only).

## Pull requests

- One scenario or one fix per PR.
- `pnpm build`, `pnpm lint`, and `pnpm test` must pass.
- Never weaken the authorization model, the synthetic-identity requirement, or the "staging systems you own" language in docs.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for unpatched vulnerabilities — especially anything that bypasses target-safety resolution.
