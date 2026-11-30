# Security Policy

SAML Chaos Lab is a fault-injection tool: it sends deliberately malformed, signed, and tampered SAML 2.0 assertions to a Service Provider. That makes the authorization rules part of the security model, not fine print.

## Reporting a Vulnerability

If you find a security vulnerability in SAML Chaos Lab itself (the CLI, the ephemeral IdP, the browser runner, or this repository's tooling), report it privately:

- **Email:** support@tensorjetai.com — include "SAML Chaos Lab security" in the subject.
- Or open a **private security advisory**: https://github.com/tensorjetai/saml-chaos-lab/security/advisories/new

Please do not open a public issue for unpatched vulnerabilities. We aim to acknowledge within 3 business days and ship a fix or guidance within 30 days for confirmed issues.

## Authorization rules — binding, not advisory

- Run SAML Chaos Lab **only against staging Service Providers you own or are explicitly, in writing authorized to test.**
- **Production targets and real user credentials are prohibited.** The open-core runner is designed for loopback and configured local/staging endpoints.
- Use synthetic identities only. Never point the tool at a third party's IdP or SP.
- The runner fails closed on SSRF-shaped targets: loopback/private/link-local/metadata-service addresses, IP literals, and unresolved or rebound destinations are rejected per [`docs/safety-policy.md`](docs/safety-policy.md). Do not attempt to bypass these guards, and report bypasses as vulnerabilities.

## What this tool does — and does not — guarantee

- A passing run proves your SP **rejected the specific injected faults** in the scenarios executed. It does not prove your SP is secure, and it does not replace a penetration test.
- Scenarios your SP accepts are reported as findings; classification of browser-level inconclusive outcomes remains a manual review step.
- The open-core catalog covers the 6 baseline scenarios. Full coverage (XSW 1–10, cert rollover, dual-parser differentials) ships in the commercial distribution.

See [`docs/limitations.md`](docs/limitations.md) and [`docs/safety-policy.md`](docs/safety-policy.md).

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅        |

Security fixes ship in the next release; older versions are not back-patched while the project is pre-1.0.
