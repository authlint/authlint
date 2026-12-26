# AuthLint Documentation

This directory contains user-facing documentation that is too detailed for the root README.

## Planned documentation

- `getting-started.md` — installation and first validation
- `configuration.md` — configuration reference and secure defaults
- `../schemas/` — JSON Schemas for editor completion and policy shape validation
- `oidc.md` — OIDC discovery behavior and trust boundaries
- `oauth.md` — OAuth client policy rules and examples
- `authorization.md` — RBAC policy rules and examples
- `session.md` — browser session security rules and examples
- `bundles.md` — combining explicit policy checks for CI
- `rules.md` — rule catalog, severity, examples, and remediation
- `ci.md` — CI usage and exit-code behavior
- `marketplace.md` — publishing and consuming the AuthLint Action
- `output.md` — terminal, JSON, and SARIF output contracts
- `security-model.md` — trust boundaries, network access, and key handling
- `provider-compatibility.md` — deterministic fixtures and live smoke-test guidance
- `releasing.md` — release checklist and artifact policy
- `stability.md` — compatibility promises and v1.0 release evidence

Community entry points live in `CONTRIBUTING.md`, `SUPPORT.md`, and the issue
templates under `.github/ISSUE_TEMPLATE/`.

Documentation should be added with the feature it explains. A feature is not complete until its behavior, examples, and failure modes are documented.
