# Roadmap

The roadmap is directional. Adoption, feedback, and security research may change sequencing.

## v0.1 — JWT validation — released as v0.1.0

- JWT string and file inputs
- Configuration-driven issuer, audience, JWKS, algorithm, and clock-skew policy
- Signature and algorithm validation
- Required claims and expiry validation
- Human-readable terminal output
- JSON output
- Stable CI exit codes
- Tests, examples, documentation, and MIT licensing

## v0.1.x — Trust and usability

- Rule stability and false-positive reduction
- Installation and release packages
- Provider compatibility fixtures and integration tests
- Configuration ergonomics
- `authlint init` policy generation
- Improved diagnostics and documentation
- Security review of key and network handling

## v0.2 — CI integration — released as v0.2.0

- First-party GitHub Action
- SARIF output for code scanning
- Credential-free demonstration workflow
- Pinned, checksum-verified release downloads

## v0.3 — OIDC discovery — released as v0.3.0

- Explicit issuer and audience inputs
- OIDC provider metadata discovery
- Discovered issuer equality validation
- Safe JWKS endpoint validation
- JWT validation through discovered JWKS

Validate issuer metadata and discovery configuration, building on the v0.1 key and policy model.

## v0.4 — OAuth configuration — released as v0.4.0

Inspect OAuth-related configuration and endpoints without requiring framework-specific integrations.

- Secure endpoint and redirect URI checks
- Implicit and password grant detection
- PKCE requirements for public clients
- Confidential-client token endpoint authentication checks

## v0.5 — Authorization policy — released as v0.5.0

Introduce policy validation for RBAC and related authorization models after the diagnostic model has proven itself on JWT and OIDC.

- Static RBAC policy checks
- Role inheritance cycle detection
- Unknown role and assignment detection
- Wildcard and dead-role diagnostics

## v0.6 — Session security — released as v0.6.0

Validate session lifetime, cookie, rotation, and invalidation policies.

- Secure and HttpOnly cookie checks
- SameSite and cookie-domain checks
- Idle and absolute timeout checks
- Session-ID rotation and logout invalidation checks
- CSRF requirement checks

## v0.7 — Additional CI integrations — released as v0.7.0

- Reusable JWT-validation workflow
- Pre-commit hooks for OAuth, authorization, and session policies
- SARIF and GitHub Action adoption documentation

## v0.7.x — Community and adoption maintenance — released as v0.7.1

- GitHub Actions Marketplace publication documentation
- Code of Conduct for external contributors
- Installation and configuration documentation cleanup

## v0.8 — Runtime identity inspection — released as v0.8.0

- Bounded OIDC provider metadata inspection without requiring a JWT
- Explicit HTTPS/loopback, issuer-equality, redirect, and endpoint checks
- JSON metadata output for provider compatibility checks

The next runtime slice should be chosen from real provider-compatibility
feedback rather than expanding into an unrestricted endpoint scanner.

## v0.8.x — CLI adoption maintenance — released as v0.8.1

- Root help now exposes the complete command map and first-run examples.

## v0.9 — AI agents and MCP

Address identity validation for agent and MCP ecosystems after the core policy and finding model is mature.

## v1.0 — Stable identity linting platform

Define compatibility guarantees for rules, configuration, output formats, and extension points.
