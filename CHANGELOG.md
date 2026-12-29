# Changelog

All notable changes to AuthLint will be documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases follow semantic versioning once the project reaches a stable compatibility boundary.

## [Unreleased]

- JSON findings now include a `documentation_url` that deep-links to the
  matching public rule-catalog entry.
- Release verification now runs the Go race detector before building archives.
- Added a GitHub Actions JWT-validation guide and linked it from the repository
  onboarding resources.
- Canonical JWT, OAuth, authorization, and session examples now include their
  JSON Schema URLs for editor completion and typo detection.
- First-run build examples now create the `bin/` directory and use the same
  binary path in documentation and contribution instructions.
- `authlint init` now emits the JWT policy `$schema` URL for editor completion.
- The repository's pre-commit example now uses the current v0.9.5 release.
- Added an ADR documenting the project's free-tier-first operating policy.

## [0.9.5] - 2026-12-28

### Added

- Regression coverage for interactive and non-interactive `authlint init`
  policy generation, defaults, and overwrite protection.
- A privacy-safe adoption feedback issue form for real-repository usage reports.

### Improved

- Configured remote JWKS URLs now require HTTPS, while loopback HTTP endpoints
  remain available for local development.
- Remote JWKS fetching now rejects HTTP redirects instead of following them to a
  different trust boundary.
- The AuthLint JSON Schema now describes the secure JWKS URL policy for editor
  users.
- SARIF rule definitions now deep-link to the matching public rule-catalog row.
- Release archives now receive integrity, count, extraction, and native smoke
  checks before the GitHub release is published.
- CI documentation clarifies AuthLint's local execution model and GitHub plan
  boundaries.
- The roadmap prioritizes core adoption and stability evidence before new
  identity ecosystems.

## [0.9.4] - 2026-12-27

### Fixed

- Use a relative SARIF artifact location that GitHub Code Scanning can resolve
  against the checked-out workspace.

## [0.9.3] - 2026-12-26

### Fixed

- Add a valid generic SARIF artifact location so GitHub Code Scanning can
  process non-source identity findings.

## [0.9.2] - 2026-12-26

### Fixed

- Resolve the versioned executable name inside release archives so the
  GitHub Action can run the downloaded binary on Linux and macOS.

## [0.9.1] - 2026-12-26

### Fixed

- Preserve SARIF output in the GitHub Action when AuthLint reports findings, so
  the upload step can publish diagnostics before the action returns its
  documented non-zero exit code.

## [0.9.0] - 2026-12-26

### Added

- Explicit policy bundles for running OAuth, authorization, and session checks
  together in CI, with source-aware findings.
- Sanitized provider-shaped JWKS fixtures for RSA rotation metadata and EC
  P-256 keys.
- Regression coverage for JWTs whose `aud` claim is an array.
- A dedicated `JWT012` diagnostic when a token `kid` is absent from the trusted
  JWKS.

### Improved

- Added a provider-specific missing-signing-key diagnostic with actionable
  remediation.
- Documented v0.9 policy, output, and provider-compatibility contracts.

## [0.8.2] - 2026-12-26

### Fixed

- Updated the Action, reusable workflow, pre-commit examples, and Marketplace
  documentation to use the current release tag.
- Made bounded OIDC provider inspection the first documented OIDC workflow.

## [0.8.1] - 2026-12-26

### Improved

- Expanded root CLI help with all supported commands and first-run examples.

## [0.8.0] - 2026-12-26

### Added

- `authlint oidc inspect` for bounded provider metadata validation without a JWT.
- JSON output for trusted issuer and JWKS metadata.
- OIDC provider inspection ADR and documentation.

## [0.7.1] - 2026-12-26

### Documentation

- Documented the GitHub Actions Marketplace publication path and current
  platform support.
- Added a project Code of Conduct and corrected stale v0.1 configuration text.

## [0.7.0] - 2026-12-26

### Added

- Reusable JWT-validation GitHub workflow.
- Pre-commit hooks for OAuth, authorization, and session policies.
- CI integration documentation for reusable workflows and pre-commit.

## [0.6.0] - 2026-12-26

### Added

- `authlint session check` for framework-agnostic browser session policies.
- Cookie, timeout, session rotation, logout, and CSRF diagnostics.
- Session policy tests and actionable JSON/terminal/SARIF output.

## [0.5.1] - 2026-12-26

### Changed

- Pin the first-party GitHub Action and documentation examples to v0.5.1.

## [0.5.0] - 2026-12-26

### Added

- `authlint authz check` for framework-agnostic RBAC policies.
- Role, permission, assignment, default-role, and inheritance diagnostics.
- RBAC tests and actionable JSON/terminal/SARIF output.

## [0.4.0] - 2026-12-26

### Added

- `authlint oauth check` for framework-agnostic OAuth client policies.
- Redirect URI, endpoint, grant type, PKCE, and client-authentication rules.
- OAuth configuration tests and actionable JSON/terminal/SARIF diagnostics.

## [0.3.0] - 2026-12-26

### Added

- `authlint oidc check` for explicit-issuer OIDC discovery and JWT validation.
- Issuer equality and HTTPS/loopback endpoint checks.
- Deterministic discovery and end-to-end command tests.
- Successful help behavior for the root and subcommands.

## [0.2.1] - 2026-12-26

### Added

- Repository badges and a faster `go install` onboarding path.
- Bug and provider-compatibility issue templates.
- Community support guidance and an updated roadmap status.

## [0.2.0] - 2026-12-26

### Added

- SARIF 2.1.0 output via `--sarif`.
- First-party GitHub Action with pinned release downloads and checksum verification.
- Credential-free GitHub Action demonstration workflow.

## [0.1.3] - 2026-08-10

### Added

- `authlint init` for interactive and non-interactive policy generation.
- Safe refusal to overwrite an existing policy without `--force`.
- CLI and configuration tests for generated policies and onboarding behavior.

## [0.1.2] - 2026-08-02

### Added

- Provider compatibility documentation and deterministic regression coverage.
- Provider-shaped JWKS metadata coverage for RSA and EC verification.

## [0.1.1] - 2026-08-02

### Added

- Release-oriented installation and real-token getting-started guidance.
- CI usage guidance for secret-safe JSON validation.
- Integration coverage for ES256 tokens and JWKS key selection during rotation.

### Changed

- Updated project status and roadmap documentation to reflect the public v0.1.0 release.

## [0.1.0] - 2026-08-02

### Added

- Initial project foundation and v0.1 scope documentation.
- Initial JSON configuration, finding, input, output, and exit-code contracts.
- JWT validation foundation with algorithm policy and JWKS loading.
- Initial `authlint` CLI and example configuration.
- Initial v0.1 rule catalog and configuration documentation.
- Repository CI for formatting, tests, vet, and CLI builds.
- CLI behavior tests covering exit codes and JSON output.
- Version reporting and excessive clock-skew diagnostics.
