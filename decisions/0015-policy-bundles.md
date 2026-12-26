# ADR 0015: Use explicit policy bundle manifests

- Status: Accepted
- Date: 2026-12-26

## Context

Real repositories often have multiple identity policies: an OAuth client
policy, an authorization policy, and a browser-session policy. Requiring one CI
step per file is repetitive, but automatic file discovery would make CI behavior
implicit and could lint files the repository owner did not intend to validate.

## Decision

Add `authlint bundle check --config FILE` with a JSON manifest containing an
ordered `checks` array. Each entry explicitly names a supported policy type and
config path. v0.9 supports `oauth`, `authz`, and `session` entries.

Paths are resolved relative to the manifest. Checks run in manifest order, and
the command stops with exit code 3 if a requested policy cannot be loaded. The
normal warning/failure exit contract is aggregated across all successful checks.

Combined JSON and SARIF findings include the manifest config path as `source`.
JWT validation is deliberately excluded until token input and secret-handling
semantics can be designed separately.

## Alternatives considered

### Discover policy files automatically

Rejected. Implicit discovery creates surprising CI behavior and makes it harder
to review the exact security surface being linted.

### Add a shell-only workflow example

Rejected as the primary interface. Shell composition is easy to start with but
does not provide consistent source attribution or one exit-code contract across
platforms.

### Put JWTs in the bundle

Rejected for now. A bundle must remain safe to commit and should not encourage
users to store credentials in policy manifests.

## Consequences

- CI setup for multiple policy types becomes one explicit, reviewable command.
- Existing individual commands and output contracts remain unchanged.
- A future bundle version can add JWT or OIDC entries only with a documented
  input and trust-boundary decision.
