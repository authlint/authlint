# ADR 0008: Start OAuth linting with a small client policy

- Status: Accepted
- Date: 2026-12-26

## Context

OAuth configuration differs across frameworks and providers. A source-code or
provider-specific scanner would create a large surface area before AuthLint's
rules have proven useful.

## Decision

Add `authlint oauth check --config` with a framework-agnostic JSON policy. The
first rules cover endpoint transport, exact redirect URI safety, implicit and
password grants, authorization code preference, PKCE for public clients, and
confidential-client token endpoint authentication.

## Consequences

Users can lint high-value OAuth security settings immediately and in CI without
sharing credentials. The policy is intentionally not a complete OAuth metadata
schema; provider-specific and source-code integrations can be added after the
initial rules receive real compatibility feedback.
