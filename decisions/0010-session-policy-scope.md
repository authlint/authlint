# ADR 0010: Start session linting with explicit browser policy

- Status: Accepted
- Date: 2026-12-26

## Context

Session security behavior is spread across frameworks, reverse proxies, cookie
middleware, and server-side stores. Source-code analysis would be broad and
hard to make trustworthy without provider and framework compatibility data.

## Decision

Add `authlint session check --config` with explicit policy fields for cookie
flags, SameSite/domain scope, idle and absolute timeouts, session-ID rotation,
logout invalidation, and CSRF protection. Missing high-risk controls are
reported as findings rather than silently assumed safe.

## Consequences

AuthLint can review high-value browser-session controls without credentials or
framework integrations. It does not claim to verify runtime enforcement yet;
that remains a future integration and test concern.
