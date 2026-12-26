# ADR 0009: Start authorization linting with static RBAC

- Status: Accepted
- Date: 2026-12-26

## Context

Authorization behavior is often distributed across application code, policy
files, identity providers, and databases. A broad authorization scanner would
create false confidence before AuthLint has a stable policy contract.

## Decision

Add `authlint authz check --config` with a small static RBAC policy format. The
first rules inspect role uniqueness, permissions, default roles, assignments,
and inheritance graphs. Wildcard permissions are warnings because some systems
intentionally use them; structural contradictions are failures.

## Consequences

AuthLint can provide useful authorization feedback without framework-specific
integrations or credentials. It does not claim to verify runtime enforcement or
ABAC semantics yet. Those areas require separate policy models and compatibility
research.
