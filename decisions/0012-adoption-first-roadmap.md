# ADR 0012: Adoption-first roadmap sequencing

## Status

Accepted.

## Context

AuthLint now has JWT validation, OIDC discovery and inspection, OAuth policy
linting, authorization policy linting, session policy linting, SARIF, a GitHub
Action, pre-commit hooks, and recurring CI examples. The roadmap previously
placed AI agents and MCP immediately after this foundation.

AI and MCP identity are important future areas, but they are not yet the main
adoption constraint. Teams first need confidence that AuthLint understands the
provider shapes and policy formats already used in ordinary repositories. A
premature AI/MCP surface would increase feature count before the diagnostic and
compatibility contracts have external feedback.

## Decision

Sequence the roadmap as follows:

1. Make provider compatibility reproducible with sanitized fixtures and clear
   diagnostics.
2. Reduce CI friction for running multiple explicit policy checks.
3. Preserve stable rule IDs, JSON/SARIF output, exit codes, and bounded network
   behavior while contributors add coverage.
4. Begin AI/MCP checks as a later, explicit-configuration milestone after the
   core has real external usage.

AI/MCP work remains part of the product vision; this decision changes its order,
not its importance.

## Consequences

AuthLint may appear to add fewer headline features in the short term, but users
get a more trustworthy tool with better provider compatibility and a lower cost
of adoption. The project avoids framework-specific integrations, hosted
services, and runtime interception until their boundaries are justified by
actual use cases.
