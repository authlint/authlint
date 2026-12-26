# ADR 0013: Editor-friendly JSON policy schemas

## Status

Accepted for the v0.9 adoption milestone.

## Context

AuthLint uses JSON policies because they are dependency-free, deterministic, and
easy to consume in CI. Hand-authored JSON still creates avoidable friction when
users do not know field names or value shapes. The CLI should not acquire a
schema dependency just to improve editor feedback.

## Decision

Publish JSON Schema documents under `schemas/` for the JWT, OAuth,
authorization, and session policy formats. Schemas provide completion and
structural validation in compatible editors while the Go CLI remains the source
of truth for security findings, warnings, and exit codes.

The schemas are additive documentation artifacts. They do not change runtime
configuration parsing or silently turn editor warnings into AuthLint findings.

## Consequences

New users can discover policy fields from their editor, and contributors have a
stable place to review the configuration shape. Schema changes must be kept in
sync with the corresponding Go config structs and documented as compatibility
changes when they become stricter.
