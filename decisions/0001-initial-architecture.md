# ADR 0001: Initial Architecture

- Status: Accepted
- Date: 2026-08-02

## Context

AuthLint needs a maintainable foundation for a long-lived identity security tool while keeping its first release small.

## Decision

Build AuthLint as a Go CLI with a pipeline that separates input loading, configuration, key resolution, JWT validation, findings, output, and exit-code mapping. Keep implementation packages internal. Defer a public library and plugin API until the behavior model is proven.

## Consequences

The v0.1 binary remains focused and easy to test. Future protocol support can add cohesive validators without coupling the CLI to application frameworks. A future library can be extracted from stable internal concepts rather than being designed speculatively.
