# ADR 0004: Explicit Configuration-Driven Validation

- Status: Accepted
- Date: 2026-08-02

## Context

JWT validation depends on deployment policy: issuer, audience, allowed algorithms, key source, and clock tolerance cannot safely be inferred from a token alone.

## Decision

v0.1 uses JSON for its configuration file. JSON keeps the initial binary dependency-free and deterministic while remaining easy to generate in CI. The configuration model is internal and can evolve before a compatibility promise is made.

The config supports issuer, audiences, a local JWKS file or remote JWKS URL, allowed algorithms, required claims, and clock-skew policy. A configuration may specify at most one JWKS source.

Missing policy fields and remote-JWKS caching behavior remain validation-design decisions and must be documented before those features ship.
