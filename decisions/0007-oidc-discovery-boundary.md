# ADR 0007: Keep OIDC discovery explicit and bounded

- Status: Accepted
- Date: 2026-12-26

## Context

OIDC discovery can remove manual JWKS configuration, but it introduces network
behavior and creates a risk of treating provider metadata as trusted without
binding it to the user's intended issuer.

## Decision

Add `authlint oidc check` with explicit `--issuer`, `--audience`, and JWT input.
Fetch only the issuer's `/.well-known/openid-configuration` document with a
bounded client. Require the metadata `issuer` to exactly equal the requested
issuer and require a safe `jwks_uri`. HTTPS is required for remote endpoints;
HTTP is permitted only for loopback development servers. Reuse the existing JWT
validator for signature and claims checks.

## Consequences

OIDC users get a simpler first-run command without trusting token-controlled
metadata. Discovery is intentionally not a general endpoint scanner yet, and
offline CI remains supported through local JWKS configuration.
