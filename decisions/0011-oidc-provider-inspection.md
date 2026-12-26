# ADR 0011: Bounded OIDC provider inspection

## Status

Accepted for v0.8.

## Context

OIDC discovery is useful even when a team is not validating a particular JWT.
Provider metadata can be checked in CI or during integration work, but it is a
network operation and must not silently widen the trust boundary.

## Decision

Add `authlint oidc inspect --issuer <url>` as a metadata-only command. It will:

- require the issuer explicitly;
- request only the standard `/.well-known/openid-configuration` document;
- refuse HTTP for non-loopback hosts;
- refuse redirects;
- require the discovered issuer to exactly equal the requested issuer; and
- require an absolute HTTPS or loopback `jwks_uri` without query or fragment.

The command does not accept or transmit a JWT, does not follow token-controlled
URLs, and returns exit code 3 for fetch, parse, or trust-boundary errors. JSON
output is a small metadata object, intentionally separate from the findings
array used by `oidc check`.

## Consequences

Teams can validate provider discovery configuration without handling a secret.
The command is still network-dependent and is not a replacement for a checked-in
JWKS file in hermetic CI. Future runtime inspection must add bounded checks one
trust boundary at a time rather than becoming an unrestricted URL scanner.
