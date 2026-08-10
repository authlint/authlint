# ADR 0005: Generate policies with an explicit init command

- Status: Accepted
- Date: 2026-08-10

## Context

Requiring users to hand-write JSON creates unnecessary onboarding friction, but
AuthLint must not infer trust policy from untrusted JWT claims. The policy file
also needs to remain deterministic and suitable for version control and CI.

## Decision

Add `authlint init` as a policy-generation command. It supports interactive
prompts for local use and explicit flags with `--non-interactive` for scripts.
The generated JSON remains the canonical policy format. The command never
makes network requests, requires an explicit issuer, audience, and exactly one
JWKS source, and refuses to overwrite an existing file unless `--force` is
provided.

## Consequences

Users get a guided first-run path without weakening trust configuration. The
CLI gains a small amount of command-specific behavior, but validation remains
unchanged and CI can continue using checked-in policy files.

OIDC discovery is deliberately not part of `init`; it belongs to the v0.2
issuer/discovery feature and will require separate network and caching policy.
