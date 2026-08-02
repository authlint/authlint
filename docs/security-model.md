# Security Model

AuthLint validates a JWT against policy supplied by the user. It does not authenticate the user running the tool, and a successful lint result is not a substitute for application security review.

## Trust boundaries

- JWT input is untrusted data and must never be logged by default.
- Local JWKS files are trusted configuration inputs and should be protected like other security configuration.
- Remote JWKS URLs are opt-in network access. AuthLint fetches them with a bounded client timeout, but users should only configure trusted HTTPS endpoints.
- AuthLint does not follow JWT `jku`, `x5u`, or other token-controlled key URLs.
- AuthLint allows only an explicit asymmetric algorithm set by default. Symmetric algorithms require a future, explicit shared-secret policy.

## Out of scope for v0.1

Algorithm confusion research, JKU abuse, key injection, OIDC discovery, OAuth endpoint inspection, source-code analysis, and runtime inspection are not covered by this release.

## Operational guidance

Use local JWKS files for deterministic offline CI when practical. If a remote JWKS URL is used, account for network availability and key rotation outside the token itself. Do not include tokens, private keys, or credentials in bug reports or CI logs.
