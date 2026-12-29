# Provider Compatibility

AuthLint's compatibility checks have two layers:

1. Deterministic regression tests run on every change. They use provider-shaped
   JWT and JWKS data, including signing algorithms, `kid` headers, and key
   rotation. They do not require a network, account, or secret.
2. Optional live smoke tests run manually against a disposable development
   tenant or local identity provider. They are not part of the normal test
   suite because tokens expire and provider endpoints can be unavailable.

## Local smoke test

Use a short-lived token from a non-production environment and save the
provider's public JWKS response locally. Never commit the token, private keys,
client secrets, or tenant-specific credentials.

```sh
export JWT='eyJ...'
bin/authlint --token "$JWT" --config ./authlint.json --json
```

Record the result using only the provider, algorithm, JWK key type, `kid`
behavior, issuer and audience shape, AuthLint version, and findings.

## Current regression coverage

The deterministic suite currently covers:

- RSA `RS256` provider-shaped keys with `alg`, `use`, and `kid` metadata;
- EC `ES256` provider-shaped keys;
- selecting the correct key from a multi-key JWKS during rotation, including
  an RSA `RS256` to EC `ES384` migration, and rejecting unknown or incompatible
  key IDs; and
- malformed, expired, missing-claim, issuer, audience, and algorithm cases.

Sanitized provider-shaped JWKS fixtures live under
`internal/jwtcheck/testdata/providers/`. They cover RSA rotation metadata,
optional certificate-chain fields, EC P-256 and P-384 keys, and a mixed RSA/EC
rotation shape, without containing private keys, live tokens, or tenant data.

A live provider result should become a deterministic regression test only after
the behavior is reduced to a sanitized fixture or a reproducible key/JWT test.
