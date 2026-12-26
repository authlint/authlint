# Sanitized provider-shaped fixtures

These JWKS documents are deterministic test inputs, not credentials and not
captures from a live tenant. They preserve common provider response shapes:

- RSA signing keys with `kid`, `alg`, `use`, and an optional `x5c` chain entry;
- multiple RSA keys to represent rotation; and
- an EC P-256 signing key with explicit curve and coordinates.

The RSA modulus is intentionally synthetic. The EC coordinates use the public
P-256 base point. No private key or production token belongs in this directory.
