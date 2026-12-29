# Sanitized provider-shaped fixtures

These JWKS documents are deterministic test inputs, not credentials and not
captures from a live tenant. They preserve common provider response shapes:

- RSA signing keys with `kid`, `alg`, `use`, and an optional `x5c` chain entry;
- multiple RSA keys to represent rotation;
- an EC P-256 signing key with explicit curve and coordinates; and
- mixed RSA `RS256` and EC P-384 `ES384` signing keys, representing an algorithm
  migration where both the previous and current key IDs remain published.

The RSA modulus is intentionally synthetic. The EC coordinates use the public
P-256 and P-384 base points. The mixed-key regression substitutes a fresh
public P-384 key into a temporary copy to verify a synthetic signature and
reject an unknown or mismatched key ID; the signing key and token only exist
in test memory. No private key or production token belongs in this directory.
