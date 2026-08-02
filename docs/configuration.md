# Configuration

AuthLint v0.1 uses JSON configuration. A configuration describes the identity policy against which a JWT is validated.

```json
{
  "issuer": "https://issuer.example",
  "audiences": ["my-service"],
  "jwks_file": "./jwks.json",
  "allowed_algorithms": ["RS256", "ES256"],
  "required": {
    "exp": true,
    "iss": true,
    "aud": true
  },
  "clock_skew_seconds": 30
}
```

Use exactly one of `jwks_file` or `jwks_url`. Remote JWKS access is explicit because it introduces network behavior into local and CI validation. The default algorithm policy permits commonly deployed asymmetric algorithms and excludes `none` and symmetric algorithms until an explicit policy model for shared secrets exists.

Required issuer and audience validation must include the expected `issuer` and at least one `audiences` value. A missing `exp`, `iss`, or `aud` claim is reported when validation succeeds without that claim; configuring `exp` as required turns its absence into a failure.
