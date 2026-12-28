# Configuration

AuthLint uses JSON configuration for the identity policy against which a JWT is validated.

Editor support is available through the versioned policy schemas in
[`schemas/`](../schemas/). Add a `$schema` property to a policy to enable
completion and typo detection in editors that support JSON Schema:

```json
{
  "$schema": "https://raw.githubusercontent.com/authlint/authlint/main/schemas/authlint.schema.json",
  "issuer": "https://issuer.example",
  "audiences": ["my-service"]
}
```

The repository also includes schemas for OAuth, authorization, and session
policies. Schema validation improves editing feedback; AuthLint remains the
source of truth for security findings and exit codes.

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

Use exactly one of `jwks_file` or `jwks_url`. Remote JWKS access is explicit because it introduces network behavior into local and CI validation. Configured remote JWKS URLs must use HTTPS; HTTP is accepted only for localhost or loopback development endpoints. The default algorithm policy permits commonly deployed asymmetric algorithms and excludes `none` and symmetric algorithms until an explicit policy model for shared secrets exists.

Required issuer and audience validation must include the expected `issuer` and at least one `audiences` value. A missing `exp`, `iss`, or `aud` claim is reported when validation succeeds without that claim; configuring `exp` as required turns its absence into a failure.
