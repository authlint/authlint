# Architecture Guide

Keep the implementation organized around a small validation pipeline:

```text
input → configuration → key resolution → validation → findings → output → exit code
```

Current package responsibilities:

- `cmd/authlint`: process entrypoint;
- `internal/config`: configuration parsing and validation;
- `internal/input`: JWT string and file loading;
- `internal/jwtcheck`: JWT validation rules;
- `internal/finding`: diagnostic model, rule IDs, and severities;
- `internal/output`: terminal and JSON renderers; and
- `internal/exitcode`: process result mapping.

Additional policy surfaces are isolated in cohesive packages such as
`internal/oauthcheck`, `internal/authzcheck`, `internal/sessioncheck`,
`internal/oidcdiscovery`, and `internal/bundle`. Keep protocol-specific rules
inside their package and reuse the shared finding, output, configuration, and
exit-code contracts instead of creating cross-protocol conditionals.

The v0.1 configuration format is JSON. It supports an issuer, one or more audiences, one local or remote JWKS source, an explicit allowed-algorithm list, required-claim policy, and clock-skew tolerance.

Avoid framework adapters, a hosted control plane, or a public Go package until
the rule and configuration models are proven. Internal boundaries should stay
library-friendly, but the CLI and its stable machine-readable contracts remain
the product surface until v1.0.
