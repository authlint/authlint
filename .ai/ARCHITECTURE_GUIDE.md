# Architecture Guide

Keep the implementation organized around a small validation pipeline:

```text
input → configuration → key resolution → validation → findings → output → exit code
```

Preferred v0.1 package responsibilities:

- `cmd/authlint`: process entrypoint;
- `internal/cli`: command orchestration and flags;
- `internal/config`: configuration parsing and validation;
- `internal/input`: JWT string and file loading;
- `internal/keys`: local and explicitly configured JWKS resolution;
- `internal/jwtcheck`: JWT validation rules;
- `internal/finding`: diagnostic model, rule IDs, and severities;
- `internal/output`: terminal and JSON renderers; and
- `internal/exitcode`: process result mapping.

The v0.1 configuration format is JSON. It supports an issuer, one or more audiences, one local or remote JWKS source, an explicit allowed-algorithm list, required-claim policy, and clock-skew tolerance.

Avoid a plugin API, framework adapters, or a public Go package until the rule and configuration models are proven.
