# Continuous Integration

AuthLint is intended to run locally and in CI. The CLI exit-code contract is:

| Code | Meaning |
| ---: | --- |
| 0 | Validation succeeded without findings |
| 1 | Validation completed with warnings |
| 2 | Validation completed with failures |
| 3 | Configuration or runtime error |

The repository's CI verifies formatting, tests, vet, and CLI compilation. GitHub Action and SARIF integration are planned after the rule and output contracts have had more time to stabilize.

## Using AuthLint in CI

Install a pinned release in your pipeline, store the JWT in the CI secret
manager, and run:

```sh
authlint --token "$JWT" --config ./authlint.json --json
```

The process exits non-zero for warnings, failures, and configuration errors,
so it can be used directly as a pipeline gate. Prefer a local `jwks_file` for
deterministic offline checks; use `jwks_url` only when your pipeline is
allowed to make a network request.
