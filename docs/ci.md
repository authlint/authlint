# Continuous Integration

AuthLint is intended to run locally and in CI. The CLI exit-code contract is:

| Code | Meaning |
| ---: | --- |
| 0 | Validation succeeded without findings |
| 1 | Validation completed with warnings |
| 2 | Validation completed with failures |
| 3 | Configuration or runtime error |

The repository's CI verifies formatting, tests, vet, and CLI compilation.

## Cost and execution model

AuthLint is a local CLI and does not require an AuthLint account, hosted API,
API key, or paid identity service. The first-party action downloads a pinned
release binary onto the runner that already belongs to your GitHub workflow;
AuthLint does not receive your token or policy.

The project follows a free-tier-first operating policy. New workflows and
integrations should document their permissions, data flow, and cost boundary;
see [ADR 0018](../decisions/0018-free-tier-first-operations.md).

GitHub Actions usage remains governed by the repository's existing GitHub plan.
To keep usage predictable, run checks on the pull-request and default-branch
events that matter, use local pre-commit hooks for fast feedback, and avoid
scheduled workflows unless the policy or provider metadata actually needs one.
If you do not use GitHub code scanning, keep the JSON or terminal result and
omit the SARIF upload step.

## GitHub Action and SARIF

AuthLint provides a first-party GitHub Action for Linux and macOS runners:

```yaml
- name: Run AuthLint
  uses: authlint/authlint@v0.9.5
  with:
    token: ${{ secrets.TEST_JWT }}
    config: ./authlint.json
    sarif-file: authlint-results.sarif
```

The action downloads a pinned release binary and verifies its SHA-256 checksum.
It does not send tokens to AuthLint or to a hosted service. Use
`continue-on-error: true` when you want a later SARIF upload step to run after
findings:

```yaml
- name: Upload AuthLint results
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: authlint-results.sarif
```

The action also writes a compact `AuthLint` section to the GitHub Actions job
summary with the exit code, SARIF path, and a human-readable result. It does
not include token contents, policy contents, or finding payloads.

The complete credential-free demonstration is in
`.github/workflows/authlint-demo.yml`; run it manually from the Actions tab.

## Reusable workflow

Repositories can call AuthLint without copying the download and SARIF steps:

```yaml
jobs:
  identity:
    uses: authlint/authlint/.github/workflows/authlint-jwt.yml@v0.9.5
    secrets:
      jwt: ${{ secrets.TEST_JWT }}
```

The reusable workflow uploads SARIF and then fails the job when AuthLint reports
warnings, failures, or runtime errors.

## Pre-commit

AuthLint includes hooks for policy files:

```yaml
repos:
  - repo: https://github.com/authlint/authlint
    rev: v0.9.5
    hooks:
      - id: authlint-oauth
      - id: authlint-authz
      - id: authlint-session
```

These hooks use the locally installed `authlint` binary and never send policy
files to a hosted service.

To run the same policy checks on every pull request, install the pinned AuthLint
binary and invoke the public pre-commit action:

```yaml
name: AuthLint policies

on:
  pull_request:

permissions:
  contents: read

jobs:
  policies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version-file: go.mod
      - name: Install AuthLint
        run: |
          go install ./cmd/authlint
          echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"
      - uses: pre-commit/action@v3.0.1
        with:
          extra_args: --all-files
```

The repository's own [`authlint-policies.yml`](../.github/workflows/authlint-policies.yml)
is a working example. The hooks intentionally lint explicit policy filenames;
they do not inspect application source code.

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
