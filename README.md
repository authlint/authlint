# AuthLint

> The ESLint for identity.

[![CI](https://github.com/authlint/authlint/actions/workflows/ci.yml/badge.svg)](https://github.com/authlint/authlint/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/authlint/authlint?display_name=tag)](https://github.com/authlint/authlint/releases)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-AuthLint-2088ff?logo=github)](https://github.com/marketplace/actions/authlint)
[![License](https://img.shields.io/github/license/authlint/authlint)](LICENSE)

AuthLint is a fast, framework-agnostic developer tool for finding authentication, authorization, and identity problems before they reach production.

AuthLint is a local-first CLI: it reads an identity artifact and an explicit policy, prints an actionable finding, and returns a stable exit code for automation. No account, hosted service, or framework integration is required.

```text
✗ JWT005 Unsecured algorithm is forbidden
  What: The token uses alg=none.
  Why:  An unsigned token provides no proof of who issued it or whether it was modified.
  Fix:  Use a supported signing algorithm and configure its verification key.

$ echo $?
2
```

## One-minute quickstart

Run the built-in, credential-free fixture to see the complete feedback loop:

```sh
go install github.com/authlint/authlint/cmd/authlint@v0.9.5
git clone https://github.com/authlint/authlint.git
cd authlint

authlint --token-file ./examples/invalid-none.jwt \
  --config ./examples/demo-policy.json
```

The fixture intentionally uses `alg=none`, so AuthLint reports `JWT005` and exits with status `2`. That is the same contract used in CI: findings are visible to people and machine-readable to pipelines.

Prefer to see it run before installing anything? Use the [credential-free demo workflow](https://github.com/authlint/authlint/actions/workflows/authlint-demo.yml), choose **Run workflow**, and inspect the SARIF artifact. It uses only repository fixtures and does not require a secret.

Add it to a workflow when the local check makes sense:

```yaml
- uses: authlint/authlint@v0.9.5
  with:
    token-file: test-fixtures/token.jwt
    config: authlint.json
    sarif-file: authlint-results.sarif
```

Use sanitized test tokens or CI-managed secrets. Never commit production tokens or private keys.

## Why AuthLint?

Identity security failures often hide in ordinary configuration: an unchecked issuer, a missing audience, an overly long token lifetime, or an accepted signing algorithm that should never be trusted. AuthLint turns those mistakes into early, actionable developer feedback.

AuthLint started with one deliberately small job—validating JWTs from the
command line—and has expanded that same evidence-first model to adjacent
identity policy surfaces without adding framework-specific integrations.

## Status

AuthLint v0.9.5 is the current public validator release.

## Run AuthLint continuously

AuthLint is a development and CI guardrail, not a one-time repository scan:

- run policy checks in pre-commit before configuration changes are committed;
- validate representative non-production JWTs on pull requests and releases;
- inspect OIDC provider metadata on a schedule to catch discovery drift; and
- keep the policy files and expected claims reviewable in version control.

Use the [GitHub Action](docs/ci.md) for pull requests and the [pre-commit
hooks](docs/ci.md#pre-commit) for local policy feedback. Never commit production
tokens or private keys; use sanitized fixtures or the CI secret manager.

## Current scope

AuthLint began with one deliberately small job: validating JWTs supplied as:

- a JWT string;
- a local JWT file; or
- a configuration file describing issuer, audience, JWKS, algorithms, and validation policy.

It will report signature, algorithm, required-claim, expiry, issuer, audience, and clock-skew findings in terminal and JSON formats. It will return stable exit codes for local use and CI.

The current public release also supports OIDC provider inspection, OAuth client policy checks, framework-agnostic authorization and browser-session policies, policy bundles, SARIF output, a GitHub Action, and pre-commit hooks. Source-code analysis and framework integrations remain outside the current scope. See the [public rule catalog](https://authlint.dev/rules) for exact diagnostic coverage.

## Design principles

- Secure defaults over permissive convenience
- Actionable diagnostics over generic errors
- Fast local feedback and predictable CI behavior
- Framework agnostic identity policy
- Small cohesive packages and minimal dependencies
- Stable contracts only after they have earned stability

## Repository guide

- [`VISION.md`](VISION.md) — the problem AuthLint exists to solve
- [`ROADMAP.md`](ROADMAP.md) — current sequencing and future scope
- [`docs/`](docs/) — user-facing concepts and design notes
- [`decisions/`](decisions/) — architecture decision records
- [`research/`](research/) — investigation notes and security references
- [`.ai/`](.ai/) — context for maintainers and coding agents
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to propose and make changes
- [`GOVERNANCE.md`](GOVERNANCE.md) — how decisions, maintainership, and releases work

## Try the CLI

Download a prebuilt binary from the [v0.9.5 release](https://github.com/authlint/authlint/releases/tag/v0.9.5), or build AuthLint from the repository:

```sh
mkdir -p bin
go build -o bin/authlint ./cmd/authlint
```

Go users can install the pinned CLI directly:

```sh
go install github.com/authlint/authlint/cmd/authlint@v0.9.5
```

The fastest path is:

```sh
authlint init
authlint --token "$JWT" --config ./authlint.json
```

Want to see AuthLint run before connecting an identity provider? Use the
intentionally invalid, credential-free fixture:

```sh
bin/authlint \
  --token-file ./examples/invalid-none.jwt \
  --config ./examples/demo-policy.json
```

It should return exit code `2` and report the `alg=none` finding. You can also
run the [credential-free demo workflow](https://github.com/authlint/authlint/actions/workflows/authlint-demo.yml)
from the Actions tab; it creates a SARIF artifact without requiring a secret.

Validate a token using the example policy:

```sh
bin/authlint --token-file ./token.jwt --config ./examples/basic.json
```

Create a policy interactively:

```sh
bin/authlint init
```

For scripts, provide all required values explicitly:

```sh
bin/authlint init --non-interactive \
  --issuer https://issuer.example.com/ \
  --audience my-api \
  --jwks-url https://issuer.example.com/.well-known/jwks.json
```

Use `--json` for machine-readable findings:

```sh
bin/authlint --token "$JWT" --config ./authlint.json --json
```

AuthLint needs the public JWKS published by the JWT issuer. Save that JWKS as
`jwks.json` and reference it from your configuration. A minimal policy looks
like this:

```json
{
  "$schema": "https://raw.githubusercontent.com/authlint/authlint/main/schemas/authlint.schema.json",
  "issuer": "https://issuer.example.com/",
  "audiences": ["my-api"],
  "jwks_file": "./jwks.json",
  "allowed_algorithms": ["RS256"],
  "required": {"exp": true, "iss": true, "aud": true},
  "clock_skew_seconds": 30
}
```

See [Getting Started](docs/getting-started.md) for the complete workflow and
[Configuration](docs/configuration.md) for all policy fields.

Exit codes are stable for CI: `0` means success, `1` warnings, `2` validation failures, and `3` invalid configuration or runtime errors.

## GitHub Action

Use AuthLint in a pull request with the first-party action:

```yaml
- name: Validate identity token
  uses: authlint/authlint@v0.9.5
  with:
    token: ${{ secrets.TEST_JWT }}
    config: ./authlint.json
    sarif-file: authlint-results.sarif
```

The action runs locally on the GitHub runner, verifies the release checksum,
and can produce a SARIF report for code scanning. See [CI usage](docs/ci.md).
The composite Action currently supports Linux and macOS runners; Windows
archives are available for direct CLI use.

AuthLint is published in the [GitHub Actions
Marketplace](https://github.com/marketplace/actions/authlint). The repository
reference above remains the canonical version-pinned form.

Try the credential-free [AuthLint demo workflow](.github/workflows/authlint-demo.yml)
from the repository's Actions tab to see an intentional JWT finding become a
SARIF result.

## OIDC discovery

For an OpenID Connect issuer, AuthLint can inspect the provider's discovery
metadata without a token:

```sh
authlint oidc inspect \
  --issuer https://issuer.example.com \
  --json
```

To use the discovered provider for JWT validation, run `authlint oidc check`
with an explicit audience and token. See [OIDC discovery](docs/oidc.md) for the
network and trust-boundary details.

## OAuth configuration

Lint a framework-agnostic OAuth client policy:

```sh
authlint oauth check --config ./oauth.json --json
```

The first OAuth rules cover redirect URI safety, implicit and password grants,
PKCE, and confidential-client authentication. See [OAuth configuration](docs/oauth.md).

## Authorization policy

Lint a framework-agnostic RBAC policy:

```sh
authlint authz check --config ./authz.json --json
```

The first authorization rules catch duplicate roles, unknown assignments,
inheritance cycles, dead roles, and wildcard permissions. See
[Authorization policy](docs/authorization.md).

## Session security

Lint a framework-agnostic browser-session policy:

```sh
authlint session check --config ./session.json --json
```

The first session rules cover cookie flags, timeout boundaries, session ID
rotation, logout invalidation, and CSRF requirements. See
[Session security](docs/session.md).

## Policy bundles

Run multiple explicit policy files together in local development or CI:

```sh
authlint bundle check --config ./authlint-bundle.json --json
```

See [Policy bundles](docs/bundles.md) for the manifest format and source-aware
combined output. Bundles intentionally do not contain JWTs or other secrets.

For reusable JWT validation, call AuthLint from another workflow:

```yaml
jobs:
  identity:
    uses: authlint/authlint/.github/workflows/authlint-jwt.yml@v0.9.5
    secrets:
      jwt: ${{ secrets.TEST_JWT }}
```

Policy files can also run as pre-commit hooks. Install AuthLint with `go install`
and add `repo: https://github.com/authlint/authlint` at `rev: v0.9.5` in your
`.pre-commit-config.yaml`.

## Project resources

- Website: [authlint.dev](https://authlint.dev/)
- GitHub: [github.com/authlint/authlint](https://github.com/authlint/authlint)
- [Rule catalog](https://authlint.dev/rules) — stable JWT, OAuth, authorization, and session diagnostics
- [FAQ](https://authlint.dev/faq) — scope, CI behavior, policies, and safe token handling
- [How to validate JWTs in GitHub Actions safely](https://authlint.dev/blog/jwt-validation-github-actions) — secrets, sanitized fixtures, exit codes, and SARIF
- [How to validate a JWT in Go](https://authlint.dev/blog/how-to-validate-jwt-in-go) — trusted keys, algorithms, claims, and CI regression checks
- [JWT validation in CI](https://authlint.dev/blog/jwt-validation-in-ci) — a practical pre-production checklist
- [What is a JWKS?](https://authlint.dev/blog/what-is-jwks) — key rotation and trust boundaries
- [JWT security checklist](https://authlint.dev/blog/jwt-security-checklist) — ten checks to complete before production
- [Vision](VISION.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

AuthLint is released under the [MIT License](LICENSE).
