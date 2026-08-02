# AuthLint

> The ESLint for identity.

AuthLint is a fast, framework-agnostic developer tool for finding authentication, authorization, and identity problems before they reach production.

## Why AuthLint?

Identity security failures often hide in ordinary configuration: an unchecked issuer, a missing audience, an overly long token lifetime, or an accepted signing algorithm that should never be trusted. AuthLint turns those mistakes into early, actionable developer feedback.

The first release focuses deliberately on one job: validating JWTs from the command line.

## Status

AuthLint is in early development. The repository contains the project foundation and an initial v0.1 validator prototype. It is not a production release yet.

## v0.1 scope

The initial CLI will validate JWTs supplied as:

- a JWT string;
- a local JWT file; or
- a configuration file describing issuer, audience, JWKS, algorithms, and validation policy.

It will report signature, algorithm, required-claim, expiry, issuer, audience, and clock-skew findings in terminal and JSON formats. It will return stable exit codes for local use and CI.

Source-code analysis, framework integrations, SARIF, GitHub annotations, and advanced JWT attacks are intentionally outside v0.1.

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

## Current status

The initial validation implementation is being developed locally and is not part of the foundation push. Interfaces, configuration, rule IDs, and output contracts may still change during this foundation phase.

## Try the CLI

Build AuthLint from the repository:

```sh
go build -o bin/authlint ./cmd/authlint
```

Validate a token using the example policy:

```sh
bin/authlint --token-file ./token.jwt --config ./examples/basic.json
```

Use `--json` for machine-readable findings:

```sh
bin/authlint --token "$JWT" --config ./authlint.json --json
```

Exit codes are stable for CI: `0` means success, `1` warnings, `2` validation failures, and `3` invalid configuration or runtime errors.

## Project resources

- Website: [authlint.dev](http://authlint.dev/)
- GitHub: [github.com/authlint/authlint](https://github.com/authlint/authlint)
- [Vision](VISION.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

AuthLint is released under the [MIT License](LICENSE).
