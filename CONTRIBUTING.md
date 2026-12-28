# Contributing to AuthLint

AuthLint welcomes focused contributions that improve security, correctness, usability, documentation, or maintainability.

Read [`GOVERNANCE.md`](GOVERNANCE.md) for the current maintainer model and
decision process.

## Before opening a change

1. Read the project documentation and relevant ADRs.
2. Open an issue for substantial behavior or architectural changes.
3. Keep changes narrow and include tests and documentation when behavior changes.
4. Do not include real tokens, private keys, credentials, or sensitive customer data in issues or pull requests.

## Good first contributions

You do not need access to a production identity provider to contribute. The
most useful first changes are deterministic and reviewable:

- add a sanitized provider-shaped JWT or JWKS fixture under
  `internal/jwtcheck/testdata/providers/`;
- improve a command example or failure explanation in `docs/`;
- add a regression test for an existing rule in the matching `internal/*check`
  package; or
- try the CLI in a local or CI workflow and report the setup friction through
  the [adoption feedback form](https://github.com/authlint/authlint/issues/new?template=adoption_feedback.yml).

For a new rule, open an issue first so the diagnostic ID, severity, and scope
can be discussed before implementation. Keep the first pull request narrow:
one user problem, one testable behavior, and the documentation needed to use
it.

## A focused development loop

Clone the repository, run the canonical checks, and build the CLI before
changing behavior:

```sh
git clone https://github.com/authlint/authlint.git
cd authlint
make check
```

For a local policy check, use the credential-free fixture so development never
depends on a real identity provider:

```sh
make demo
```

The fixture is expected to report `JWT005` and exit with status `2`.

## Choosing the right change

- A rule or validation behavior belongs in the relevant `internal/*check`
  package, with a focused test and a stable finding ID.
- A CLI behavior belongs in `cmd/authlint`, with an exit-code and output test
  when the user-visible contract changes.
- A policy or schema change should update the matching example, documentation,
  rule catalog, and compatibility notes.
- An architectural, security-model, or compatibility decision should add a
  sequential ADR under [`decisions/`](decisions/).
- A documentation-only change should include a command or example when that
  makes the behavior easier to verify.

Keep the implementation explicit. Avoid adding a framework integration or a
new abstraction when a cohesive package and a small test provide the same
result.

## Pull request checklist

Before requesting review:

```sh
gofmt -w .
make check
git diff --check
```

Use `make race` when a change touches concurrent or network-bound code. The
race target may need permission to bind ephemeral local test ports in restricted
environments.

Then confirm that the pull request explains the user problem, the security or
privacy implications, the affected exit codes and output formats, and any
follow-up work that is intentionally out of scope. Never use real tokens or
private keys in fixtures, screenshots, logs, or test data.

## Development expectations

- Use the Go version declared in `go.mod`.
- Prefer standard-library solutions when they are clear and sufficient.
- Keep exported APIs minimal and documented.
- Give security findings stable rule IDs and actionable remediation text.
- Preserve deterministic output and documented exit-code behavior.

The maintainer reviews all contributions. The project may adopt additional maintainers and formal governance as the community grows.
