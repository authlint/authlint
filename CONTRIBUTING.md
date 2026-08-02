# Contributing to AuthLint

AuthLint welcomes focused contributions that improve security, correctness, usability, documentation, or maintainability.

## Before opening a change

1. Read the project documentation and relevant ADRs.
2. Open an issue for substantial behavior or architectural changes.
3. Keep changes narrow and include tests and documentation when behavior changes.
4. Do not include real tokens, private keys, credentials, or sensitive customer data in issues or pull requests.

## Development expectations

- Use the Go version declared in `go.mod`.
- Prefer standard-library solutions when they are clear and sufficient.
- Keep exported APIs minimal and documented.
- Give security findings stable rule IDs and actionable remediation text.
- Preserve deterministic output and documented exit-code behavior.

The maintainer reviews all contributions. The project may adopt additional maintainers and formal governance as the community grows.
