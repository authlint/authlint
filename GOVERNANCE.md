# AuthLint governance

AuthLint is maintained as an open-source project under the MIT License. The
project is intentionally lightweight while it grows: decisions should be
clear, reviewable, and proportionate to the size of the change.

## Maintainer model

AuthLint is currently maintained by the project founder. The maintainer is
responsible for:

- protecting the security and privacy of users;
- setting release scope and reviewing compatibility changes;
- reviewing pull requests and security reports; and
- keeping the roadmap, documentation, and stability promises honest.

Maintainers may be added as the project develops a sustained contributor
community. New maintainers should be trusted with security-sensitive review,
understand the project’s contracts, and demonstrate constructive collaboration
over time. Maintainer access is a responsibility, not a reward for a single
contribution.

## How decisions are made

Small bug fixes, documentation improvements, and focused tests can be proposed
directly in a pull request. Open an issue first when a change affects the
command surface, rule IDs, policy schemas, output formats, security model,
compatibility guarantees, or roadmap sequencing.

Material architectural and security decisions are recorded as sequential
[Architecture Decision Records](decisions/). An ADR should explain the problem,
the decision, alternatives considered, and consequences. The ADR is part of
the project’s history even when a later decision supersedes it.

The maintainer makes the final decision after considering technical evidence,
security impact, user experience, maintenance cost, and community feedback.
Disagreement is welcome; personal attacks, pressure tactics, and attempts to
bypass review are not.

## Releases

Releases are prepared from `main` and must preserve the documented security,
output, configuration, and exit-code contracts unless the release explicitly
documents a migration. Release work should include tests, user-facing
documentation, changelog notes, and reproducible artifacts where applicable.

The [release guide](.ai/RELEASE_GUIDE.md) and [stability documentation](docs/stability.md)
describe the current release process and the v1.0 compatibility boundary.

## Security

Security reports must use the private process in [`SECURITY.md`](SECURITY.md).
Do not disclose vulnerabilities, credentials, private keys, or production
tokens in public issues or pull requests.

## Evolving this document

Governance should become more formal only when the project’s scale requires it.
Changes to this document should be proposed in a pull request and should
explain the problem the new process solves.
