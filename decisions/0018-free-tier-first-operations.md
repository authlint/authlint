# ADR 0018: Keep project operations free-tier first

- Status: Accepted
- Date: 2026-12-28
- Decision owners: AuthLint maintainers

## Context

AuthLint is intended to remain an accessible open-source project while it is
maintained by a small team. The project does not need a hosted control plane,
an identity SaaS account, or a paid security service to deliver its core value.
Unexpected usage charges would create operational risk and could make the
project harder for contributors to reproduce locally.

## Decision

AuthLint will design its default development, CI, release, documentation, and
website workflows to fit within free tiers wherever practical.

This means:

- the CLI remains local-first and does not transmit tokens or policy files to
  an AuthLint service;
- GitHub Actions workflows use event-driven checks and do not add scheduled
  jobs unless a concrete security or compatibility need justifies them;
- public-repository allowances and free plans are preferred for CI, releases,
  documentation, and hosting;
- no workflow should silently opt into paid minutes, storage, hosted APIs, or
  third-party telemetry;
- workflows should keep permissions narrow, avoid unnecessary artifacts, and
  document any external service or cost boundary they introduce; and
- a paid service may be proposed later only with an explicit ADR, a clear
  maintainer approval, and a documented free-tier or self-hosted alternative.

## Alternatives considered

### Use hosted identity and analysis services by default

Rejected. It would increase cost, privacy exposure, and setup friction without
improving the local-first product contract.

### Avoid CI and release automation entirely

Rejected. Reproducible tests, release archives, and adoption workflows are
important for community trust. The answer is bounded automation, not no
automation.

### Accept paid services opportunistically

Rejected. Cost surprises are difficult to detect and can become a hidden
dependency for future maintainers. Any exception should be deliberate and
reviewable.

## Consequences

- Contributors can run the core project without credentials or paid accounts.
- The project must keep an eye on provider plan changes and usage limits.
- Some convenience features may be deferred when they require paid
  infrastructure or persistent telemetry.
- Every new external integration should explain its data flow, permission
  scope, cost boundary, and free-tier behavior.
