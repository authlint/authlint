# ADR 0006: Prioritize GitHub CI integration before OIDC discovery

- Status: Accepted
- Date: 2026-12-26

## Context

AuthLint's validator is usable, but adoption is limited by the distance between
installing a binary and seeing useful feedback in a normal pull request. OIDC
discovery is valuable, but it adds network behavior and a larger trust model
before AuthLint has a visible CI workflow.

## Decision

Make GitHub CI integration the v0.2 milestone. Add SARIF output and a first-party
composite GitHub Action that downloads a pinned AuthLint release, verifies its
checksum, runs locally on the GitHub runner, and optionally fails on findings.
Move OIDC discovery to v0.3.

The action supports Linux and macOS runners initially. It accepts either a JWT
value or a token file, never sends tokens to an AuthLint service, and writes a
SARIF report without token material.

## Consequences

AuthLint becomes directly useful in pull-request workflows and can be surfaced
through GitHub code scanning. The action adds a public compatibility surface,
so its inputs, exit behavior, supported runners, release pinning, and SARIF
contract must be documented and tested. Windows support can be added after the
first action release if demand justifies the maintenance cost.
