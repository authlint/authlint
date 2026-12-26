# ADR 0014: Define v1.0 as a stability contract

- Status: Accepted
- Date: 2026-12-26
- Decision owners: AuthLint maintainers

## Context

AuthLint's roadmap spans several identity domains, but a version 1.0 release
should not be awarded merely because a list of features is complete. A large
feature surface with unstable diagnostics, configuration, or CI behavior would
make the tool difficult to adopt and risky to automate.

The project also needs to avoid turning v1.0 into a deadline for every future
area, especially AI-agent and MCP identity. Those areas should enter the stable
contract only when their rules and trust boundaries have earned the same level
of confidence as the core validator.

## Decision

AuthLint v1.0 will mean that the core identity-linting contracts are stable and
safe for regular developer and CI use. It will not mean that every planned
identity ecosystem is implemented.

The v1.0 release requires evidence in all of these areas:

1. **Core behavior** — JWT validation, OIDC inspection, OAuth policy,
   authorization policy, and session policy have documented rule IDs, actionable
   diagnostics, representative tests, and known security boundaries.
2. **Compatibility contracts** — exit codes, terminal severity semantics, JSON
   output, SARIF output, configuration formats, and command names have an
   explicit compatibility policy. Breaking changes require a major version and
   migration notes.
3. **Security confidence** — the threat model is current, dependency and
   release checks have been completed, network trust boundaries are documented,
   and no known critical or high-severity release blocker remains unexplained.
4. **Reproducible delivery** — supported operating systems and architectures
   have tested release artifacts, checksums are published, and the GitHub Action
   and installation instructions use immutable version pins.
5. **External evidence** — independent users or contributors have exercised the
   tool in real repositories, and compatibility feedback has either been fixed,
   documented, or deliberately rejected with an ADR. Star counts are not a
   release gate.
6. **Operational documentation** — the getting-started path, rule catalog,
   configuration reference, security model, migration guidance, contribution
   process, and release checklist are complete and internally consistent.

Before tagging v1.0, maintainers must publish a release candidate, review the
full compatibility surface, and record any remaining non-goals. A passing test
suite alone is not sufficient evidence for the milestone.

## Alternatives considered

### Make v1.0 a feature-count milestone

Rejected. It rewards breadth over reliability and could make users depend on
contracts that are still changing.

### Wait until every roadmap area is complete

Rejected. AI agents, MCP, SAML, passkeys, and future ecosystems can evolve
independently. Holding the stable core hostage to every future integration would
delay a useful and trustworthy release.

### Use GitHub stars as the adoption gate

Rejected. Stars are a weak signal and can be gamed. Real external usage,
compatibility reports, and contributor activity are stronger evidence.

## Consequences

- v0.x releases may add rules and integrations while explicitly marking unstable
  contracts.
- Maintainers must document compatibility changes instead of silently changing
  behavior.
- The project can ship a credible v1.0 without claiming to cover all identity
  systems.
- Some attractive features may be postponed when they would weaken the core
  stability contract.
