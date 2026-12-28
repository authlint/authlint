# ADR 0017: Stabilize the core before adding new identity ecosystems

- Status: Accepted
- Date: 2026-12-28
- Decision owners: AuthLint maintainers

## Context

AuthLint's roadmap currently places AI-agent and MCP identity work before the
v1.0 stability milestone. That ordering conflicts with the project's adoption
strategy: users need a dependable CLI, policy format, diagnostic model, and CI
integration before they can safely standardize on AuthLint or evaluate a new
identity surface.

AI agents and MCP are also moving ecosystems with unresolved trust-boundary,
credential-delegation, and protocol-compatibility questions. Adding them to the
pre-v1.0 path would increase surface area while the core contracts are still
earning external evidence.

## Decision

The next roadmap slice before v1.0 is adoption and stability work, not a new
identity ecosystem. AuthLint will prioritize:

1. external usage and compatibility feedback;
2. reproducible release artifacts and installation paths;
3. rule, configuration, JSON/SARIF, and exit-code contract evidence;
4. migration, security, contribution, and troubleshooting documentation; and
5. focused fixes that reduce false positives and first-run friction.

AI agents, MCP, SAML, passkeys, and other new ecosystems remain valid
post-v1.0 directions. They may be prototyped separately, but they do not become
part of the stable core until their rules and trust boundaries have a reviewed
compatibility contract.

## Alternatives considered

### Keep AI/MCP as v0.10 before v1.0

Rejected. It rewards feature breadth before the core has enough external usage
and makes the v1.0 boundary harder to explain.

### Freeze all development until v1.0

Rejected. Adoption, security research, and compatibility work should continue;
the decision changes sequencing, not the project's ability to improve.

### Remove AI/MCP from the roadmap

Rejected. Those areas are strategically relevant, but they should enter the
stable product only when their contracts are mature and reviewable.

## Consequences

- v1.0 becomes a clearer trust milestone for users evaluating AuthLint in CI.
- The project may appear less feature-rich in the short term, but adoption work
  produces stronger evidence and fewer breaking changes.
- Experimental ecosystem work can continue in research notes or separate
  proposals without silently expanding the stable CLI contract.
