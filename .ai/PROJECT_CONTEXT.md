# AuthLint Project Context

AuthLint is an open-source Go project in the `authlint` GitHub organization: [github.com/authlint/authlint](https://github.com/authlint/authlint).

The current project website is [authlint.dev](https://authlint.dev/).

Its long-term goal is to be the ESLint for identity security. The product should help developers find authentication, authorization, and identity mistakes before production.

The repository has released v0.9.5 and its GitHub Action is published in the Marketplace. The product is a framework-agnostic CLI that validates JWTs and lints explicit identity policy files. It does not analyze source code or integrate with application frameworks. The current surface includes JWT validation, bounded OIDC inspection, OAuth policy checks, authorization and browser-session policies, policy bundles, SARIF output, a GitHub Action, reusable workflows, and pre-commit hooks. AI/MCP work is intentionally sequenced after these adoption contracts mature.

v1.0 is defined as a stability and trust contract for the core CLI, policy, output, and CI interfaces, not as a feature-count deadline. See `decisions/0014-v1-stability-contract.md` and `docs/stability.md` before proposing a v1.0 milestone change.

Primary quality goals are developer experience, speed, small binaries, actionable diagnostics, stable CI behavior, minimal dependencies, and long-term maintainability.

Read `VISION.md`, `ROADMAP.md`, and the ADRs in `decisions/` before making architectural changes.
