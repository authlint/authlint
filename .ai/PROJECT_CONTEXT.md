# AuthLint Project Context

AuthLint is an open-source Go project in the `authlint` GitHub organization: [github.com/authlint/authlint](https://github.com/authlint/authlint).

The current project website is [authlint.dev](https://authlint.dev/).

Its long-term goal is to be the ESLint for identity security. The product should help developers find authentication, authorization, and identity mistakes before production.

The repository has released v0.9.0 and its GitHub Action is published in the Marketplace. The first product is a framework-agnostic CLI that validates JWTs and lints identity policy files. It does not analyze source code or integrate with application frameworks. The immediate focus is provider compatibility, low-friction policy bundles, bounded runtime identity inspection, and a five-minute first-run experience. AI/MCP work is intentionally sequenced after those adoption contracts mature.

v1.0 is defined as a stability and trust contract for the core CLI, policy, output, and CI interfaces, not as a feature-count deadline. See `decisions/0014-v1-stability-contract.md` and `docs/stability.md` before proposing a v1.0 milestone change.

Primary quality goals are developer experience, speed, small binaries, actionable diagnostics, stable CI behavior, minimal dependencies, and long-term maintainability.

Read `VISION.md`, `ROADMAP.md`, and the ADRs in `decisions/` before making architectural changes.
