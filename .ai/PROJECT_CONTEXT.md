# AuthLint Project Context

AuthLint is an open-source Go project in the `authlint` GitHub organization: [github.com/authlint/authlint](https://github.com/authlint/authlint).

The current project website is [authlint.dev](http://authlint.dev/).

Its long-term goal is to be the ESLint for identity security. The product should help developers find authentication, authorization, and identity mistakes before production.

The repository has released v0.1.3 and is preparing the v0.2 CI integration release. The first product is a framework-agnostic CLI that validates JWT strings and files using an explicit configuration file. It does not analyze source code or integrate with application frameworks. The immediate focus is SARIF, a first-party GitHub Action, provider compatibility, and a five-minute first-run experience before OIDC work begins.

Primary quality goals are developer experience, speed, small binaries, actionable diagnostics, stable CI behavior, minimal dependencies, and long-term maintainability.

Read `VISION.md`, `ROADMAP.md`, and the ADRs in `decisions/` before making architectural changes.
