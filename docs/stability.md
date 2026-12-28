# Stability and compatibility

AuthLint uses semantic versioning for the contracts that developers and CI
pipelines depend on. v1.0 will mark the first stable compatibility boundary;
until then, minor releases may refine commands, configuration, rules, and
machine-readable output.

## What will become stable at v1.0

The v1.0 compatibility contract will cover:

- command names and documented flags;
- exit codes and finding severity semantics;
- rule IDs and diagnostic structure;
- JSON and SARIF output fields;
- supported policy configuration formats;
- release artifact names, checksums, and supported platforms; and
- the version-pinned GitHub Action and reusable workflow interfaces.

The project will document compatibility guarantees before the v1.0 release
candidate. A breaking change to one of these contracts after v1.0 requires a
major version and migration notes.

## What v1.0 does not promise

v1.0 does not promise support for every identity ecosystem, framework, cloud
provider, or runtime integration. SAML, passkeys, AI agents, and MCP may be
released separately when their rules and security boundaries are mature.

AuthLint remains framework agnostic. A missing framework integration is not a
stability defect when the underlying identity policy can be expressed directly.

## Release evidence

Before v1.0, maintainers will review:

1. the rule catalog and security model;
2. configuration and output compatibility tests, including race-detector runs
   for concurrent and network-bound code;
3. cross-platform release artifacts and checksums;
4. external compatibility reports and real repository usage; and
5. migration notes for any behavior that changed during v0.x.

Stars are useful project feedback, but they are not a release gate. The goal is
trustworthy recurring use in real development and CI workflows.
