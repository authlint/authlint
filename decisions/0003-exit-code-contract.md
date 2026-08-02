# ADR 0003: CLI Exit-Code Contract

- Status: Accepted
- Date: 2026-08-02

## Decision

AuthLint uses these process exit codes:

| Code | Meaning |
| ---: | --- |
| 0 | Validation succeeded with no warnings or failures |
| 1 | Validation completed with warnings |
| 2 | Validation completed with failures |
| 3 | Invalid configuration or runtime error |

Exit codes are part of the v0.1 CI contract and must be tested.

## Consequences

Machines can reliably distinguish policy findings from tool execution problems. Finding severity must remain separate from process exit code so future policy controls can evolve without breaking the basic contract.
