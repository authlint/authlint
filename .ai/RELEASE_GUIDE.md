# Release Guide

Before a release:

1. Run formatting, static checks, unit tests, and integration tests.
2. Review changes for accidental token, key, or credential disclosure.
3. Confirm rule IDs, severities, configuration behavior, output formats, and exit codes.
4. Update `CHANGELOG.md`, documentation, and examples.
5. Build supported platform artifacts, inspect checksums, and run the native
   archive smoke test.
6. Tag the release only after the working tree and generated artifacts are reviewed.

The v1.0 release should be conservative. Security correctness, predictable CI
behavior, reproducible artifacts, and compatibility evidence are release
blockers. See `docs/stability.md` and `decisions/0014-v1-stability-contract.md`
for the current release gate.
