# Release Guide

Before a release:

1. Run formatting, static checks, unit tests, and integration tests.
2. Review changes for accidental token, key, or credential disclosure.
3. Confirm rule IDs, severities, configuration behavior, output formats, and exit codes.
4. Update `CHANGELOG.md`, documentation, and examples.
5. Build and test supported platform artifacts.
6. Tag the release only after the working tree and generated artifacts are reviewed.

The v0.1 release should be conservative. Security correctness and predictable CI behavior are release blockers.
