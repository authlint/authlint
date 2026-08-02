# Continuous Integration

AuthLint is intended to run locally and in CI. The CLI exit-code contract is:

| Code | Meaning |
| ---: | --- |
| 0 | Validation succeeded without findings |
| 1 | Validation completed with warnings |
| 2 | Validation completed with failures |
| 3 | Configuration or runtime error |

The repository's CI verifies formatting, tests, vet, and CLI compilation. GitHub Action and SARIF integration are planned after the rule and output contracts have had more time to stabilize.
