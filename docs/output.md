# Output Formats

AuthLint supports three output modes:

| Mode | Use |
| --- | --- |
| Terminal | Human-readable local development feedback; the default |
| JSON | Scripts and CI integrations via `--json` |
| SARIF 2.1.0 | GitHub code scanning and other static-analysis tools via `--sarif path` |

Example:

```sh
authlint --token "$JWT" \
  --config ./authlint.json \
  --sarif ./authlint-results.sarif
```

SARIF contains the rule ID, severity, message, rationale, remediation, and a
link to the public rule catalog. It
never contains the JWT or verification key material. Identity findings use a
generic `authlint-identity` artifact location because they describe token or
policy decisions rather than source-code spans. AuthLint keeps its normal
exit-code behavior when producing SARIF: `0` for no findings, `1` for warnings,
`2` for failures, and `3` for configuration or runtime errors.

JSON findings contain the same actionable fields as terminal output and add a
`documentation_url` field pointing to the matching rule in the public catalog.
The URL is derived from the stable `rule_id`, so scripts can preserve their
existing parsing while linking a finding to remediation guidance.
