# GitHub Actions Marketplace

AuthLint ships a first-party composite GitHub Action in the repository root at
[`action.yml`](../action.yml). It is designed to be published to the GitHub
Actions Marketplace without a hosted service or a paid dependency.

## Publish the Action

Repository administrators can use GitHub's **Publish this Action to the GitHub
Marketplace** banner, or the repository's release/action settings, to start the
listing flow. Choose the **Continuous integration** category and keep the
repository URL as the canonical source.

AuthLint's current listing is available at
<https://github.com/marketplace/actions/authlint>.

The listing should point users to the current immutable release tag:

```yaml
- uses: authlint/authlint@v0.9.1
  with:
    token: ${{ secrets.TEST_JWT }}
    config: ./authlint.json
```

## What the Action does

- downloads a pinned AuthLint release binary;
- verifies its SHA-256 checksum;
- validates a JWT on the GitHub-hosted runner;
- optionally writes a SARIF report; and
- returns AuthLint's documented exit code when findings are present.

AuthLint does not receive tokens or policy files. The action currently supports
Linux and macOS runners. Windows binaries are available for direct CLI use,
but the composite Action's shell implementation does not yet target Windows.

Keep using an explicit version tag in workflows. Moving to a new release should
be an intentional dependency update, not an implicit change from `main`.
