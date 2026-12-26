# Policy bundles

Use a policy bundle when a repository has more than one explicit identity
policy. A bundle is a small local manifest; it does not discover files, inspect
application source code, or send policy data to a hosted service.

## Create a bundle

Put the manifest and its policy files in the same directory:

```json
{
  "$schema": "https://raw.githubusercontent.com/authlint/authlint/main/schemas/bundle.schema.json",
  "checks": [
    { "type": "oauth", "config": "oauth.json" },
    { "type": "authz", "config": "authz.json" },
    { "type": "session", "config": "session.json" }
  ]
}
```

Run it locally or in CI:

```sh
authlint bundle check --config authlint-bundle.json
```

Paths are resolved relative to the bundle manifest, so the same command works
from a different working directory. Checks run in the listed order. A missing
policy file or unsupported check type is a configuration error rather than a
silently skipped check.

## Machine-readable output

Use `--json` or `--sarif` as with the individual policy commands:

```sh
authlint bundle check --config authlint-bundle.json --json
authlint bundle check --config authlint-bundle.json --sarif authlint-results.sarif
```

Each finding includes a `source` field containing the manifest's config path.
This keeps a combined CI report actionable without changing the existing rule
IDs or severity semantics.

JWT validation remains a separate command in this release because its token
input must be handled explicitly. Never put production JWTs in a bundle
manifest or commit them to a repository.
