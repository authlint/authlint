# Authorization Policy

AuthLint v0.5 starts authorization linting with a small, framework-agnostic
RBAC policy format.

Example `authz.json`:

```json
{
  "model": "rbac",
  "default_role": "viewer",
  "roles": [
    {
      "name": "viewer",
      "permissions": ["users:read"]
    },
    {
      "name": "admin",
      "inherits": ["viewer"],
      "permissions": ["users:write"]
    }
  ],
  "assignments": [
    {"subject": "service-a", "roles": ["viewer"]}
  ]
}
```

Run it locally or in CI:

```sh
authlint authz check --config ./authz.json --json
```

Initial rules include:

- `AUTHZ001` — unnamed role;
- `AUTHZ002` — duplicate role name;
- `AUTHZ003` — empty permission;
- `AUTHZ004` — duplicate permission;
- `AUTHZ005` — unknown inherited role;
- `AUTHZ006` — role inheritance cycle;
- `AUTHZ007` — unknown default role;
- `AUTHZ008` — assignment to an unknown role;
- `AUTHZ009` — incomplete assignment;
- `AUTHZ010` — wildcard permission; and
- `AUTHZ011` — role with no permissions.

The first release checks policy structure and high-signal review risks. It does
not claim to prove that an application's runtime authorization behavior matches
the policy, and it does not yet implement ABAC expressions.
