# Session Security

AuthLint v0.6 checks a framework-agnostic browser-session policy.

Example `session.json`:

```json
{
  "cookie": {
    "secure": true,
    "http_only": true,
    "same_site": "Lax",
    "domain": "app.example.com"
  },
  "session": {
    "idle_timeout_seconds": 1800,
    "absolute_timeout_seconds": 28800,
    "rotate_on_login": true,
    "rotate_on_privilege_change": true,
    "invalidate_on_logout": true
  },
  "csrf": {
    "required": true
  }
}
```

Run it locally or in CI:

```sh
authlint session check --config ./session.json --json
```

Initial rules include:

- `SESSION001` — session cookie is not Secure;
- `SESSION002` — session cookie is not HttpOnly;
- `SESSION003` — SameSite is not explicit;
- `SESSION004` — SameSite=None is not Secure;
- `SESSION005` — cookie domain is broad;
- `SESSION006` — idle timeout is missing or long;
- `SESSION007` — absolute timeout is missing or long;
- `SESSION008` — absolute timeout is shorter than idle timeout;
- `SESSION009` — session ID is not rotated on login;
- `SESSION010` — session ID is not rotated on privilege change;
- `SESSION011` — logout does not invalidate the session; and
- `SESSION012` — CSRF protection is not required.

These checks lint declared policy. They do not inspect framework code or prove
that runtime behavior matches the policy. The controls are informed by the
[OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
and [OWASP CSRF Prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
