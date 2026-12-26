# OAuth Configuration

AuthLint v0.4 checks a small, framework-agnostic JSON policy. It does not need
application source code or client credentials.

Example `oauth.json`:

```json
{
  "authorization_endpoint": "https://idp.example.com/authorize",
  "token_endpoint": "https://idp.example.com/token",
  "redirect_uris": ["https://app.example.com/oauth/callback"],
  "response_types": ["code"],
  "grant_types": ["authorization_code"],
  "client_type": "public",
  "token_endpoint_auth_method": "none",
  "pkce": {
    "required": true,
    "methods": ["S256"]
  }
}
```

Run it locally or in CI:

```sh
authlint oauth check --config ./oauth.json --json
```

Initial rules include:

- `OAUTH001` — missing OAuth endpoint;
- `OAUTH002` — insecure endpoint or remote redirect URI;
- `OAUTH003` — wildcard redirect URI;
- `OAUTH004` — invalid or fragment-bearing redirect URI;
- `OAUTH005` — implicit response type;
- `OAUTH006` — implicit or password grant;
- `OAUTH007` — authorization code response type absent;
- `OAUTH008` — PKCE not required for a public client;
- `OAUTH009` — PKCE S256 not enabled; and
- `OAUTH010` — confidential client lacks token endpoint authentication.

The rules are based on the OAuth 2.0 Security Best Current Practice, which
discourages implicit and password grants and recommends authorization code with
PKCE. See [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html).

This policy format is intentionally small. It describes security-relevant
client behavior, not every provider-specific OAuth option.
