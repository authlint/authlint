# OIDC Discovery

AuthLint v0.3 can resolve an OpenID Connect provider's metadata and JWKS URI
without requiring users to copy the JWKS URL into a policy file.

```sh
authlint oidc check \
  --issuer https://issuer.example.com \
  --audience my-api \
  --token "$JWT" \
  --json
```

AuthLint requests:

```text
https://issuer.example.com/.well-known/openid-configuration
```

It then requires all of the following:

- the issuer is supplied explicitly by the user;
- the discovery document's `issuer` exactly matches that input;
- the document contains `jwks_uri`;
- remote issuer and JWKS URLs use HTTPS; and
- HTTP is allowed only for localhost and loopback development endpoints.

The discovered JWKS is passed to the same JWT validator used by the normal CLI.
AuthLint does not infer the issuer or audience from the token, follow token-
controlled `jku` or `x5u` headers, or send tokens to an AuthLint service.

Discovery performs network requests and therefore may be less deterministic than
a checked-in `jwks_file`. For offline or hermetic CI, use the normal `--config`
workflow with a local JWKS file.
