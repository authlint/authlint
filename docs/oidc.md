# OIDC Discovery and Inspection

AuthLint can resolve an OpenID Connect provider's metadata and JWKS URI
without requiring users to copy the JWKS URL into a policy file.

## Inspect provider metadata

Use `inspect` when you want to validate a provider's discovery document without
handling a JWT:

```sh
authlint oidc inspect \
  --issuer https://issuer.example.com \
  --json
```

The command returns the trusted issuer and JWKS URI as a small JSON object, or a
human-readable success message. It exits with code `3` for network, parsing, or
trust-boundary errors. It does not accept or transmit a token.

## Validate a token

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
