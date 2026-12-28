# Rule Catalog

Rule IDs are part of AuthLint's diagnostic contract and remain stable once they
are released. Changes to an existing rule require compatibility review and a
documented migration note when behavior changes.

| ID | Finding | Default result |
| --- | --- | --- |
| JWT001 | JWT validation failed or token is malformed | Failure |
| JWT002 | Signature could not be verified | Failure |
| JWT003 | Missing issuer claim | Warning |
| JWT004 | Missing audience claim | Warning |
| JWT005 | `alg=none` | Failure |
| JWT006 | Unsupported signing algorithm | Failure |
| JWT007 | Token is expired | Failure |
| JWT008 | Invalid issuer | Failure |
| JWT009 | Invalid audience | Failure |
| JWT010 | Missing expiration claim | Warning, or failure when required |
| JWT011 | Excessive clock skew | Warning |
| JWT012 | Signing key was not found for the token's `kid` | Failure |

Every finding must explain what is wrong, why it matters, and how to remediate
it. Advanced attacks such as algorithm confusion, JKU abuse, and key injection
are not claimed to be covered by the current release.

AuthLint warns when configured clock skew exceeds 300 seconds. This threshold is intentionally conservative: clock synchronization should be fixed rather than compensating with a large validation window.

## OAuth policy rules

| ID | Finding | Default result |
| --- | --- | --- |
| OAUTH001 | OAuth endpoint is missing | Warning |
| OAUTH002 | OAuth endpoint or redirect URI is not HTTPS | Failure |
| OAUTH003 | Redirect URI contains a wildcard | Failure |
| OAUTH004 | Redirect URI is invalid or contains a fragment | Failure |
| OAUTH005 | Implicit response type is enabled | Failure |
| OAUTH006 | Implicit or password grant is enabled | Failure |
| OAUTH007 | Authorization code response type is not configured | Warning |
| OAUTH008 | PKCE is not required for a public client | Failure |
| OAUTH009 | PKCE S256 is not enabled | Failure |
| OAUTH010 | Confidential client lacks token endpoint authentication | Failure |

OAuth rules are emitted by `authlint oauth check --config FILE`.

## Authorization policy rules

| ID | Finding | Default result |
| --- | --- | --- |
| AUTHZ001 | Role has no name | Failure |
| AUTHZ002 | Duplicate role name | Failure |
| AUTHZ003 | Empty permission | Warning |
| AUTHZ004 | Duplicate permission | Warning |
| AUTHZ005 | Inherited role does not exist | Failure |
| AUTHZ006 | Role inheritance cycle | Failure |
| AUTHZ007 | Default role does not exist | Failure |
| AUTHZ008 | Assigned role does not exist | Failure |
| AUTHZ009 | Incomplete role assignment | Warning |
| AUTHZ010 | Wildcard permission | Warning |
| AUTHZ011 | Role grants no permissions | Warning |

Authorization rules are emitted by `authlint authz check --config FILE`.

## Session security rules

| ID | Finding | Default result |
| --- | --- | --- |
| SESSION001 | Session cookie is not Secure | Failure |
| SESSION002 | Session cookie is not HttpOnly | Failure |
| SESSION003 | SameSite is not configured | Warning |
| SESSION004 | SameSite=None cookie is not Secure | Failure |
| SESSION005 | Session cookie domain is broad | Warning |
| SESSION006 | Idle timeout is missing or long | Failure or warning |
| SESSION007 | Absolute timeout is missing or long | Failure or warning |
| SESSION008 | Absolute timeout is shorter than idle timeout | Failure |
| SESSION009 | Session ID is not rotated on login | Failure |
| SESSION010 | Session ID is not rotated on privilege change | Warning |
| SESSION011 | Logout does not invalidate the session | Failure |
| SESSION012 | CSRF protection is not required | Failure |

Session rules are emitted by `authlint session check --config FILE`.

## OIDC inspection errors

`authlint oidc inspect` validates provider metadata and does not emit finding
IDs. It returns exit code `3` for runtime or trust-boundary errors such as a
missing discovery document, issuer mismatch, redirect, or unsafe `jwks_uri`.
