# Rule Catalog

Rule IDs are part of AuthLint's diagnostic contract and must remain stable once v0.1 is released.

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

Every finding must explain what is wrong, why it matters, and how to remediate it. Advanced attacks such as algorithm confusion, JKU abuse, and key injection are not claimed to be covered by v0.1.

AuthLint warns when configured clock skew exceeds 300 seconds. This threshold is intentionally conservative: clock synchronization should be fixed rather than compensating with a large validation window.
