# Getting Started

AuthLint is a local CLI. It does not need an account, hosted service, or
application framework integration.

The intended workflow is repeatable: commit an identity policy, run AuthLint in
local hooks and CI, and review actionable findings as part of normal changes.
It is not designed as a one-time migration scanner.

## Install

Download the archive for your operating system from the [latest GitHub
release](https://github.com/authlint/authlint/releases), verify it with
`checksums.txt`, and place the `authlint` binary on your `PATH`.

Keep the downloaded archive and `checksums.txt` in the same directory. Verify
the checksum before extracting the binary:

```sh
# Linux
sha256sum --check checksums.txt

# macOS
shasum -a 256 --check checksums.txt
```

On Windows, compare the archive's SHA-256 value with the matching line in
`checksums.txt`:

```powershell
Get-FileHash .\authlint_v0.9.5_windows_amd64.zip -Algorithm SHA256
```

Go users can install the pinned CLI directly:

```sh
go install github.com/authlint/authlint/cmd/authlint@v0.9.5
authlint --version
```

After installation, see the complete command map with:

```sh
authlint --help
```

Build AuthLint from source:

```sh
mkdir -p bin
go build -o bin/authlint ./cmd/authlint
```

Create a policy interactively:

```sh
bin/authlint init
```

Or generate one non-interactively:

```sh
bin/authlint init --non-interactive \
  --issuer https://issuer.example.com/ \
  --audience my-api \
  --jwks-url https://issuer.example.com/.well-known/jwks.json
```

The command refuses to overwrite an existing `authlint.json` unless you add
`--force`. You can also use the example policy at
[`examples/basic.json`](../examples/basic.json), then validate a token:

```sh
bin/authlint --token-file ./token.jwt --config ./authlint.json
```

For automation, request JSON output:

```sh
bin/authlint --token "$JWT" --config ./authlint.json --json
```

AuthLint returns `0` for success, `1` for warnings, `2` for validation failures, and `3` for configuration or runtime errors.

Print the current build version with:

```sh
bin/authlint --version
```

## Try it without credentials

You can see a complete diagnostic locally without a real token, identity
provider, or network request. The repository includes an intentionally invalid
fixture that demonstrates the `alg=none` finding:

```sh
bin/authlint \
  --token-file ./examples/invalid-none.jwt \
  --config ./examples/demo-policy.json
```

This command is expected to return exit code `2` because the fixture contains a
validation failure. For a hosted CI example, open the [credential-free demo
workflow](https://github.com/authlint/authlint/actions/workflows/authlint-demo.yml)
and choose **Run workflow**. It produces terminal output and a SARIF artifact
without requiring a secret.

## Validate a real token

You need three inputs:

1. A JWT issued by your identity provider.
2. The provider's public JWKS document. Never provide a private signing key.
3. An AuthLint JSON policy that names the expected issuer, audience, key set,
   algorithms, and required claims.

Save the JWT as `token.jwt` and the public key set as `jwks.json`. Then create
`authlint.json`:

```json
{
  "$schema": "https://raw.githubusercontent.com/authlint/authlint/main/schemas/authlint.schema.json",
  "issuer": "https://issuer.example.com/",
  "audiences": ["my-api"],
  "jwks_file": "./jwks.json",
  "allowed_algorithms": ["RS256", "ES256"],
  "required": {"exp": true, "iss": true, "aud": true},
  "clock_skew_seconds": 30
}
```

Run the check:

```sh
bin/authlint --token-file ./token.jwt --config ./authlint.json
```

For CI, pass the token through an existing secret mechanism and use JSON
output:

```sh
bin/authlint --token "$JWT" --config ./authlint.json --json
```

AuthLint does not print the token or key material. Do not commit tokens,
private keys, or credentials to a repository.
