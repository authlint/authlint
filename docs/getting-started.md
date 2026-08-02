# Getting Started

Build AuthLint from source:

```sh
go build -o bin/authlint ./cmd/authlint
```

Create a configuration based on [`examples/basic.json`](../examples/basic.json), then validate a token:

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
