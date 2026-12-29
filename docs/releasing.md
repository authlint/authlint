# Releasing AuthLint

AuthLint releases are tag-driven and use GitHub's public-repository Actions workflow. The release workflow runs the same formatting, test, and vet checks as CI, then builds archives for macOS, Linux, and Windows on amd64 and arm64. It creates the GitHub release separately from the asset upload and verifies that all seven expected custom assets are attached.

## Release checklist

1. Confirm the working tree is clean.
2. Review the changelog, rule catalog, configuration reference, and security model.
3. Run `go test ./...`, `go test -race ./...`, `go vet ./...`, and `test -z "$(gofmt -l .)"` locally.
4. Update the changelog from `Unreleased` to the release version.
5. Create and push an annotated tag for the intended release, for example
   `git tag -a vX.Y.Z -m "AuthLint vX.Y.Z"`.
6. Confirm the GitHub release contains archives and `checksums.txt`.

The workflow also supports manual dispatch with an existing tag. Use that path to repair or re-upload assets for a release without creating a second version.

Do not publish a release containing real tokens, private keys, credentials, or sensitive test fixtures.
