# Releasing

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and on pull requests:

- `lint`: golangci-lint (including gofumpt and goimports formatting), generated API types and the
  command reference must match the committed contracts, and `shellcheck install.sh`.
- `test`: `go test -race ./...` on Linux, macOS and Windows.
- `build`: a GoReleaser snapshot build for every target.

## Cutting a release

Releases are made from a green `main`:

```sh
git tag -s v1.2.0 -m "hsulab v1.2.0"
git push origin v1.2.0
```

`.github/workflows/release.yml` then:

1. runs the tests,
2. builds `linux`, `darwin` and `windows` for `amd64` and `arm64` with GoReleaser
   (`CGO_ENABLED=0`, `-trimpath`, version injected with `-ldflags`),
3. writes `checksums.txt` and signs it with Sigstore keyless signing, producing
   `checksums.txt.sigstore.json`,
4. publishes the GitHub release, and
5. records SLSA build provenance for the archives with GitHub artifact attestations.

The workflow runs in the `release` environment, which can be given required reviewers.

## Verification

The signing identity is the release workflow of this repository at a version tag:

```
issuer:   https://token.actions.githubusercontent.com
identity: https://github.com/ncku-hsulab/hsulab-cli/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

- `hsulab update` downloads `checksums.txt` and its bundle, verifies the signature against the
  Sigstore trusted root (fetched and cached with TUF), requires that identity, then checks the
  archive's SHA-256 and replaces the running binary atomically. On Windows the previous binary is
  moved aside and removed on the next update.
- The install scripts always check the SHA-256 and verify the signature when `cosign` is
  installed.
- Anyone can verify manually:

  ```sh
  cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/ncku-hsulab/hsulab-cli/.github/workflows/release.yml@refs/tags/v1.2.0
  gh attestation verify hsulab_1.2.0_linux_amd64.tar.gz --repo ncku-hsulab/hsulab-cli
  ```

## Update notices

Interactive terminals check for a newer release at most once a day (state in
`update-state.json`) and print a notice after the command finishes. Nothing is installed without
`hsulab update`. Notices are off for development builds, non-terminal output,
`HSULAB_NO_UPDATE_NOTIFIER=1` and `hsulab config set update_notifier false`.
