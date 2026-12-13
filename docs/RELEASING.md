# Releasing

## Connect 2 cutover

GoReleaser, native previews, the command manifest and cross-platform release checks use the `connect2` build tag. Deploy compatible control, gateway and web terminal services before replacing clients. Keep LAN management available while owners sign each machine policy. An update alone grants no mesh access. Rerun `hsulab connect ssh setup` on clients to migrate managed SSH names.

## Continuous integration

`mise run ci` runs on Linux and Windows for pull requests, with macOS added on `main` and releases.
It checks formatting, lint, generated contracts and commands, shell syntax, cross-platform builds and
`go test -race ./...`. The release workflow runs the container smoke tests in its `daemon-smoke` job.

GitHub Actions saves `GOCACHE` and `GOMODCACHE` by OS, architecture, Go version, `go.sum` and commit.
It falls back to the latest cache for the same dependencies, then for the same toolchain.
Go reports reusable race-test results as `(cached)`.

## API contracts

The website, Portal and rich-text contracts in `internal/api` and `internal/richtext` are copies.
When the `HsuLabContractDrift` alert fires (the daily cluster check found production differs) or
before a release that depends on a server change, sync from production:

```sh
PORTAL_OPENAPI=https://portal.hsulab.net/api/openapi.json \
SITE_OPENAPI=https://hsulab.net/api/v1/openapi.json \
RICHTEXT_SCHEMA=https://hsulab.net/api/v1/rich-text/schema \
CONNECT_OPENAPI=skip \
mise run sync-contracts
```

Then give every new member-facing operation a command or an exception with a reason in
`internal/apicoverage`, run `mise run ci` and open a PR. The check log
(`sudo kubectl -n monitoring logs job/<job>`) lists the changed operations.

## Cutting a release

Releases are made from a green `main`:

```sh
git tag -s v1.2.0 -m "hsulab v1.2.0"
git push origin v1.2.0
```

`.github/workflows/release.yml` then:

1. gates the release on two container tests (job `daemon-smoke`; `mise run ci` runs both against the newest tag):
   `tools/realsshd.sh` logs in with Portal certificates through a real OpenSSH sshd, the principals helper and the
   tunnel binding, and `tools/daemonsmoke.sh <previous release>` runs the previous release's hsulabd against an
   offline relay and Portal (`tools/smokeworld`: genesis, a signed directory snapshot, a revocation batch with a grant
   and a signed device-key revocation), so it writes every state file an enrolled machine has, then starts this
   commit's hsulabd on them. It must report the same revocation sequence and policy version to the relay, stay up
   without errors and keep the enrollment, the revocations and the principals index. A layout change in any of those
   files fails it (reverting the v0.1.28 fix fails it from v0.1.27 state). Nothing is published when either fails,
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
