package update

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// githubIssuer is the OIDC issuer of GitHub Actions workload identities.
const githubIssuer = "https://token.actions.githubusercontent.com"

// signerIdentity matches the release workflow at a version tag of this repository only.
func signerIdentity() string {
	return "^" + regexp.QuoteMeta("https://github.com/"+build.Repository+"/.github/workflows/release.yml@refs/tags/v") + `[0-9]+\.[0-9]+\.[0-9]+.*$`
}

// verifyChecksums checks the Sigstore bundle over checksums.txt.
func verifyChecksums(checksums, bundleJSON []byte) error {
	b := &bundle.Bundle{}
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return fmt.Errorf("decode signature bundle: %w", err)
	}
	trusted, err := root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithCachePath(sigstoreCache()))
	if err != nil {
		return fmt.Errorf("load Sigstore trusted root: %w", err)
	}
	verifier, err := verify.NewVerifier(trusted,
		verify.WithSignedCertificateTimestamps(1),
		verify.WithTransparencyLog(1),
		verify.WithObserverTimestamps(1))
	if err != nil {
		return err
	}
	identity, err := verify.NewShortCertificateIdentity(githubIssuer, "", "", signerIdentity())
	if err != nil {
		return err
	}
	if _, err := verifier.Verify(b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(checksums)), verify.WithCertificateIdentity(identity))); err != nil {
		return fmt.Errorf("signature does not verify as %s's release workflow: %w", build.Repository, err)
	}
	return nil
}

// checksumFor finds name's SHA-256 in a GoReleaser checksums.txt.
func checksumFor(checksums []byte, name string) (string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(checksums))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[1] == name {
			if len(fields[0]) != sha256.Size*2 {
				return "", fmt.Errorf("malformed checksum for %s", name)
			}
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s", name)
}

func verifyDigest(data []byte, want string) error {
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, want)
	}
	return nil
}

// sigstoreCache is where the Sigstore trusted root is cached: in the config directory, or, for hsulabd started by
// launchd or systemd without $HOME, in the system's temporary directory (auto-update failed there before).
func sigstoreCache() string {
	if dir, err := config.Dir(); err == nil {
		return filepath.Join(dir, "sigstore")
	}
	return filepath.Join(os.TempDir(), "hsulab-sigstore")
}
