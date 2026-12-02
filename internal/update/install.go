package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// maxArchive bounds downloads; release archives are a few megabytes.
const maxArchive = 128 << 20

// Plan describes an update before it is applied.
type Plan struct {
	Current    string `json:"current"`
	Latest     string `json:"latest"`
	Available  bool   `json:"available"`
	Executable string `json:"executable"`
	ReleaseURL string `json:"releaseUrl"`
	release    *Release
}

// Check compares the running version with the latest release.
func Check(ctx context.Context, client *http.Client, current string) (*Plan, error) {
	release, err := Latest(ctx, client)
	if err != nil {
		return nil, err
	}
	exe, err := executable()
	if err != nil {
		return nil, err
	}
	return &Plan{
		Current: current, Latest: release.Tag, Available: Newer(current, release.Tag),
		Executable: exe, ReleaseURL: release.URL, release: release,
	}, nil
}

// Apply downloads, verifies and installs the planned release in place of the running binary.
func Apply(ctx context.Context, client *http.Client, plan *Plan) error {
	release := plan.release
	name := archiveName(release.Tag)
	archive, err := verifiedArchive(ctx, client, release, name)
	if err != nil {
		return err
	}
	binary, err := extractBinary(name, archive, binaryName())
	if err != nil {
		return err
	}
	return replaceExecutable(plan.Executable, binary)
}

// VerifiedBinary returns the hsulab executable of release tag for goos and goarch, verified as an update is:
// checksums.txt carries a Sigstore signature by the release workflow, and the archive matches its checksum. The
// bytes are returned, not run: a caller that installs them on another machine takes them from the verified
// release of that exact version, never from a moving branch.
func VerifiedBinary(ctx context.Context, client *http.Client, tag, goos, goarch string) ([]byte, error) {
	release, err := ByTag(ctx, client, tag)
	if err != nil {
		return nil, err
	}
	name := archiveNameFor(release.Tag, goos, goarch)
	archive, err := verifiedArchive(ctx, client, release, name)
	if err != nil {
		return nil, err
	}
	want := "hsulab"
	if goos == "windows" {
		want = "hsulab.exe"
	}
	return extractBinary(name, archive, want)
}

// verifySignature checks checksums.txt against its Sigstore bundle. Tests replace it; production uses verifyChecksums.
var verifySignature = verifyChecksums

// verifiedArchive downloads the named archive of release and returns its bytes once checksums.txt verifies and the
// archive matches its line in it.
func verifiedArchive(ctx context.Context, client *http.Client, release *Release, name string) ([]byte, error) {
	archiveAsset, err := release.asset(name)
	if err != nil {
		return nil, err
	}
	sumsAsset, err := release.asset("checksums.txt")
	if err != nil {
		return nil, err
	}
	bundleAsset, err := release.asset("checksums.txt.sigstore.json")
	if err != nil {
		return nil, fmt.Errorf("release is not signed: %w", err)
	}
	checksums, err := download(ctx, client, sumsAsset, 1<<20)
	if err != nil {
		return nil, err
	}
	bundleJSON, err := download(ctx, client, bundleAsset, 1<<20)
	if err != nil {
		return nil, err
	}
	if err := verifySignature(checksums, bundleJSON); err != nil {
		return nil, err
	}
	want, err := checksumFor(checksums, archiveAsset.Name)
	if err != nil {
		return nil, err
	}
	archive, err := download(ctx, client, archiveAsset, maxArchive)
	if err != nil {
		return nil, err
	}
	if err := verifyDigest(archive, want); err != nil {
		return nil, err
	}
	return archive, nil
}

func binaryName() string {
	if runtime.GOOS == "windows" {
		return "hsulab.exe"
	}
	return "hsulab"
}

// extractBinary returns the executable named want from the archive name.
func extractBinary(name string, archive []byte, want string) ([]byte, error) {
	if filepath.Ext(name) == ".zip" {
		reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, file := range reader.File {
			if path.Base(file.Name) == want && !file.FileInfo().IsDir() {
				rc, err := file.Open()
				if err != nil {
					return nil, err
				}
				defer func() { _ = rc.Close() }()
				return io.ReadAll(io.LimitReader(rc, maxArchive))
			}
		}
		return nil, fmt.Errorf("%s not found in %s", want, name)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s not found in %s", want, name)
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag == tar.TypeReg && path.Base(header.Name) == want {
			return io.ReadAll(io.LimitReader(tr, maxArchive))
		}
	}
}

func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// NotWritableError means the directory of the installed binary does not accept a new file from
// this user: an install in a system location (Program Files, /usr/local/bin) made by an
// administrator.
type NotWritableError struct {
	Dir string
	Err error
}

func (e *NotWritableError) Error() string {
	return fmt.Sprintf("cannot write to %s: %v", e.Dir, e.Err)
}

func (e *NotWritableError) Unwrap() error { return e.Err }

// replaceExecutable writes the new binary beside the old one and renames it into place, so a
// failure never leaves a half-written executable. Windows cannot overwrite a running binary
// but can rename it, so the old one is first moved aside and removed by a later update.
func replaceExecutable(target string, binary []byte) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".hsulab-update-*")
	if err != nil {
		if fsutil.IsPermission(err) {
			return &NotWritableError{Dir: dir, Err: err}
		}
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return swapRunning(target, tmpName)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil { //nolint:gosec // an executable must be world-executable
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		if fsutil.IsPermission(err) {
			return &NotWritableError{Dir: dir, Err: err}
		}
		return err
	}
	return nil
}

// swapRunning replaces target, which may be running, with next on Windows. The running image is
// renamed aside (Windows allows that, not overwriting or deleting it). The name aside is unique
// when an earlier one is still in use (a daemon or a second terminal started from it), so one
// old process never blocks an update. Antivirus scans of the new file are waited out.
func swapRunning(target, next string) error {
	removeOld(target)
	aside := target + ".old"
	if _, err := os.Lstat(aside); err == nil {
		aside = fmt.Sprintf("%s.old-%d", target, time.Now().UnixNano())
	}
	if err := fsutil.Rename(target, aside); err != nil {
		if fsutil.IsPermission(err) {
			return &NotWritableError{Dir: filepath.Dir(target), Err: err}
		}
		return err
	}
	if err := fsutil.Rename(next, target); err != nil {
		_ = fsutil.Rename(aside, target)
		return err
	}
	return nil
}

// removeOld deletes binaries earlier updates moved aside. One that is still running stays until
// a later update.
func removeOld(target string) {
	_ = os.Remove(target + ".old")
	matches, _ := filepath.Glob(target + ".old-*")
	for _, old := range matches {
		_ = os.Remove(old)
	}
}

// CleanupOld removes the binaries a Windows update moved aside.
func CleanupOld() {
	if runtime.GOOS != "windows" {
		return
	}
	if exe, err := executable(); err == nil {
		removeOld(exe)
	}
}
