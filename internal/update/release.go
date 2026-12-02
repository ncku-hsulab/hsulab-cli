// Package update finds, verifies and installs new CLI releases.
//
// Trust chain: the release workflow signs checksums.txt with Sigstore keyless signing, so the
// signature binds the file to this repository's release workflow at a version tag. An update
// is installed only when that signature verifies against the Sigstore trusted root and the
// downloaded archive matches its line in checksums.txt.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
)

// Release is a published GitHub release.
type Release struct {
	Tag    string  `json:"tag_name"`
	URL    string  `json:"html_url"`
	Draft  bool    `json:"draft"`
	Pre    bool    `json:"prerelease"`
	Assets []Asset `json:"assets"`
}

// Asset is one downloadable file of a release.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// apiBase is a variable so tests can point it at a fake server.
var apiBase = "https://api.github.com"

// Latest returns the newest non-draft, non-prerelease release.
func Latest(ctx context.Context, client *http.Client) (*Release, error) {
	return fetchRelease(ctx, client, apiBase+"/repos/"+build.Repository+"/releases/latest")
}

// ByTag returns the release published under tag, which must be a version (for example v1.2.3).
func ByTag(ctx context.Context, client *http.Client, tag string) (*Release, error) {
	if !semver.IsValid(tag) {
		return nil, fmt.Errorf("release tag %q is not a version", tag)
	}
	return fetchRelease(ctx, client, apiBase+"/repos/"+build.Repository+"/releases/tags/"+tag)
}

func fetchRelease(ctx context.Context, client *http.Client, url string) (*Release, error) {
	header := http.Header{"Accept": {"application/vnd.github+json"}, "X-GitHub-Api-Version": {"2022-11-28"}}
	body, err := getWithRetry(ctx, client, url, msg.T("release_info"), header, 4<<20)
	var se *statusError
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return nil, errors.New(msg.T("no_release"))
	}
	if err != nil {
		return nil, err
	}
	release := &Release{}
	if err := json.Unmarshal(body, release); err != nil {
		return nil, fmt.Errorf(msg.T("release_info_failed"), err)
	}
	if !semver.IsValid(release.Tag) {
		return nil, errors.New(msg.T("tag_not_version", release.Tag))
	}
	return release, nil
}

// Newer reports whether latest is a newer version than current. Development builds are
// never considered outdated.
func Newer(current, latest string) bool {
	if !semver.IsValid(current) || !semver.IsValid(latest) {
		return false
	}
	return semver.Compare(latest, current) > 0
}

// archiveName is the GoReleaser archive for this platform.
func archiveName(tag string) string {
	return archiveNameFor(tag, runtime.GOOS, runtime.GOARCH)
}

// archiveNameFor is the GoReleaser archive of tag for goos and goarch.
func archiveNameFor(tag, goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("hsulab_%s_%s_%s.%s", strings.TrimPrefix(tag, "v"), goos, goarch, ext)
}

func (r *Release) asset(name string) (Asset, error) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, nil
		}
	}
	return Asset{}, fmt.Errorf("release %s has no %s", r.Tag, name)
}

// download fetches one release asset through the retrying downloader.
func download(ctx context.Context, client *http.Client, asset Asset, limit int64) ([]byte, error) {
	return getWithRetry(ctx, client, asset.URL, asset.Name, nil, limit)
}
