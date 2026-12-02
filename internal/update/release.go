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
	"os"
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

// apiBase and webBase are variables so tests can point them at a fake server.
var (
	apiBase = "https://api.github.com"
	webBase = "https://github.com"
)

// Latest returns the newest non-draft, non-prerelease release.
func Latest(ctx context.Context, client *http.Client) (*Release, error) {
	release, err := fetchRelease(ctx, client, apiBase+"/repos/"+build.Repository+"/releases/latest")
	if !apiRefused(err) {
		return release, err
	}
	// The unauthenticated API allows 60 requests an hour per address, which a shared lab
	// network or CI runner uses up. github.com's own redirect has no such quota.
	tag, webErr := latestTagFromWeb(ctx, client)
	if webErr != nil {
		return nil, err
	}
	return webRelease(tag), nil
}

// ByTag returns the release published under tag, which must be a version (for example v1.2.3).
func ByTag(ctx context.Context, client *http.Client, tag string) (*Release, error) {
	if !semver.IsValid(tag) {
		return nil, fmt.Errorf("release tag %q is not a version", tag)
	}
	release, err := fetchRelease(ctx, client, apiBase+"/repos/"+build.Repository+"/releases/tags/"+tag)
	if apiRefused(err) {
		return webRelease(tag), nil
	}
	return release, err
}

// apiRefused reports a rate limit or block by the GitHub API (403 or 429), as opposed to a
// missing release or a network failure.
func apiRefused(err error) bool {
	var se *statusError
	return errors.As(err, &se) && (se.Status == http.StatusForbidden || se.Status == http.StatusTooManyRequests)
}

// latestTagFromWeb reads the tag that github.com/<repo>/releases/latest redirects to.
func latestTagFromWeb(ctx context.Context, client *http.Client) (string, error) {
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, webBase+"/"+build.Repository+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	res, err := noFollow.Do(req)
	if err != nil {
		return "", err
	}
	_ = res.Body.Close()
	location := res.Header.Get("Location")
	tag := location[strings.LastIndex(location, "/")+1:]
	if res.StatusCode < 300 || res.StatusCode > 399 || !strings.Contains(location, "/releases/tag/") || !semver.IsValid(tag) {
		return "", fmt.Errorf("unexpected latest-release redirect (HTTP %d)", res.StatusCode)
	}
	return tag, nil
}

// webRelease describes tag with the download URLs GitHub serves for every release. Only the
// files an update needs are listed; their signature and checksums are still verified.
func webRelease(tag string) *Release {
	base := webBase + "/" + build.Repository + "/releases/download/" + tag + "/"
	names := []string{archiveName(tag), "checksums.txt", "checksums.txt.sigstore.json"}
	assets := make([]Asset, 0, len(names))
	for _, name := range names {
		assets = append(assets, Asset{Name: name, URL: base + name})
	}
	return &Release{Tag: tag, URL: webBase + "/" + build.Repository + "/releases/tag/" + tag, Assets: assets}
}

func fetchRelease(ctx context.Context, client *http.Client, url string) (*Release, error) {
	header := http.Header{"Accept": {"application/vnd.github+json"}, "X-GitHub-Api-Version": {"2022-11-28"}}
	// A token raises the API quota (CI sets one); the release itself is public either way.
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if token := os.Getenv(name); token != "" {
			header.Set("Authorization", "Bearer "+token)
			break
		}
	}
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
