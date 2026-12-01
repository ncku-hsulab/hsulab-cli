package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// tarGz builds one-file release archive holding name with body.
func tarGz(t *testing.T, name, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// fakeRelease serves release v1.2.3 with the archive for linux/arm64 and its checksums.txt. sumOverride, when
// set, replaces the checksum written for the archive.
func fakeRelease(t *testing.T, sumOverride string) (*httptest.Server, []byte) {
	t.Helper()
	archive := tarGz(t, "hsulab_1.2.3_linux_arm64/hsulab", "ARM-BINARY")
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	if sumOverride != "" {
		digest = sumOverride
	}
	archiveName := "hsulab_1.2.3_linux_arm64.tar.gz"
	sums := []byte(digest + "  " + archiveName + "\n")
	assets := map[string][]byte{archiveName: archive, "checksums.txt": sums, "checksums.txt.sigstore.json": []byte("{}")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/ncku-hsulab/hsulab-cli/releases/tags/v1.2.3" {
			type asset struct {
				Name string `json:"name"`
				URL  string `json:"browser_download_url"`
			}
			var list []asset
			for name := range assets {
				list = append(list, asset{Name: name, URL: "http://" + r.Host + "/dl/" + name})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v1.2.3", "html_url": "https://example.test", "assets": list})
			return
		}
		if body, ok := assets[r.URL.Path[len("/dl/"):]]; ok && len(r.URL.Path) > len("/dl/") {
			_, _ = w.Write(body)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, archive
}

// useFakeGitHub points the release lookup at srv and replaces the signature check with verify for the test.
func useFakeGitHub(t *testing.T, srv *httptest.Server, verify func(checksums, bundle []byte) error) {
	t.Helper()
	prevAPI, prevVerify := apiBase, verifySignature
	apiBase = srv.URL
	verifySignature = verify
	t.Cleanup(func() { apiBase, verifySignature = prevAPI, prevVerify })
}

// A remote install takes the exact version's binary for the remote platform, after the signature and digest check.
func TestVerifiedBinaryReturnsTheExactPlatformBinary(t *testing.T) {
	srv, _ := fakeRelease(t, "")
	useFakeGitHub(t, srv, func([]byte, []byte) error { return nil })
	got, err := VerifiedBinary(context.Background(), srv.Client(), "v1.2.3", "linux", "arm64")
	if err != nil || string(got) != "ARM-BINARY" {
		t.Fatalf("VerifiedBinary = %q, %v", got, err)
	}
}

// A release whose signature does not verify yields no binary at all.
func TestVerifiedBinaryRefusesUnsignedChecksums(t *testing.T) {
	srv, _ := fakeRelease(t, "")
	useFakeGitHub(t, srv, func([]byte, []byte) error { return errors.New("signature does not verify") })
	got, err := VerifiedBinary(context.Background(), srv.Client(), "v1.2.3", "linux", "arm64")
	if err == nil || got != nil {
		t.Fatalf("unsigned release accepted: %q, %v", got, err)
	}
}

// An archive whose digest is not in the signed checksums.txt is refused.
func TestVerifiedBinaryRefusesDigestMismatch(t *testing.T) {
	wrong := fmt.Sprintf("%064x", 1)
	srv, _ := fakeRelease(t, wrong)
	useFakeGitHub(t, srv, func([]byte, []byte) error { return nil })
	got, err := VerifiedBinary(context.Background(), srv.Client(), "v1.2.3", "linux", "arm64")
	if err == nil || got != nil {
		t.Fatalf("archive with a wrong digest accepted: %q, %v", got, err)
	}
}

// A tag that is not a version is refused before any request, and a platform the release lacks is an error.
func TestVerifiedBinaryNeedsAVersionTagAndAnAsset(t *testing.T) {
	srv, _ := fakeRelease(t, "")
	useFakeGitHub(t, srv, func([]byte, []byte) error { return nil })
	if _, err := VerifiedBinary(context.Background(), srv.Client(), "main", "linux", "arm64"); err == nil {
		t.Fatal("a branch name was accepted as a release tag")
	}
	if _, err := VerifiedBinary(context.Background(), srv.Client(), "v1.2.3", "linux", "amd64"); err == nil {
		t.Fatal("a platform without an asset was accepted")
	}
}
