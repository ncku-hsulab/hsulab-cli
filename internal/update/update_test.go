package update

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"regexp"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		current, latest string
		want            bool
	}{
		{"v1.2.0", "v1.3.0", true}, {"v1.3.0", "v1.3.0", false}, {"v1.4.0", "v1.3.0", false}, {"dev", "v9.0.0", false},
	}
	for _, c := range cases {
		if got := Newer(c.current, c.latest); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.current, c.latest, got)
		}
	}
}

func TestChecksumFor(t *testing.T) {
	sums := []byte("aaaa  other.tar.gz\n" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  hsulab_1.0.0_linux_amd64.tar.gz\n")
	if got, err := checksumFor(sums, "hsulab_1.0.0_linux_amd64.tar.gz"); err != nil || len(got) != 64 {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := checksumFor(sums, "other.tar.gz"); err == nil {
		t.Fatal("malformed checksum accepted")
	}
	if verifyDigest([]byte("x"), "00") == nil {
		t.Fatal("wrong digest accepted")
	}
}

func TestSignerIdentityOnlyMatchesReleaseTags(t *testing.T) {
	re := regexp.MustCompile(signerIdentity())
	ok := "https://github.com/ncku-hsulab/hsulab-cli/.github/workflows/release.yml@refs/tags/v1.2.3"
	for _, bad := range []string{
		"https://github.com/ncku-hsulab/hsulab-cli/.github/workflows/release.yml@refs/heads/main",
		"https://github.com/someone/hsulab-cli/.github/workflows/release.yml@refs/tags/v1.2.3",
		"https://github.com/ncku-hsulab/hsulab-cli/.github/workflows/ci.yml@refs/tags/v1.2.3",
	} {
		if re.MatchString(bad) {
			t.Errorf("matched %s", bad)
		}
	}
	if !re.MatchString(ok) {
		t.Errorf("did not match %s", ok)
	}
}

func TestExtractBinary(t *testing.T) {
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{"README.md": "x", binaryName(): "binary"} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	if got, err := extractBinary("a.tar.gz", tgz.Bytes(), binaryName()); err != nil || string(got) != "binary" {
		t.Fatalf("tar: %q %v", got, err)
	}
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	w, _ := zw.Create("hsulab_1.0.0_windows_amd64/" + binaryName())
	_, _ = w.Write([]byte("exe"))
	_ = zw.Close()
	if got, err := extractBinary("a.zip", zipped.Bytes(), binaryName()); err != nil || string(got) != "exe" {
		t.Fatalf("zip: %q %v", got, err)
	}
}
