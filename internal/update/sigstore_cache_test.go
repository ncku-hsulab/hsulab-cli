package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hsulabd under launchd has no $HOME; checking an update must still find a cache directory.
func TestSigstoreCacheWithoutHome(t *testing.T) {
	t.Setenv("HSULAB_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("AppData", "")
	t.Setenv("USERPROFILE", "")
	got := sigstoreCache()
	if !strings.HasPrefix(got, os.TempDir()) || filepath.Base(got) != "hsulab-sigstore" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("HSULAB_CONFIG_DIR", "/etc/x")
	if got := sigstoreCache(); got != filepath.Join("/etc/x", "sigstore") {
		t.Fatalf("got %q", got)
	}
}
