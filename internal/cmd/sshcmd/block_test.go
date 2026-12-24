package sshcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// testKeyDir is the managed key directory the block tests write into the block.
const testKeyDir = "/home/alice/.config/hsulab/ssh"

func TestBlockGolden(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "config_block.golden"))
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(filepath.Join("testdata", "config_block.golden"), []byte(Block(DefaultCommand, testKeyDir)), 0o644); err != nil {
			t.Fatal(err)
		}
		want = []byte(Block(DefaultCommand, testKeyDir))
	} else if err != nil {
		t.Fatalf("golden: %v (run with UPDATE_GOLDEN=1)", err)
	}
	// The golden file is written for the build without connect2; a release build only names its hosts differently.
	want = bytes.ReplaceAll(want, []byte("*.ssh.hsulab.internal"), []byte("*"+HostSuffix))
	if string(want) != Block(DefaultCommand, testKeyDir) {
		t.Fatalf("managed block differs from golden:\n%s", Block(DefaultCommand, testKeyDir))
	}
}

// Setup then uninstall must leave every original file byte-identical, whatever it held.
func TestInstallThenRemoveIsByteIdentical(t *testing.T) {
	originals := []string{
		"",
		"Host github.com\n  User git\n",
		"\n\nHost x\n",
		"Host no-final-newline",
		"Host a\n\n# END hsulab\nHost b\n", // looks like an end marker but is not managed
	}
	for _, orig := range originals {
		installed := InstallBlock([]byte(orig), DefaultCommand, testKeyDir)
		if !HasBlock(installed) {
			t.Fatalf("block missing after install of %q", orig)
		}
		if !bytes.HasPrefix(installed, []byte(Block(DefaultCommand, testKeyDir))) {
			t.Fatalf("block is not at the top for %q", orig)
		}
		removed, ok := RemoveBlock(installed)
		if !ok || string(removed) != orig {
			t.Fatalf("remove(install(%q)) = %q, %v", orig, removed, ok)
		}
	}
}

func TestInstallIsIdempotentAndReplacesAnEditedBlock(t *testing.T) {
	orig := []byte("Host github.com\n  User git\n")
	once := InstallBlock(orig, DefaultCommand, testKeyDir)
	if twice := InstallBlock(once, DefaultCommand, testKeyDir); !bytes.Equal(once, twice) {
		t.Fatal("second install changed the file")
	}
	// An old block with other content is replaced in place, and the rest of the file stays.
	stale := []byte("# BEGIN hsulab (managed)\nHost *.ssh.hsulab.internal\n  ProxyCommand old\n# END hsulab\n\nHost github.com\n")
	fixed := InstallBlock(stale, DefaultCommand, testKeyDir)
	if bytes.Contains(fixed, []byte("ProxyCommand old")) || !bytes.HasSuffix(fixed, []byte("Host github.com\n")) {
		t.Fatalf("stale block not replaced:\n%s", fixed)
	}
	if n := bytes.Count(fixed, []byte("# BEGIN hsulab (managed)")); n != 1 {
		t.Fatalf("blocks = %d", n)
	}
}

func TestRemoveWithoutBlockChangesNothing(t *testing.T) {
	orig := []byte("Host x\n")
	got, ok := RemoveBlock(orig)
	if ok || !bytes.Equal(got, orig) {
		t.Fatalf("remove without block = %q, %v", got, ok)
	}
}
